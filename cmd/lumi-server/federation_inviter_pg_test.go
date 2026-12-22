package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/federation"
	"github.com/ViniZap4/lumi-server/internal/storage/pg"
)

// fedAccept answers an invite as another server would.
func (e *entEnv) fedAccept(token, follower string) entResp {
	e.t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		e.t.Fatal(err)
	}
	return e.call(e.app, "", "POST", "/api/federation/accept", federation.AcceptRequest{
		Token: token, FollowerURL: follower, FollowerPubKey: hex.EncodeToString(pub),
		Signature: hex.EncodeToString(ed25519.Sign(priv, federation.AcceptMessage(token, follower))),
	})
}

func (e *entEnv) fedInvite(user, book string) string {
	e.t.Helper()
	r := e.do(user, "POST", "/api/vaults/"+book+"/federation-invites", map[string]any{"expires_at": time.Now().AddDate(5, 0, 0)})
	if r.status != 201 || r.str("token") == "" {
		e.t.Fatalf("federation invite by %s: %d %s", user, r.status, r.raw)
	}
	return r.str("token")
}

// H1: a federation invite does not outlive the access of the person who
// made it, whichever way that access ended.
func TestFederationInvite_DiesWithTheInvitersAccess(t *testing.T) {
	e := newEnt(t)
	book := e.book("owner", map[string]any{})
	admin, viewer := e.roleID("owner", book, "Admin"), e.roleID("owner", book, "Viewer")
	members := "/api/vaults/" + book + "/members/"

	e.stepUp("owner")
	grp := e.group("ops", nil)
	e.join(grp, "carol", "member")
	if r := e.do("owner", "PUT", "/api/vaults/"+book+"/grants", map[string]any{"subject_kind": "group", "subject_id": grp, "role_id": admin}); r.status/100 != 2 {
		t.Fatalf("group grant: %d %s", r.status, r.raw)
	}

	for name, c := range map[string]struct {
		user string
		lose func()
	}{
		"removed from the book": {"alice", func() {
			if r := e.do("owner", "DELETE", members+e.id("alice").String(), nil); r.status/100 != 2 {
				t.Fatalf("remove: %d %s", r.status, r.raw)
			}
		}},
		"demoted": {"bob", func() {
			if r := e.do("owner", "PATCH", members+e.id("bob").String(), map[string]any{"role_id": viewer}); r.status/100 != 2 {
				t.Fatalf("demote: %d %s", r.status, r.raw)
			}
		}},
		"disabled": {"boss", func() { e.exec(`UPDATE users SET disabled_at = NOW() WHERE id = $1`, e.id("boss")) }},
		"out of the group": {"carol", func() {
			if err := e.groups.RemoveMember(e.ctx, e.sys, grp, e.id("carol")); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			if c.user != "carol" {
				if err := pg.NewMemberStore(e.pool).Add(e.ctx, domain.Member{VaultID: uuid.MustParse(book), UserID: e.id(c.user),
					RoleID: uuid.MustParse(admin), JoinedAt: time.Now()}); err != nil {
					t.Fatal(err)
				}
			}
			var tok, before string
			eventually(t, 10*time.Second, "access of "+c.user, func() bool {
				r := e.do(c.user, "POST", "/api/vaults/"+book+"/federation-invites", map[string]any{})
				before = r.str("token")
				return r.status == 201
			})
			tok = e.fedInvite(c.user, book)
			// The control: while the author holds it, the invite works.
			if r := e.fedAccept(before, "https://"+c.user+"-ok.example.com"); r.status != 201 {
				t.Fatalf("accept while the author may: %d %s", r.status, r.raw)
			}
			c.lose()
			if c.user == "carol" { // the change comes from another process
				eventually(t, 10*time.Second, "carol out", func() bool { return e.do("carol", "GET", "/api/vaults/"+book, nil).status/100 == 4 })
			}
			if r := e.fedAccept(tok, "https://"+c.user+"-late.example.com"); r.status != 403 {
				t.Fatalf("accept after the author lost access: %d %s", r.status, r.raw)
			}
		})
	}

	var late, links int
	if err := e.pool.QueryRow(e.ctx, `SELECT (SELECT count(*) FROM federation_invites WHERE expires_at > created_at + interval '30 days 1 minute'),
       (SELECT count(*) FROM vault_federations WHERE peer_url LIKE '%-late%')`).Scan(&late, &links); err != nil {
		t.Fatal(err)
	}
	if late != 0 || links != 0 {
		t.Fatalf("%d invites past the cap, %d links by dead invites", late, links)
	}

	// A revocation that overtakes an accept wins.
	tok := e.fedInvite("owner", book)
	inv := pg.NewFederationInviteStore(e.pool)
	if err := inv.Revoke(e.ctx, tok, time.Now()); err != nil {
		t.Fatal(err)
	}
	yes := func(context.Context) (bool, error) { return true, nil }
	link := func(peer string) domain.Federation {
		return domain.Federation{VaultID: uuid.MustParse(book), Role: "home", PeerURL: peer, PeerPubKey: make([]byte, 32), Status: "active", CreatedAt: time.Now()}
	}
	if err := inv.Accept(e.ctx, tok, link("https://revoked.example.com"), yes); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("a revoked invite was used: %v", err)
	}
	// So does losing the book between the check and the write, which holds
	// the book: nothing of a refused accept stays.
	tok = e.fedInvite("owner", book)
	if err := inv.Accept(e.ctx, tok, link("https://refused.example.com"), func(context.Context) (bool, error) {
		tx, err := e.pool.Begin(e.ctx)
		if err != nil {
			return true, err
		}
		defer func() { _ = tx.Rollback(e.ctx) }()
		if _, err := tx.Exec(e.ctx, `SELECT 1 FROM vaults WHERE id = $1 FOR UPDATE NOWAIT`, book); err == nil {
			t.Error("the book is free while its invite is accepted")
		}
		return false, nil
	}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("accept after the author lost the book: %v", err)
	}
	if err := e.pool.QueryRow(e.ctx, `SELECT (SELECT count(*) FROM federation_invites WHERE token = $1 AND used_at IS NOT NULL),
       (SELECT count(*) FROM vault_federations WHERE peer_url IN ('https://revoked.example.com', 'https://refused.example.com'))`, tok).Scan(&late, &links); err != nil {
		t.Fatal(err)
	}
	if late != 0 || links != 0 {
		t.Fatalf("%d used invites and %d links of refused accepts", late, links)
	}
	if err := inv.Accept(e.ctx, tok, link("https://ok.example.com"), yes); err != nil {
		t.Fatalf("the control: %v", err)
	}
}

// A former owner keeps no more than the role the new owner leaves them:
// their invite is worth what it allows, and they hand out nothing above it.
func TestFederation_FormerOwnerAfterTransfer(t *testing.T) {
	e := newMemEnv(t)
	book := e.book("alice", map[string]any{})
	viewer, admin := e.roleID("alice", book, "Viewer"), e.roleID("alice", book, "Admin")
	e.addMember(book, "bob", viewer)
	const ana, bia = "ana@https://peer.test", "bia@https://peer.test"
	fed := func(user, method, key, role string) entResp {
		body := map[string]any{"member_key": key}
		if role != "" {
			body["role_id"] = role
		}
		return e.do(user, method, "/api/vaults/"+book+"/federated-members", body)
	}
	if r := fed("alice", "POST", ana, admin); r.status/100 != 2 {
		t.Fatalf("the owner: %d %s", r.status, r.raw)
	}
	tok := e.fedInvite("alice", book)
	e.stepUp("alice")
	want(t, "transfer", e.do("alice", "POST", "/api/vaults/"+book+"/transfer-ownership", map[string]any{"user_id": e.id("bob")}), 200, "")
	lower := func(role string) {
		t.Helper()
		if r := e.do("bob", "PATCH", "/api/vaults/"+book+"/members/"+e.id("alice").String(), map[string]any{"role_id": role}); r.status/100 != 2 {
			t.Fatalf("lower: %d %s", r.status, r.raw)
		}
	}
	// Nothing of the ownership is left: with a smaller role they manage
	// people only up to it.
	lower(e.customRole(book, "People", `["note.read","members.manage"]`))
	want(t, "gives Admin", fed("alice", "POST", bia, admin), 403, "")
	want(t, "lowers an Admin", fed("alice", "PATCH", ana, viewer), 403, "")
	want(t, "removes an Admin", fed("alice", "DELETE", ana, ""), 403, "")
	// And the invite they made as the owner is worth nothing.
	want(t, "their invite", e.fedAccept(tok, "https://former.example.com"), 403, "")
	var n int
	if err := e.pool.QueryRow(e.ctx, `SELECT (SELECT count(*) FROM vault_federations WHERE vault_id = $1) + (SELECT count(*) FROM federated_vault_members WHERE vault_id = $1 AND role_id <> $2)`, book, admin).Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d changes by a former owner (%v)", n, err)
	}
	if r := fed("bob", "DELETE", ana, ""); r.status/100 != 2 {
		t.Fatalf("the new owner: %d %s", r.status, r.raw)
	}
}
