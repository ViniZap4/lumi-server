package main

import (
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/storage/pg"
)

// People of a peer server are given roles under the same rule as local
// members: nobody hands out, changes or takes away more than they hold.
func TestFederatedMembers_NoEscalation(t *testing.T) {
	m := newMemEnv(t)
	book := m.book("alice", map[string]any{})
	m.addMember(book, "bob", m.customRole(book, "People", `["note.read","members.manage"]`))
	viewer, admin := m.roleID("alice", book, "Viewer"), m.roleID("alice", book, "Admin")
	weak := m.customRole(book, "Reader", `["note.read"]`)
	call := func(user, method, key, role string) entResp {
		body := map[string]any{"member_key": key}
		if role != "" {
			body["role_id"] = role
		}
		return m.do(user, method, "/api/vaults/"+book+"/federated-members", body)
	}
	const ana, bia = "ana@https://peer.test", "bia@https://peer.test"
	want(t, "bob hands out Admin", call("bob", "POST", ana, admin), 403, "")
	if r := call("alice", "POST", ana, admin); r.status/100 != 2 {
		t.Fatalf("the owner: %d %s", r.status, r.raw)
	}
	if r := call("bob", "POST", bia, weak); r.status/100 != 2 {
		t.Fatalf("what bob holds: %d %s", r.status, r.raw)
	}
	want(t, "bob raises", call("bob", "PATCH", bia, admin), 403, "")
	want(t, "bob lowers an Admin", call("bob", "PATCH", ana, viewer), 403, "")
	want(t, "bob removes an Admin", call("bob", "DELETE", ana, ""), 403, "")
	var n int
	if err := m.pool.QueryRow(m.ctx, `SELECT count(*) FROM federated_vault_members f JOIN vault_roles r ON r.id = f.role_id WHERE f.vault_id = $1 AND (f.member_key, r.name) IN (($2, 'Admin'), ($3, 'Reader'))`, book, ana, bia).Scan(&n); err != nil || n != 2 {
		t.Fatalf("%d of 2 rows as they were (%v)", n, err)
	}
	if r := call("bob", "DELETE", bia, ""); r.status/100 != 2 {
		t.Fatalf("bob removes what he holds: %d %s", r.status, r.raw)
	}
}

// A2: the write holds only for the role the caller's right was checked
// against: somebody raised in between is neither changed nor removed.
func TestFederatedMembers_WriteCarriesTheCheckedRole(t *testing.T) {
	m := newMemEnv(t)
	book := m.book("alice", map[string]any{})
	id := func(s string) uuid.UUID { return uuid.MustParse(s) }
	viewer, editor, admin := id(m.roleID("alice", book, "Viewer")), id(m.roleID("alice", book, "Editor")), id(m.roleID("alice", book, "Admin"))
	const ana = "ana@https://peer.test"
	st := pg.NewFederatedMemberStore(m.pool)
	if err := st.Add(m.ctx, id(book), ana, admin, m.id("alice")); err != nil {
		t.Fatal(err)
	}
	if err := st.ChangeRole(m.ctx, id(book), ana, viewer, editor); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("change of a raised member: %v", err)
	}
	if err := st.Remove(m.ctx, id(book), ana, editor); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("removal of a raised member: %v", err)
	}
	if err := st.Remove(m.ctx, id(book), "nobody@https://peer.test", uuid.Nil); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("nobody: %v", err)
	}
	if err := st.ChangeRole(m.ctx, id(book), ana, viewer, admin); err != nil {
		t.Fatal(err)
	}
	if err := st.Remove(m.ctx, id(book), ana, viewer); err != nil {
		t.Fatal(err)
	}
}
