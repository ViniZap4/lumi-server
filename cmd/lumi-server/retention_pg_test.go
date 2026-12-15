package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/rs/zerolog"

	"github.com/ViniZap4/lumi-server/internal/admin"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/orgs"
	"github.com/ViniZap4/lumi-server/internal/retention"
	"github.com/ViniZap4/lumi-server/internal/storage/pg"
	"github.com/ViniZap4/lumi-server/internal/vaults"
)

// Wave E7 (docs/SPEC-ENTERPRISE.md §16, T25) on Postgres.

// e7admin is the admin app with the E7 routes and an lpa_ token.
func (e *entEnv) e7admin() (*fiber.App, string) {
	e.t.Helper()
	svc, err := buildCLIAdmin(e.ctx, config{publicBaseURL: "https://e1.test", auditRetentionDays: 90}, zerolog.Nop(), e.pool, e.fsMgr)
	if err != nil {
		e.t.Fatal(err)
	}
	secret, _, err := svc.CreateToken(e.ctx, admin.Actor{}, "e7", time.Hour)
	if err != nil {
		e.t.Fatal(err)
	}
	h := &admin.HTTP{Service: svc, StartedAt: time.Now(),
		Enterprise: &admin.Enterprise{Orgs: e.orgs, Groups: e.groups, Store: e.pg},
		Retention:  &admin.Retention{Store: pg.NewRetentionStore(e.pool), EnvDays: 90}}
	return h.App(), secret
}

// pgNow is the database clock (history rows are stamped by it), so a
// skew between Go and the database cannot move an instant across a row.
func (e *entEnv) pgNow() time.Time {
	e.t.Helper()
	var t time.Time
	if err := e.pool.QueryRow(e.ctx, `SELECT clock_timestamp()`).Scan(&t); err != nil {
		e.t.Fatal(err)
	}
	return t
}

func (e *entEnv) countAction(action string) int {
	e.t.Helper()
	var n int
	if err := e.pool.QueryRow(e.ctx, `SELECT count(*) FROM audit_log WHERE action = $1`, action).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

// T25: every enterprise mutation of §16.1 writes an audit row. Actions of
// later waves are listed so the table stays the checklist; they skip
// until their wave lands.
func TestAudit_EveryEnterpriseMutation(t *testing.T) {
	e := newEnt(t)
	app, tok := e.e7admin()
	var ga, gb uuid.UUID
	var orgBook, stdBook uuid.UUID
	var grantID uuid.UUID
	role := func(vault uuid.UUID, name string) uuid.UUID {
		return uuid.MustParse(e.roleID("owner", vault.String(), name))
	}
	boss := orgs.Actor{UserID: e.id("boss"), StepUp: true}
	tru := true
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		action string
		wave   string // non-empty: not implemented yet, skipped
		run    func()
	}{
		{action: domain.ActionOrgCreate, run: nil}, // written by newEnt's CreateOrg
		{action: domain.ActionOrgUpdate, run: func() {
			n := "Acme Ltda"
			_, err := e.orgs.UpdateOrg(e.ctx, e.sys, &n, nil)
			must(err)
		}},
		{action: domain.ActionOrgMemberRole, run: func() { must(e.orgs.SetMemberRole(e.ctx, e.sys, e.id("carol"), "admin")) }},
		{action: domain.ActionGroupCreate, run: func() { ga = e.group("audit-a", nil); gb = e.group("audit-b", nil) }},
		{action: domain.ActionGroupUpdate, run: func() {
			n := "Audit A"
			_, err := e.groups.Update(e.ctx, e.sys, ga, &n, nil)
			must(err)
		}},
		{action: domain.ActionGroupReparent, run: func() { must(e.groups.Reparent(e.ctx, e.sys, gb, &ga)) }},
		{action: domain.ActionGroupMemberAdd, run: func() { e.join(ga, "alice", "member") }},
		{action: domain.ActionGroupMemberRole, run: func() { e.join(ga, "alice", "maintainer") }},
		{action: domain.ActionGroupSelfJoin, run: func() { must(e.groups.SetMember(e.ctx, boss, ga, e.id("boss"), "member")) }},
		{action: domain.ActionGroupMemberRemove, run: func() { must(e.groups.RemoveMember(e.ctx, e.sys, ga, e.id("alice"))) }},
		{action: domain.ActionGrantCreate, run: func() {
			orgBook = uuid.MustParse(e.book("owner", map[string]any{"kind": "org"}))
			g, _, err := e.orgs.PutGrant(e.ctx, e.sys, orgBook, orgs.GrantInput{SubjectKind: "group", SubjectID: &ga, RoleID: role(orgBook, "Viewer")})
			must(err)
			grantID = g.ID
		}},
		{action: domain.ActionGrantUpdate, run: func() {
			_, _, err := e.orgs.PutGrant(e.ctx, e.sys, orgBook, orgs.GrantInput{SubjectKind: "group", SubjectID: &ga, RoleID: role(orgBook, "Editor")})
			must(err)
		}},
		{action: domain.ActionGrantDelete, run: func() { must(e.orgs.DeleteGrant(e.ctx, e.sys, orgBook, grantID)) }},
		{action: domain.ActionVaultReadOnly, run: func() {
			_, err := e.orgs.ChangeKindAdmin(e.ctx, e.sys, orgBook, vaults.EnterprisePatch{ReadOnly: &tru})
			must(err)
		}},
		{action: domain.ActionVaultKindChange, run: func() {
			stdBook = uuid.MustParse(e.book("owner", map[string]any{"kind": "org"}))
			k := domain.KindGroup
			_, err := e.orgs.ChangeKindAdmin(e.ctx, e.sys, stdBook, vaults.EnterprisePatch{Kind: &k, GroupID: &ga, GrantRole: "Editor"})
			must(err)
		}},
		{action: domain.ActionOrgSelfAdd, run: func() { must(e.orgs.SelfAdd(e.ctx, boss, stdBook, nil, "Viewer")) }},
		{action: domain.ActionVaultOwnerAutoMove, run: func() {
			e.book("carol", map[string]any{"kind": "org"})
			must(e.orgs.BeforeErase(e.ctx, e.id("carol")))
		}},
		{action: domain.ActionAuthStepUp, run: func() { e.stepUp("bob") }},
		{action: retention.ActionPolicySet, run: func() {
			if r := e.call(app, "Bearer "+tok, "PUT", "/admin/v1/policies/audit_retention_days", map[string]any{"value": 400}); r.status != 200 || r.body["value"] != float64(400) {
				t.Fatalf("policy: %d %v", r.status, r.body)
			}
		}},
		{action: domain.ActionGroupDelete, run: func() { must(e.groups.Delete(e.ctx, e.sys, gb)) }},
		{action: domain.ActionOrgDelete, run: nil}, // TestAudit_OrgDelete (needs an unused org)
		{action: "group.idp_sync", wave: "E2"},
		{action: "auth.sso.login", wave: "E2"}, {action: "auth.sso.login_failed", wave: "E2"},
		{action: "auth.sso.provision", wave: "E2"}, {action: "auth.sso.link", wave: "E2"}, {action: "auth.sso.unlink", wave: "E2"},
		{action: "auth.device.code", wave: "E2"}, {action: "auth.device.approve", wave: "E2"},
		{action: "auth.device.deny", wave: "E2"}, {action: "auth.device.token", wave: "E2"},
		{action: "admin.user.identity_prelink", wave: "E2"}, {action: "admin.user.password_set", wave: "E2/E4"},
		{action: "idp.create", wave: "E2"}, {action: "idp.update", wave: "E2"}, {action: "idp.delete", wave: "E2"}, {action: "idp.test", wave: "E2"},
		{action: "idp.mapping.create", wave: "E2"}, {action: "idp.mapping.delete", wave: "E2"}, {action: "secrets.rotate", wave: "E2"},
		{action: "auth.mfa.enrol", wave: "E4"}, {action: "auth.mfa.remove", wave: "E4"},
		{action: "auth.mfa.verify_failed", wave: "E4"}, {action: "auth.mfa.reset", wave: "E4"},
		{action: "folder.rule.create", wave: "E5"}, {action: "folder.rule.update", wave: "E5"}, {action: "folder.rule.delete", wave: "E5"},
		{action: "federation.trust.approve", wave: "E6"}, {action: "federation.trust.update", wave: "E6"},
		{action: "federation.trust.revoke", wave: "E6"}, {action: "federation.trust.repin", wave: "E6"}, {action: "federation.trust.expire", wave: "E6"},
	}
	for _, c := range cases {
		if c.wave != "" {
			t.Run(c.action, func(t *testing.T) { t.Skipf("lands with wave %s", c.wave) })
			continue
		}
		before := e.countAction(c.action)
		if c.run != nil {
			c.run()
		} else {
			before = 0
		}
		if c.action == domain.ActionOrgDelete {
			continue
		}
		if after := e.countAction(c.action); after <= before {
			t.Errorf("%s: no audit row (before %d, after %d)", c.action, before, after)
		}
	}
	// No payload of these rows carries note titles or paths, codes or tokens.
	rows, err := e.pool.Query(e.ctx, `SELECT action, payload::text FROM audit_log WHERE payload IS NOT NULL`)
	must(err)
	defer rows.Close()
	for rows.Next() {
		var a, p string
		must(rows.Scan(&a, &p))
		for _, bad := range []string{`"path"`, `"title"`, `"password"`, `"token":`, entPassword} {
			if (strings.HasPrefix(a, "org.") || strings.HasPrefix(a, "group.") || strings.HasPrefix(a, "grant.") || a == retention.ActionPolicySet) && strings.Contains(p, bad) {
				t.Errorf("%s payload carries %s: %s", a, bad, p)
			}
		}
	}
}

func TestAudit_OrgDelete(t *testing.T) {
	e := newEnt(t)
	before := e.countAction(domain.ActionOrgDelete)
	if err := e.orgs.DeleteOrg(e.ctx, e.sys); err != nil {
		t.Fatal(err)
	}
	if e.countAction(domain.ActionOrgDelete) != before+1 {
		t.Fatal("org.delete wrote no audit row")
	}
	// Without an organization the env value is authoritative and the
	// policy is not editable.
	app, tok := e.e7admin()
	r := e.call(app, "Bearer "+tok, "GET", "/admin/v1/policies/audit_retention_days", nil)
	if r.status != 200 || r.body["source"] != "env" || r.body["value"] != float64(90) {
		t.Fatalf("policy without org: %d %v", r.status, r.body)
	}
	if r := e.call(app, "Bearer "+tok, "PUT", "/admin/v1/policies/audit_retention_days", map[string]any{"value": 100}); r.status != 409 || r.str("error") != "org_required" {
		t.Fatalf("policy put without org: %d %v", r.status, r.body)
	}
}

// T25: the prune deletes old rows and writes audit.prune and
// access_history.prune summaries in the same transaction.
func TestAudit_PruneWritesSummary(t *testing.T) {
	e := newEnt(t)
	g := e.group("old", nil)
	e.join(g, "alice", "member")
	e.join(g, "bob", "member")
	if err := e.groups.RemoveMember(e.ctx, e.sys, g, e.id("bob")); err != nil {
		t.Fatal(err)
	}
	// Age everything by 400 days, then add one fresh row.
	e.exec(`UPDATE audit_log SET created_at = created_at - INTERVAL '400 days'`)
	e.exec(`UPDATE access_history SET at = at - INTERVAL '400 days'`)
	e.exec(`INSERT INTO audit_log (action) VALUES ('test.fresh')`)
	// More than two prune batches (10 000 rows each).
	e.exec(`INSERT INTO audit_log (action, created_at) SELECT 'test.old', NOW() - INTERVAL '500 days' FROM generate_series(1, 25000)`)
	var oldAudit, oldHist int64
	_ = e.pool.QueryRow(e.ctx, `SELECT count(*) FROM audit_log WHERE created_at < NOW() - INTERVAL '365 days'`).Scan(&oldAudit)
	_ = e.pool.QueryRow(e.ctx, `SELECT count(*) FROM access_history WHERE at < NOW() - INTERVAL '365 days'`).Scan(&oldHist)
	if oldAudit == 0 || oldHist == 0 {
		t.Fatalf("setup: %d audit, %d history", oldAudit, oldHist)
	}
	store := pg.NewRetentionStore(e.pool)
	// One instant for both passes: the cutoff is truncated to the second,
	// so a second pass a second later would move the cutoff past the
	// baselines of the first and re-compact them (a time boundary that
	// made this test flaky).
	now := time.Now()
	res, err := retention.PruneOnce(e.ctx, store, 30, now)
	if err != nil {
		t.Fatal(err)
	}
	if res.Policy.Days != 365 || res.Policy.Source != "org" {
		t.Fatalf("policy: %+v (org says 365, env 30)", res.Policy)
	}
	if res.AuditRows != oldAudit || res.HistoryRows != oldHist || oldAudit < 25000 {
		t.Fatalf("pruned %d/%d, want %d/%d", res.AuditRows, res.HistoryRows, oldAudit, oldHist)
	}
	if e.countAction(retention.ActionAuditPrune) != 1 || e.countAction("test.old") != 0 {
		t.Fatal("batched prune: want one summary row and no old rows left")
	}
	for _, a := range []string{retention.ActionAuditPrune, retention.ActionAccessHistoryPrune} {
		var p []byte
		if err := e.pool.QueryRow(e.ctx, `SELECT payload FROM audit_log WHERE action = $1`, a).Scan(&p); err != nil {
			t.Fatalf("%s summary: %v", a, err)
		}
		var m map[string]any
		_ = json.Unmarshal(p, &m)
		want := float64(oldAudit)
		if a == retention.ActionAccessHistoryPrune {
			want = float64(oldHist)
		}
		if m["before"] == nil || m["rows"] != want {
			t.Fatalf("%s payload: %s (want rows %v)", a, p, want)
		}
	}
	if e.countAction("test.fresh") != 1 {
		t.Fatal("fresh row pruned")
	}
	// The compacted history still knows alice is in the group, and bob
	// (removed before the cutoff) is gone.
	var alice, bob int
	_ = e.pool.QueryRow(e.ctx, `SELECT count(*) FROM access_history WHERE change = 'baseline' AND subject_id = $1 AND via = $2`, e.id("alice"), "group:"+g.String()).Scan(&alice)
	_ = e.pool.QueryRow(e.ctx, `SELECT count(*) FROM access_history WHERE subject_id = $1 AND via = $2`, e.id("bob"), "group:"+g.String()).Scan(&bob)
	if alice != 1 || bob != 0 {
		t.Fatalf("compaction: alice %d baseline rows, bob %d rows", alice, bob)
	}
	// A second pass prunes nothing more but still writes its summaries.
	res, err = retention.PruneOnce(e.ctx, store, 30, now)
	if err != nil || res.AuditRows != 0 || res.HistoryRows != 0 {
		t.Fatalf("second pass: %+v %v", res, err)
	}
	if e.countAction(retention.ActionAuditPrune) != 2 {
		t.Fatal("second pass wrote no audit.prune")
	}
}

// §16.2: who had access to book X on date Y, for grants, groups and org
// changes.
func TestAccessHistory_WhoOnDate(t *testing.T) {
	e := newEnt(t)
	app, tok := e.e7admin()
	eng := e.group("eng", nil)
	web := e.group("web", &eng)
	e.join(web, "bob", "member")
	vault := e.book("owner", map[string]any{"kind": "org"})
	vid := uuid.MustParse(vault)
	editor := uuid.MustParse(e.roleID("owner", vault, "Editor"))
	if _, _, err := e.orgs.PutGrant(e.ctx, e.sys, vid, orgs.GrantInput{SubjectKind: "group", SubjectID: &eng, RoleID: editor}); err != nil {
		t.Fatal(err)
	}
	viewer := uuid.MustParse(e.roleID("owner", vault, "Viewer"))
	if _, _, err := e.orgs.PutGrant(e.ctx, e.sys, vid, orgs.GrantInput{SubjectKind: "org", RoleID: viewer}); err != nil {
		t.Fatal(err)
	}
	t1 := e.pgNow()
	// Later: bob leaves web, carol becomes a guest (org grants stop).
	if err := e.groups.RemoveMember(e.ctx, e.sys, web, e.id("bob")); err != nil {
		t.Fatal(err)
	}
	if err := e.orgs.SetMemberRole(e.ctx, e.sys, e.id("carol"), "guest"); err != nil {
		t.Fatal(err)
	}
	t2 := e.pgNow()

	holders := func(at time.Time) map[string]string {
		t.Helper()
		r := e.call(app, "Bearer "+tok, "GET", "/admin/v1/access/history?vault="+vault+"&at="+at.UTC().Format(time.RFC3339Nano), nil)
		if r.status != 200 {
			t.Fatalf("history: %d %v", r.status, r.body)
		}
		out := map[string]string{}
		list, _ := r.body["holders"].([]any)
		for _, x := range list {
			m := x.(map[string]any)
			b, _ := json.Marshal(m["via"])
			out[m["username"].(string)] = string(b)
		}
		return out
	}
	at1 := holders(t1)
	if !strings.Contains(at1["bob"], `"through_group_id":"`+web.String()) || !strings.Contains(at1["bob"], "Editor") {
		t.Fatalf("bob at t1 via sub-group: %v", at1)
	}
	if !strings.Contains(at1["carol"], `"kind":"org"`) {
		t.Fatalf("carol at t1 via org grant: %v", at1)
	}
	if _, ok := at1["gina"]; ok {
		t.Fatalf("guest reached by an org grant: %v", at1)
	}
	if !strings.Contains(at1["owner"], `"kind":"direct"`) {
		t.Fatalf("owner direct: %v", at1)
	}
	at2 := holders(t2)
	if strings.Contains(at2["bob"], `"kind":"group"`) || !strings.Contains(at2["bob"], `"kind":"org"`) {
		t.Fatalf("bob after leaving the group (still an org member): %v", at2)
	}
	if _, ok := at2["carol"]; ok {
		t.Fatalf("carol as guest: %v", at2)
	}
	// The whole day covers both states.
	r := e.call(app, "Bearer "+tok, "GET", "/admin/v1/access/history?vault="+vault+"&at="+t2.UTC().Format("2006-01-02"), nil)
	if r.status != 200 || !strings.Contains(r.raw, e.id("bob").String()) {
		t.Fatalf("day window: %d %s", r.status, r.raw)
	}
	// Audited; personal books refused; no content.
	if e.countAction(retention.ActionAccessHistoryRead) < 3 {
		t.Fatal("history reads not audited")
	}
	personal := e.book("alice", map[string]any{"kind": "personal"})
	if r := e.call(app, "Bearer "+tok, "GET", "/admin/v1/access/history?vault="+personal, nil); r.status != 409 || r.str("error") != "book_kind" {
		t.Fatalf("personal: %d %v", r.status, r.body)
	}
	if r := e.call(app, "Bearer "+tok, "GET", "/admin/v1/access/history?vault="+uuid.NewString(), nil); r.status != 404 {
		t.Fatalf("unknown book: %d %v", r.status, r.body)
	}
}

func TestAudit_ExportNDJSONAndCSV(t *testing.T) {
	e := newEnt(t)
	vault := e.book("alice", map[string]any{})
	if r := e.do("alice", "POST", "/api/vaults/"+vault+"/notes", map[string]any{"title": "Segredo do projeto", "body": "conteudo sigiloso\n"}); r.status != 201 {
		t.Fatalf("note: %d %v", r.status, r.body)
	}
	e.exec(`UPDATE audit_log SET ip = '203.0.113.7' WHERE ip IS NULL`)
	app, tok := e.e7admin()
	get := func(q string) (int, string, string, string) {
		req := httptest.NewRequest("GET", "/admin/v1/audit/export?"+q, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := app.Test(req, -1)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, resp.Header.Get("Content-Type"), resp.Header.Get("Content-Disposition"), string(b)
	}
	st, ct, cd, body := get("format=ndjson&vault=" + vault)
	if st != 200 || ct != "application/x-ndjson" || !strings.HasPrefix(cd, "attachment;") {
		t.Fatalf("ndjson: %d %s %s %s", st, ct, cd, body)
	}
	lines := strings.Split(strings.TrimSpace(body), "\n")
	if len(lines) < 2 {
		t.Fatalf("ndjson lines: %q", body)
	}
	for _, l := range lines {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("line %q: %v", l, err)
		}
		if _, ok := m["ip"]; ok {
			t.Fatalf("raw ip in export: %s", l)
		}
	}
	for _, bad := range []string{"Segredo", "sigiloso", "203.0.113.7", `"path"`, `"title"`} {
		if strings.Contains(body, bad) {
			t.Fatalf("export carries %q: %s", bad, body)
		}
	}
	if !strings.Contains(body, `"ip_hash":"`) {
		t.Fatalf("no ip hash: %s", body)
	}
	// One export per actor per minute.
	if st, _, _, _ := get("format=csv"); st != 429 {
		t.Fatalf("second export within a minute: %d", st)
	}
	app2, tok2 := e.e7admin()
	req := httptest.NewRequest("GET", "/admin/v1/audit/export?action=vault.*", nil)
	req.Header.Set("Authorization", "Bearer "+tok2)
	resp, err := app2.Test(req, -1)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	csvBody := string(b)
	if resp.StatusCode != 200 || !strings.HasPrefix(csvBody, "id,at,actor,vault,action,target,origin,ip_hash\n") || !strings.Contains(csvBody, "vault.create") {
		t.Fatalf("csv: %d %s", resp.StatusCode, csvBody)
	}
	if strings.Contains(csvBody, "note.") || strings.Contains(csvBody, "Segredo") {
		t.Fatalf("csv filter or content leak: %s", csvBody)
	}
	// Exports are audited with their filters.
	var p string
	if err := e.pool.QueryRow(e.ctx, `SELECT payload::text FROM audit_log WHERE action = $1 ORDER BY id DESC LIMIT 1`, retention.ActionAuditExport).Scan(&p); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(p, `"action": "vault.*"`) || !strings.Contains(p, `"format": "csv"`) {
		t.Fatalf("export audit payload: %s", p)
	}
	if e.countAction(retention.ActionAuditExport) != 2 {
		t.Fatalf("exports audited: %d (the refused one must not count)", e.countAction(retention.ActionAuditExport))
	}
}

// §16.3: the account export carries the enterprise data; erasure removes
// the memberships and keeps history rows without the user.
func TestLGPD_EnterpriseExportAndErase(t *testing.T) {
	e := newEnt(t)
	g := e.group("people", nil)
	e.join(g, "bob", "member")
	vault := e.book("alice", map[string]any{})
	e.exec(`INSERT INTO vault_members (vault_id, user_id, role_id, invited_by) VALUES ($1, $2, $3, $4)`,
		vault, e.id("bob"), e.roleID("alice", vault, "Viewer"), e.id("alice"))
	e.exec(`INSERT INTO invites (token, vault_id, inviter_user_id, role_id, expires_at, invitee_user_id) VALUES ('tok-e7-a', $1, $2, $3, NOW() + INTERVAL '1 day', $4)`,
		vault, e.id("alice"), e.roleID("alice", vault, "Viewer"), e.id("bob"))
	// bob's own export.
	r := e.do("bob", "GET", "/api/users/me/export", nil)
	if r.status != 200 {
		t.Fatalf("export: %d %s", r.status, r.raw)
	}
	zr, err := zip.NewReader(bytes.NewReader([]byte(r.raw)), int64(len(r.raw)))
	if err != nil {
		t.Fatalf("zip: %v", err)
	}
	var ent map[string]any
	for _, f := range zr.File {
		if f.Name == "enterprise.json" {
			rc, _ := f.Open()
			_ = json.NewDecoder(rc).Decode(&ent)
			rc.Close()
		}
	}
	if ent == nil {
		t.Fatal("no enterprise.json in the export")
	}
	b, _ := json.Marshal(ent)
	for _, want := range []string{`"org_role":{`, `"people"`, `"invited_by":"` + e.id("alice").String(), `"invites_received":[{`, `"access_history":[{`} {
		if !strings.Contains(string(b), want) {
			t.Fatalf("enterprise.json lacks %s: %s", want, b)
		}
	}
	// alice erases bob (admin erasure path, same as DELETE /api/users/me).
	app, tok := e.e7admin()
	if r := e.call(app, "Bearer "+tok, "DELETE", "/admin/v1/users/"+e.id("bob").String(), nil); r.status/100 != 2 {
		t.Fatalf("erase bob: %d %v", r.status, r.body)
	}
	for _, q := range []string{
		`SELECT count(*) FROM org_members WHERE user_id = $1`,
		`SELECT count(*) FROM group_members WHERE user_id = $1`,
		`SELECT count(*) FROM invites WHERE invitee_user_id = $1`,
		`SELECT count(*) FROM vault_members WHERE user_id = $1 OR invited_by = $1`,
		`SELECT count(*) FROM access_history WHERE subject_id = $1 OR actor_id = $1`,
		`SELECT count(*) FROM audit_log WHERE user_id = $1`,
	} {
		var n int
		if err := e.pool.QueryRow(e.ctx, q, e.id("bob")).Scan(&n); err != nil || n != 0 {
			t.Fatalf("%s: %d %v", q, n, err)
		}
	}
	var kept int
	_ = e.pool.QueryRow(e.ctx, `SELECT count(*) FROM access_history WHERE subject_kind = 'user' AND subject_id IS NULL`).Scan(&kept)
	if kept == 0 {
		t.Fatal("history rows of the erased user were deleted, not kept anonymous")
	}
	// alice (an inviter) can be erased too: her invites go with her.
	if r := e.call(app, "Bearer "+tok, "DELETE", "/admin/v1/users/"+e.id("alice").String()+"?delete_owned_vaults=true", nil); r.status/100 != 2 {
		t.Fatalf("erase alice: %d %v", r.status, r.body)
	}
}

// The prune is opt-in: unset or any value but "on" never starts it.
func TestRetention_PruneOffByDefault(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var logs bytes.Buffer
	for _, v := range []string{"", "off", "true", "1", "yes"} {
		env := func(string) string { return v }
		// A nil store: a started prune would use it after its first delay;
		// a disabled one must not even start.
		if startRetentionPrune(ctx, config{auditRetentionDays: 90}, zerolog.New(&logs), nil, env) {
			t.Fatalf("LUMI_AUDIT_PRUNE=%q started the prune", v)
		}
	}
	if !strings.Contains(logs.String(), "audit retention prune disabled") {
		t.Fatalf("no boot log line: %s", logs.String())
	}
	t.Setenv("LUMI_AUDIT_PRUNE", "")
	if pruneEnabled(os.Getenv) {
		t.Fatal("unset variable enables the prune")
	}
	if !pruneEnabled(func(string) string { return "ON" }) {
		t.Fatal("LUMI_AUDIT_PRUNE=on does not enable the prune")
	}
}

// §7.1: a book that was personal at any time in the window, or that no
// longer exists, shows no members; an instant before the history starts
// is unknown, not empty.
func TestAccessHistory_PersonalDeletedAndUnavailable(t *testing.T) {
	e := newEnt(t)
	app, tok := e.e7admin()
	hist := func(vault, at string) entResp {
		t.Helper()
		return e.call(app, "Bearer "+tok, "GET", "/admin/v1/access/history?vault="+vault+"&at="+at, nil)
	}
	vault := e.book("alice", map[string]any{})
	setKind := func(k string) {
		t.Helper()
		r := e.do("alice", "PATCH", "/api/vaults/"+vault, map[string]any{"kind": k})
		if r.status == 428 {
			e.stepUp("alice")
			r = e.do("alice", "PATCH", "/api/vaults/"+vault, map[string]any{"kind": k})
		}
		if r.status/100 != 2 {
			t.Fatalf("kind %s: %d %v", k, r.status, r.body)
		}
	}
	t0 := e.pgNow()
	setKind(domain.KindPersonal)
	t1 := e.pgNow()
	setKind(domain.KindStandard)
	t2 := e.pgNow()
	f := func(x time.Time) string { return x.UTC().Format(time.RFC3339Nano) }
	if r := hist(vault, f(t0)); r.status != 200 {
		t.Fatalf("standard at t0: %d %v", r.status, r.body)
	}
	for _, at := range []string{f(t1), t1.UTC().Format("2006-01-02")} {
		if r := hist(vault, at); r.status != 409 || r.str("error") != "book_kind" {
			t.Fatalf("personal in window %s: %d %v", at, r.status, r.body)
		}
	}
	if r := hist(vault, f(t2)); r.status != 200 {
		t.Fatalf("standard again at t2: %d %v", r.status, r.body)
	}
	// Before the history starts: 409 history_unavailable with the start.
	if r := hist(vault, "2000-01-01T00:00:00Z"); r.status != 409 || r.str("error") != "history_unavailable" || r.str("history_starts_at") == "" {
		t.Fatalf("before history: %d %v", r.status, r.body)
	}
	// A deleted book (personal or not) is 404.
	personal := e.book("bob", map[string]any{"kind": "personal"})
	e.exec(`DELETE FROM vaults WHERE id = $1`, personal)
	if r := hist(personal, f(t2)); r.status != 404 {
		t.Fatalf("deleted personal book: %d %v", r.status, r.body)
	}
}
