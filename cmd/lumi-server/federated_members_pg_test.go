package main

import "testing"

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
