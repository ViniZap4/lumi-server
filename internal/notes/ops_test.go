package notes

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/specops/ops"
	"github.com/ViniZap4/lumi-server/internal/wsync"
)

const boardBody = "\n## A fazer\n\n- [ ] um\n- [ ] dois 😀\n\n## Feito\n\n- [x] tres\n"

func card(lane, line string, i int) map[string]any {
	return map[string]any{"lane": lane, "h": ops.Hash(line), "i": i}
}

func task(line string, n int) map[string]any {
	return map[string]any{"h": ops.Hash(line), "n": n}
}

// Happy path: a card move on a board and a task toggle on a markdown note
// in one request. Both apply, the origin is op:<session client>, the
// changeset id is on the log rows and in the response, the file mirrors.
func TestOps_HappyPath(t *testing.T) {
	f := newOpsFixture(t)
	b := f.note("Quadro", "board", boardBody)
	m := f.note("Inbox", "markdown", "# Hoje\n\n- [ ] comprar pão\n")

	r := f.ops(map[string]any{
		"idempotency_key": "01JF8Z5V9Q3W8T6Y2N4M7K1H0C",
		"ops": []any{
			op("card.move", b.ID, map[string]any{"card": card("A fazer", "- [ ] dois 😀", 1), "to_lane": "Feito"}),
			op("task.toggle", m.Path, map[string]any{"task": task("- [ ] comprar pão", 0), "checked": true}),
		},
	})
	if r.status != http.StatusOK {
		t.Fatalf("status %d: %s", r.status, r.raw)
	}
	if !strings.HasPrefix(r.body.ChangesetID, "cs_") || len(r.body.ChangesetID) != 29 {
		t.Fatalf("changeset id %q", r.body.ChangesetID)
	}
	if got := f.text(b.ID); !strings.HasSuffix(got, "## Feito\n\n- [x] tres\n- [ ] dois 😀\n") || strings.Count(got, "dois") != 1 {
		t.Fatalf("board %q", got)
	}
	if got := f.text(m.ID); got != "# Hoje\n\n- [x] comprar pão\n" {
		t.Fatalf("inbox %q", got)
	}
	if _, body := f.disk(m); body != "# Hoje\n\n- [x] comprar pão\n" {
		t.Fatalf("disk %q", body)
	}
	res := r.body.Results
	if len(res) != 2 || !res[0].OK || !res[1].OK || res[0].CRDTEpoch == "" || res[0].StateVector == "" {
		t.Fatalf("results %s", r.raw)
	}
	if res[0].Edits != nil {
		t.Fatal("edits without include_edits")
	}
	// The new card address chains without a read.
	addr, _ := json.Marshal(res[0].Result)
	if !strings.Contains(string(addr), `"lane":"Feito"`) {
		t.Fatalf("result %s", addr)
	}
	for _, note := range []string{b.ID, m.ID} {
		rows := f.yjs.opRows(note)
		if len(rows) != 1 || rows[0].OriginKind != "op:tui" || rows[0].ChangesetID != r.body.ChangesetID || rows[0].OriginUserID != f.user {
			t.Fatalf("%s rows %+v", note, rows)
		}
	}
	cs, err := f.store.GetChangeset(context.Background(), r.body.ChangesetID)
	if err != nil || cs.Origin != "op:tui" || len(cs.NoteIDs) != 2 {
		t.Fatalf("changeset %+v %v", cs, err)
	}
	if strings.Contains(string(cs.Ops), "comprar") {
		t.Fatalf("changeset ops carry text: %s", cs.Ops)
	}
}

// Origins come from the session's client kind, never from the body.
func TestOps_OriginFromSession(t *testing.T) {
	f := newOpsFixture(t)
	m := f.note("N", "markdown", "x\n")
	for _, client := range []string{"web", "apple", "cli", ""} {
		f.client = client
		r := f.ops(map[string]any{"ops": []any{op("note.append", m.ID, map[string]any{"text": "y"})}})
		if r.status != 200 {
			t.Fatalf("%s: %d %s", client, r.status, r.raw)
		}
		rows := f.yjs.opRows(m.ID)
		want := "op:" + client
		if client == "" {
			want = "op:cli"
		}
		if got := rows[len(rows)-1].OriginKind; got != want {
			t.Fatalf("client %q → origin %q", client, got)
		}
	}
	// "origin" in the body is not a field: refused, not honoured.
	r := f.ops(map[string]any{"origin": "ai:mcp", "ops": []any{op("note.append", m.ID, map[string]any{"text": "z"})}})
	if r.status != 422 || errCode(r) != "invalid_args" {
		t.Fatalf("origin in body: %d %s", r.status, r.raw)
	}
}

// Ops on one note are atomic: the second fails (stale address), nothing
// of the first is applied, both report.
func TestOps_GroupAtomic(t *testing.T) {
	f := newOpsFixture(t)
	m := f.note("N", "markdown", "- [ ] a\n- [ ] b\n")
	r := f.ops(map[string]any{"ops": []any{
		op("task.toggle", m.ID, map[string]any{"task": task("- [ ] a", 0)}),
		op("task.toggle", m.ID, map[string]any{"task": map[string]any{"h": "deadbeef", "n": 0}}),
	}})
	if r.status != http.StatusConflict || errCode(r) != "stale_address" {
		t.Fatalf("status %d %s", r.status, r.raw)
	}
	if got := resultCodes(r); !reflect.DeepEqual(got, []string{"stale_address", "stale_address"}) {
		t.Fatalf("codes %v", got)
	}
	if r.body.Results[0].Error.Details["aborted_by"] != float64(1) {
		t.Fatalf("aborted_by %v", r.body.Results[0].Error.Details)
	}
	if r.body.Results[1].Error.Details["fresh"] == nil {
		t.Fatal("stale_address without details.fresh")
	}
	if got := f.text(m.ID); got != "- [ ] a\n- [ ] b\n" {
		t.Fatalf("text changed %q", got)
	}
	if len(f.yjs.opRows(m.ID)) != 0 || r.body.ChangesetID != "" {
		t.Fatal("something was applied")
	}
}

// Ops on one note see the text the previous op left.
func TestOps_SequentialPlanning(t *testing.T) {
	f := newOpsFixture(t)
	m := f.note("N", "markdown", "- [ ] a\n")
	r := f.ops(map[string]any{"include_edits": true, "ops": []any{
		op("task.add", m.ID, map[string]any{"text": "b"}),
		op("task.toggle", m.ID, map[string]any{"task": task("- [ ] b", 0), "checked": true}),
	}})
	if r.status != 200 {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	if got := f.text(m.ID); got != "- [ ] a\n- [x] b\n" {
		t.Fatalf("text %q", got)
	}
	if r.body.Results[1].Edits == nil || len(*r.body.Results[1].Edits) != 1 {
		t.Fatalf("include_edits: %s", r.raw)
	}
	if rows := f.yjs.opRows(m.ID); len(rows) != 1 {
		t.Fatalf("%d update rows for one group", len(rows))
	}
}

// Across notes ops are not atomic: a failure on a later note leaves the
// earlier applied, and the answer is 207.
func TestOps_CrossNotePartial(t *testing.T) {
	f := newOpsFixture(t)
	a := f.note("A", "markdown", "- [ ] a\n")
	r := f.ops(map[string]any{"ops": []any{
		op("task.toggle", a.ID, map[string]any{"task": task("- [ ] a", 0)}),
		op("task.toggle", "nao-existe", map[string]any{"task": task("- [ ] a", 0)}),
	}})
	if r.status != http.StatusMultiStatus || r.body.ChangesetID == "" {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	if got := resultCodes(r); !reflect.DeepEqual(got, []string{"ok", "not_found"}) {
		t.Fatalf("codes %v", got)
	}
	if f.text(a.ID) != "- [x] a\n" {
		t.Fatal("first note not applied")
	}
}

func TestOps_DryRun(t *testing.T) {
	f := newOpsFixture(t)
	m := f.note("N", "markdown", "- [ ] a\n")
	r := f.ops(map[string]any{"dry_run": true, "idempotency_key": "k1", "ops": []any{
		op("task.toggle", m.ID, map[string]any{"task": task("- [ ] a", 0)}),
	}})
	if r.status != 200 || !r.body.DryRun || r.body.ChangesetID != "" {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	e := r.body.Results[0].Edits
	if e == nil || len(*e) != 1 || (*e)[0] != (ops.WireEdit{From: 3, To: 4, Insert: "x"}) {
		t.Fatalf("edits %s", r.raw)
	}
	if f.text(m.ID) != "- [ ] a\n" || len(f.yjs.opRows("")) != 0 {
		t.Fatal("dry run applied")
	}
	if len(f.store.reqs) != 0 {
		t.Fatal("dry run recorded an idempotency key")
	}
}

func TestOps_Reads(t *testing.T) {
	f := newOpsFixture(t)
	b := f.note("Quadro", "board", boardBody)
	r := f.ops(map[string]any{"ops": []any{op("board.read", b.Path, map[string]any{})}})
	if r.status != 200 || r.body.ChangesetID != "" {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	if !strings.Contains(string(r.raw), `"title":"A fazer"`) {
		t.Fatalf("board.read %s", r.raw)
	}
	// note.read by path without extension.
	r = f.ops(map[string]any{"ops": []any{op("note.read", "quadro", map[string]any{})}})
	if r.status != 200 || !strings.Contains(string(r.raw), "dois 😀") {
		t.Fatalf("%d %s", r.status, r.raw)
	}
}

func TestOps_ValidationErrors(t *testing.T) {
	f := newOpsFixture(t)
	m := f.note("N", "markdown", "- [ ] a\n")
	c := f.note("Mapa", "canvas", "")
	tooMany := make([]any, 101)
	for i := range tooMany {
		tooMany[i] = op("note.read", m.ID, map[string]any{})
	}
	cases := []struct {
		name   string
		req    any
		status int
		code   string
	}{
		{"no ops", map[string]any{"ops": []any{}}, 422, "invalid_args"},
		{"101 ops", map[string]any{"ops": tooMany}, 422, "invalid_args"},
		{"unknown op", map[string]any{"ops": []any{op("card.fly", m.ID, map[string]any{})}}, 422, "unknown_op"},
		{"search bad args", map[string]any{"ops": []any{op("search", "", map[string]any{"q": "a"})}}, 422, "invalid_args"},
		{"search with note", map[string]any{"ops": []any{op("search", m.ID, map[string]any{"query": "a"})}}, 422, "invalid_args"},
		{"bad args", map[string]any{"ops": []any{op("task.toggle", m.ID, map[string]any{"task": "a"})}}, 422, "invalid_args"},
		{"extra arg", map[string]any{"ops": []any{op("task.toggle", m.ID, map[string]any{"task": task("- [ ] a", 0), "x": 1})}}, 422, "invalid_args"},
		{"missing note", map[string]any{"ops": []any{op("task.toggle", "", map[string]any{"task": task("- [ ] a", 0)})}}, 422, "invalid_args"},
		{"immutable", map[string]any{"ops": []any{op("note.meta.set", m.ID, map[string]any{"set": map[string]any{"id": "x"}})}}, 422, "immutable_key"},
		{"bad json", `{"ops":[`, 422, "invalid_args"},
		{"bad key", map[string]any{"idempotency_key": "has space", "ops": []any{op("note.read", m.ID, map[string]any{})}}, 422, "invalid_args"},
		{"wrong kind", map[string]any{"ops": []any{op("task.toggle", c.ID, map[string]any{"task": task("- [ ] a", 0)})}}, 422, "wrong_kind"},
		{"not found", map[string]any{"ops": []any{op("note.read", "nada", map[string]any{})}}, 404, "not_found"},
		{"multi with note", map[string]any{"ops": []any{op("note.create", m.ID, map[string]any{"path": "x"})}}, 422, "invalid_args"},
	}
	for _, tc := range cases {
		r := f.do("POST", "/api/vaults/"+f.vault.ID.String()+"/ops", tc.req, nil)
		if r.status != tc.status || errCode(r) != tc.code {
			t.Errorf("%s: %d %s", tc.name, r.status, r.raw)
		}
	}
	// Validation runs before anything: a valid op next to an invalid one
	// is not applied.
	r := f.ops(map[string]any{"ops": []any{
		op("task.toggle", m.ID, map[string]any{"task": task("- [ ] a", 0)}),
		op("task.toggle", m.ID, map[string]any{"task": 7}),
	}})
	if r.status != 422 || f.text(m.ID) != "- [ ] a\n" {
		t.Fatalf("validation did not precede planning: %d", r.status)
	}
	// Body over 1 MiB.
	big := `{"ops":[{"op":"note.append","note":"n","args":{"text":"` + strings.Repeat("a", 1<<20) + `"}}]}`
	if r := f.do("POST", "/api/vaults/"+f.vault.ID.String()+"/ops", big, nil); r.status != 422 {
		t.Fatalf("1 MiB body: %d", r.status)
	}
}

func TestOps_LineageChanged(t *testing.T) {
	f := newOpsFixture(t)
	m := f.note("N", "markdown", "- [ ] a\n")
	r := f.ops(map[string]any{"ops": []any{
		map[string]any{"op": "task.toggle", "note": m.ID, "epoch": "e-old", "args": map[string]any{"task": task("- [ ] a", 0)}},
	}})
	if r.status != 409 || errCode(r) != "lineage_changed" || r.body.Results[0].Error.Details["crdt_epoch"] != m.CRDTEpoch {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	r = f.ops(map[string]any{"ops": []any{
		map[string]any{"op": "task.toggle", "note": m.ID, "epoch": m.CRDTEpoch, "args": map[string]any{"task": task("- [ ] a", 0)}},
	}})
	if r.status != 200 {
		t.Fatalf("matching epoch: %d %s", r.status, r.raw)
	}
}

func TestOps_Capabilities(t *testing.T) {
	f := newOpsFixture(t)
	m := f.note("N", "markdown", "- [ ] a\n")
	viewer := uuid.New()
	f.res.set(viewer, domain.Role{Name: "Viewer", Capabilities: domain.SeedRoles()["Viewer"]})
	hdr := map[string]string{"X-Test-User": viewer.String()}
	path := "/api/vaults/" + f.vault.ID.String() + "/ops"
	r := f.do("POST", path, map[string]any{"ops": []any{op("note.read", m.ID, map[string]any{})}}, hdr)
	if r.status != 200 {
		t.Fatalf("viewer read: %d %s", r.status, r.raw)
	}
	r = f.do("POST", path, map[string]any{"ops": []any{
		op("note.read", m.ID, map[string]any{}),
		op("task.toggle", m.ID, map[string]any{"task": task("- [ ] a", 0)}),
	}}, hdr)
	if r.status != 403 || errCode(r) != "forbidden" || r.body.Error.Details["capability"] != "note.edit" {
		t.Fatalf("viewer write: %d %s", r.status, r.raw)
	}
	// An editor without note.create cannot create.
	editorNoCreate := uuid.New()
	f.res.set(editorNoCreate, domain.Role{Capabilities: domain.CapabilitySet{domain.CapNoteRead, domain.CapNoteEdit}})
	r = f.do("POST", path, map[string]any{"ops": []any{op("note.create", "", map[string]any{"path": "x"})}},
		map[string]string{"X-Test-User": editorNoCreate.String()})
	if r.status != 403 || errCode(r) != "forbidden" {
		t.Fatalf("create without note.create: %d %s", r.status, r.raw)
	}
	// A non-member is refused by the route guard (note.read).
	r = f.do("POST", path, map[string]any{"ops": []any{op("note.read", m.ID, map[string]any{})}},
		map[string]string{"X-Test-User": uuid.New().String()})
	if r.status != 403 {
		t.Fatalf("non-member: %d", r.status)
	}
	if f.text(m.ID) != "- [ ] a\n" {
		t.Fatal("refused write applied")
	}
}

func TestOps_MirrorAndSealed(t *testing.T) {
	f := newOpsFixture(t)
	m := f.note("N", "markdown", "- [ ] a\n")
	write := map[string]any{"ops": []any{op("task.toggle", m.ID, map[string]any{"task": task("- [ ] a", 0)})}}
	read := map[string]any{"ops": []any{op("note.outline", m.ID, map[string]any{})}}

	f.res.set(f.user, domain.Role{Name: "Editor", Capabilities: domain.SeedRoles()["Editor"]}.ClampToMirror())
	if r := f.ops(write); r.status != 403 || errCode(r) != "mirror_read_only" {
		t.Fatalf("mirror write: %d %s", r.status, r.raw)
	}
	if r := f.ops(read); r.status != 200 {
		t.Fatalf("mirror read: %d %s", r.status, r.raw)
	}
	f.res.set(f.user, domain.Role{Name: "Editor", Capabilities: domain.SeedRoles()["Editor"]})
	f.sealed = true
	for _, req := range []map[string]any{write, read} {
		if r := f.ops(req); r.status != 409 || errCode(r) != "sealed_client_only" {
			t.Fatalf("sealed: %d %s", r.status, r.raw)
		}
	}
	if f.text(m.ID) != "- [ ] a\n" {
		t.Fatal("refused write applied")
	}
}

func TestOps_Idempotency(t *testing.T) {
	f := newOpsFixture(t)
	m := f.note("N", "markdown", "x\n")
	req := map[string]any{"idempotency_key": "01JF8Z5V9Q3W8T6Y2N4M7K1H0C", "ops": []any{op("note.append", m.ID, map[string]any{"text": "y"})}}
	first := f.ops(req)
	if first.status != 200 {
		t.Fatalf("%d %s", first.status, first.raw)
	}
	second := f.ops(req)
	if second.status != 200 || second.header.Get("Idempotent-Replayed") != "true" || second.body.ChangesetID != first.body.ChangesetID {
		t.Fatalf("replay: %d %s", second.status, second.raw)
	}
	if got := f.text(m.ID); strings.Count(got, "y") != 1 {
		t.Fatalf("applied twice: %q", got)
	}
	// Same key, different request.
	req2 := map[string]any{"idempotency_key": "01JF8Z5V9Q3W8T6Y2N4M7K1H0C", "ops": []any{op("note.append", m.ID, map[string]any{"text": "z"})}}
	if r := f.ops(req2); r.status != 422 || errCode(r) != "idempotency_mismatch" {
		t.Fatalf("mismatch: %d %s", r.status, r.raw)
	}
	// Key order in args does not change the request hash.
	reqA := map[string]any{"idempotency_key": "k-order", "ops": []any{op("task.add", m.ID, json.RawMessage(`{"text":"t","checked":true}`))}}
	reqB := map[string]any{"idempotency_key": "k-order", "ops": []any{op("task.add", m.ID, json.RawMessage(`{"checked":true,"text":"t"}`))}}
	if r := f.ops(reqA); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	if r := f.ops(reqB); r.status != 200 || r.header.Get("Idempotent-Replayed") != "true" {
		t.Fatalf("canonical hash: %d %s", r.status, r.raw)
	}
	// A failed request (nothing applied) is not recorded: a retry runs.
	bad := map[string]any{"idempotency_key": "k-fail", "ops": []any{op("task.toggle", m.ID, map[string]any{"task": map[string]any{"h": "deadbeef", "n": 0}})}}
	if r := f.ops(bad); r.status != 409 {
		t.Fatalf("%d", r.status)
	}
	if _, ok := f.store.reqs[f.user.String()+"/k-fail"]; ok {
		t.Fatal("failed request kept its key")
	}
	// Generated ids derive from the key: a canvas node added twice with
	// the same key/index gets the same id.
	c := f.note("Mapa", "canvas", "")
	add := func(key string) string {
		r := f.ops(map[string]any{"idempotency_key": key, "dry_run": true, "ops": []any{op("canvas.node.add", c.ID, map[string]any{"type": "text", "text": "oi"})}})
		b, _ := json.Marshal(r.body.Results[0].Result)
		return string(b)
	}
	if a, b := add("same"), add("same"); a != b {
		t.Fatalf("ids differ for one key: %s %s", a, b)
	}
}

func TestOps_RateLimit(t *testing.T) {
	f := newOpsFixture(t)
	// A frozen clock: the buckets refill at 10 tokens/s, and a slow -race
	// run could otherwise refill one between draining and the next request.
	frozen := time.Now()
	f.svc.now = func() time.Time { return frozen }
	m := f.note("N", "markdown", "x\n")
	batch := make([]any, 100)
	for i := range batch {
		batch[i] = op("note.read", m.ID, map[string]any{})
	}
	if r := f.ops(map[string]any{"ops": batch}); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	r := f.ops(map[string]any{"ops": batch[:21]})
	if r.status != http.StatusTooManyRequests || errCode(r) != "rate_limited" || r.header.Get("Retry-After") == "" {
		t.Fatalf("%d %s %v", r.status, r.raw, r.header)
	}
	if r := f.ops(map[string]any{"ops": batch[:20]}); r.status != 200 {
		t.Fatalf("within the budget: %d", r.status)
	}
	// The vault limit counts every member.
	other := uuid.New()
	f.res.set(other, domain.Role{Capabilities: domain.SeedRoles()["Editor"]})
	lim := f.svc.ops.vaultLim
	if ok, _ := lim.take(f.vault.ID.String(), 600-120); !ok {
		t.Fatal("vault bucket")
	}
	r = f.do("POST", "/api/vaults/"+f.vault.ID.String()+"/ops", map[string]any{"ops": batch[:1]}, map[string]string{"X-Test-User": other.String()})
	if r.status != 429 {
		t.Fatalf("vault limit: %d", r.status)
	}
}

// A live subscriber sees an op as one ordinary remote update.
func TestOps_BroadcastToLivePeer(t *testing.T) {
	f := newOpsFixture(t)
	m := f.note("N", "markdown", "- [ ] a\n- [ ] b\n")
	sub := &wsync.Subscriber{UserID: uuid.New(), Out: make(chan []byte, 16), Done: make(chan struct{})}
	room, err := f.hub.Join(context.Background(), f.vault.ID, m.ID, sub)
	if err != nil {
		t.Fatal(err)
	}
	defer f.hub.Leave(room, sub)
	r := f.ops(map[string]any{"ops": []any{
		op("task.toggle", m.ID, map[string]any{"task": task("- [ ] a", 0)}),
		op("task.toggle", m.ID, map[string]any{"task": task("- [ ] b", 0)}),
	}})
	if r.status != 200 {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	expectBroadcast(t, sub)
	select {
	case <-sub.Out:
		t.Fatal("two frames for one group")
	case <-time.After(50 * time.Millisecond):
	}
}

func TestOps_MetaSet(t *testing.T) {
	f := newOpsFixture(t)
	m := f.note("Nota", "markdown", "corpo\n")
	r := f.ops(map[string]any{"ops": []any{op("note.meta.set", m.ID, map[string]any{"set": map[string]any{"status": "ativo", "title": "Novo"}})}})
	if r.status != 200 {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	front, body := f.disk(m)
	if front["status"] != "ativo" || front["title"] != "Novo" || body != "corpo\n" {
		t.Fatalf("front %v body %q", front, body)
	}
	if n, _ := f.svc.Get(context.Background(), f.vault.ID, m.ID); n.Title != "Novo" {
		t.Fatalf("row title %q", n.Title)
	}
	// Revert restores the previous values.
	rv := f.revert(r.body.ChangesetID)
	if rv.status != 200 {
		t.Fatalf("revert %d %s", rv.status, rv.raw)
	}
	front, _ = f.disk(m)
	if _, has := front["status"]; has || front["title"] != "Nota" {
		t.Fatalf("after revert %v", front)
	}
}

// lane.setWip on a board writes lumi-wip through the meta path.
func TestOps_BoardWip(t *testing.T) {
	f := newOpsFixture(t)
	b := f.note("Quadro", "board", boardBody)
	r := f.ops(map[string]any{"ops": []any{op("lane.setWip", b.ID, map[string]any{"lane": "A fazer", "limit": 3})}})
	if r.status != 200 {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	front, _ := f.disk(b)
	wip, _ := json.Marshal(jsonMeta(front)["lumi-wip"])
	if string(wip) != `{"A fazer":3}` || front["kanban-plugin"] != "board" {
		t.Fatalf("front %v", front)
	}
}

// board.settings.set writes the Obsidian Kanban settings block in the
// body (only the edited key), is idempotent, and reverts.
func TestOps_BoardSettings(t *testing.T) {
	f := newOpsFixture(t)
	body := boardBody + "\n\n%% kanban:settings\n```\n{\"kanban-plugin\":\"board\",\"lane-width\":272}\n```\n%%\n"
	b := f.note("Quadro", "board", body)
	set := func(v bool) httpResp {
		return f.ops(map[string]any{"ops": []any{op("board.settings.set", b.ID, map[string]any{"key": "show-checkboxes", "value": v})}})
	}
	r := set(true)
	if r.status != 200 {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	want := strings.Replace(body, `"lane-width":272}`, `"lane-width":272,"show-checkboxes":true}`, 1)
	if got := f.text(b.ID); got != want {
		t.Fatalf("text %q", got)
	}
	if _, disk := f.disk(b); disk != want {
		t.Fatalf("disk %q", disk)
	}
	if again := set(true); again.status != 200 || f.text(b.ID) != want {
		t.Fatalf("not idempotent: %d %s", again.status, again.raw)
	}
	if rv := f.revert(r.body.ChangesetID); rv.status != 200 {
		t.Fatalf("revert %d %s", rv.status, rv.raw)
	}
	if got := f.text(b.ID); got != body {
		t.Fatalf("after revert %q", got)
	}
	bad := f.ops(map[string]any{"ops": []any{op("board.settings.set", b.ID, map[string]any{"key": "lane-width", "value": 300})}})
	if bad.status == 200 {
		t.Fatalf("lane-width accepted: %s", bad.raw)
	}
}
