package notes

import (
	"strings"
	"testing"
)

// GET …/outline and …/structure serve the read planners without Yjs
// state, with an ETag over the note's epoch and state vector.
func TestOps_OutlineAndStructure(t *testing.T) {
	f := newOpsFixture(t)
	m := f.note("N", "markdown", "# Título\n\n- [ ] a\n")
	b := f.note("Q", "board", boardBody)
	c := f.note("C", "canvas", "")
	base := "/api/vaults/" + f.vault.ID.String() + "/notes/"

	r := f.do("GET", base+m.ID+"/outline", nil, nil)
	etag := r.header.Get("ETag")
	if r.status != 200 || etag == "" || !strings.Contains(string(r.raw), `"Título"`) {
		t.Fatalf("outline %d %s", r.status, r.raw)
	}
	if r := f.do("GET", base+m.ID+"/outline", nil, map[string]string{"If-None-Match": etag}); r.status != 304 {
		t.Fatalf("If-None-Match: %d", r.status)
	}
	f.setText(m.ID, "# Outro\n")
	if r := f.do("GET", base+m.ID+"/outline", nil, map[string]string{"If-None-Match": etag}); r.status != 200 || r.header.Get("ETag") == etag {
		t.Fatalf("changed note kept its ETag: %d", r.status)
	}

	if r := f.do("GET", base+b.ID+"/structure", nil, nil); r.status != 200 || !strings.Contains(string(r.raw), `"A fazer"`) {
		t.Fatalf("board structure %d %s", r.status, r.raw)
	}
	if r := f.do("GET", base+c.ID+"/structure", nil, nil); r.status != 200 || !strings.Contains(string(r.raw), `"nodes"`) {
		t.Fatalf("canvas structure %d %s", r.status, r.raw)
	}
	if r := f.do("GET", base+m.ID+"/structure", nil, nil); r.status != 422 || !strings.Contains(string(r.raw), `"wrong_kind"`) {
		t.Fatalf("markdown structure %d %s", r.status, r.raw)
	}
	if r := f.do("GET", base+"nada/outline", nil, nil); r.status != 404 {
		t.Fatalf("missing note %d", r.status)
	}
}
