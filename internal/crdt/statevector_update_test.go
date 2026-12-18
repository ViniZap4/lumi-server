package crdt

import "testing"

// UpdateStateVector reads, from the update bytes alone, the clocks a doc
// reaches by applying it: for full states and for incremental updates,
// with surrogate pairs and deletions (E6 §14.5: a follower tracks what
// home sent it per note).
func TestUpdateStateVector_MatchesDoc(t *testing.T) {
	d := NewDoc()
	defer d.Close()
	var updates [][]byte
	for _, text := range []string{"hello", "hello wörld 😀", "hé 😀😀 x", "", "fin ✓"} {
		u, err := d.ApplyTextDiff(text, "t")
		if err != nil {
			t.Fatal(err)
		}
		updates = append(updates, u)
	}
	state, err := d.EncodeStateAsUpdate()
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := d.StateVectorV1()
	want, _ := DecodeStateVector(raw)
	got, err := UpdateStateVector(state)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Equal(want) {
		t.Fatalf("full state: got %v want %v", got, want)
	}
	acc := StateVector{}
	for _, u := range updates {
		sv, err := UpdateStateVector(u)
		if err != nil {
			t.Fatal(err)
		}
		acc.Merge(sv)
	}
	if !acc.Equal(want) {
		t.Fatalf("merged incremental: got %v want %v", acc, want)
	}
	back, err := DecodeStateVector(want.Encode())
	if err != nil || !back.Equal(want) {
		t.Fatalf("encode round trip: %v %v", back, err)
	}
}
