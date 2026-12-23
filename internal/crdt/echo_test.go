package crdt

import (
	"bytes"
	"fmt"
	"math/rand"
	"testing"
	"time"
)

func uv(b []byte, vs ...uint64) []byte {
	for _, v := range vs {
		b = appendVarUint(b, v)
	}
	return b
}

func stateOf(t testing.TB, d *Doc) []byte {
	t.Helper()
	b, err := d.EncodeStateAsUpdate()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func hasNews(t testing.TB, d *Doc, update []byte) bool {
	t.Helper()
	news, err := d.HasNews(update)
	if err != nil {
		t.Fatalf("HasNews(%x): %v", update[:min(len(update), 40)], err)
	}
	return news
}

// What Yjs itself encodes is no news to a document that has it, and is to an empty one.
func TestHasNews_YjsUpdates(t *testing.T) {
	for name, h := range yjsUpdates {
		u := mustHex(t, h)
		if checkUpdateV1(u) != nil {
			continue
		}
		d, err := LoadDoc(u)
		if err != nil {
			t.Fatal(err)
		}
		if hasNews(t, d, u) || hasNews(t, d, stateOf(t, d)) {
			t.Errorf("%s: an echo is news", name)
		}
		d.Close()
		empty := NewDoc()
		if !hasNews(t, empty, u) {
			t.Errorf("%s: no news to an empty document", name)
		}
		empty.Close()
	}
}

// Everything a reader may not send, against a document of client 7: "abcdef" with
// "cd" deleted.
func TestHasNews_RefusesWhatIsNew(t *testing.T) {
	d := newDocWithID(7)
	defer d.Close()
	for _, text := range []string{"abcdef", "abef"} {
		if _, err := d.ApplyTextDiff(text, ""); err != nil {
			t.Fatal(err)
		}
	}
	item := func(client, clock uint64, text string) []byte {
		b := uv(nil, 1, 1, client, clock)
		b = append(b, 4, 1, 7)
		b = append(b, "content"...)
		b = uv(b, uint64(len(text)))
		return append(append(b, text...), 0)
	}
	for _, c := range []struct {
		name   string
		update []byte
		want   bool
	}{
		{"nothing", []byte{0, 0}, false},
		{"nothing, then bytes that nobody reads", []byte{0, 0, 9, 9, 9}, false},
		{"nothing, written long", []byte{0x80, 0, 0}, false},
		{"its item", item(7, 0, "abcdef"), false},
		{"part of its item", item(7, 2, "cd"), false},
		{"its item and more", item(7, 4, "efg"), true},
		{"after its item", item(7, 6, "g"), true},
		{"after a gap", item(7, 9, "g"), true},
		{"an unknown author", item(8, 0, "x"), true},
		{"an unknown author, nothing in it", item(8, 0, ""), true},
		{"a group without blocks", []byte{1, 0, 7, 0, 0}, true},
		{"a clock that wraps in 32 bits", item(7, 1<<32, "a"), true},
		{"a clock that wraps in 64 bits", item(7, 1<<64-1, "ab"), true},
		{"its delete", []byte{0, 1, 7, 1, 2, 2}, false},
		{"part of its delete", []byte{0, 1, 7, 2, 3, 1, 2, 1}, false},
		{"a delete of nothing", []byte{0, 1, 7, 1, 4, 0}, false},
		{"a wider delete", []byte{0, 1, 7, 1, 2, 3}, true},
		{"another delete", []byte{0, 1, 7, 1, 0, 1}, true},
		{"a delete of what is not there", []byte{0, 1, 7, 1, 6, 1}, true},
		{"a delete of an unknown client", []byte{0, 1, 8, 1, 0, 1}, true},
		{"a delete of nothing of an unknown client", []byte{0, 1, 8, 1, 0, 0}, true},
	} {
		got, err := d.HasNews(c.update)
		if err == nil && got != c.want {
			t.Errorf("%s: news %v, want %v", c.name, got, c.want)
		}
		// Out of range is refused by the wire guard or is news: closed either way.
		if err != nil && !c.want {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// An update that waits for another one is part of what a reader gets, and of what its
// client sends back.
func TestHasNews_WaitingUpdates(t *testing.T) {
	src := newDocWithID(7)
	defer src.Close()
	step := func(text string) []byte {
		t.Helper()
		u, err := src.ApplyTextDiff(text, "")
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	_ = step("one ")
	late := step("one two ")
	del := step("one t")

	d := NewDoc()
	defer d.Close()
	for _, u := range [][]byte{late, del} {
		if err := d.ApplyUpdate(u); err != nil {
			t.Fatal(err)
		}
	}
	if p, err := d.HasPending(); err != nil || !p {
		t.Fatalf("nothing waits: %v", err)
	}
	reader, err := LoadDoc(stateOf(t, d))
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	for _, u := range [][]byte{late, del, stateOf(t, reader)} {
		if hasNews(t, d, u) {
			t.Errorf("a reader's echo of what waits is news: %x", u)
		}
	}
	if !hasNews(t, d, stateOf(t, src)) {
		t.Error("the missing item is no news")
	}
}

// integrates is the slow answer: yrs takes the update into a copy.
func integrates(t testing.TB, d *Doc, update []byte) bool {
	t.Helper()
	probe, err := LoadDoc(stateOf(t, d))
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Close()
	changed, err := probe.ApplyUpdateChanged(update)
	if err != nil {
		t.Fatal(err)
	}
	return changed
}

// Random edits of three replicas that sync now and then: the answer is the one yrs
// gives, and what a replica got from the document is never news to it.
func TestHasNews_AgreesWithYrs(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for round := 0; round < 30; round++ {
		d := newDocWithID(1)
		reader := newDocWithID(2)
		editors := []*Doc{newDocWithID(3), newDocWithID(1 << 31), newDocWithID(1<<33 + 5)}
		for step := 0; step < 25; step++ {
			e := editors[rng.Intn(len(editors))]
			before, _ := e.StateVectorV1()
			text, _ := e.Text()
			at := rng.Intn(len([]rune(text)) + 1)
			r := []rune(text)
			switch end := min(len(r), at+rng.Intn(4)); rng.Intn(3) {
			case 0:
				text = string(r[:at]) + string(r[end:])
			default:
				text = string(r[:at]) + fmt.Sprintf("%dé😀", step) + string(r[at:])
			}
			if _, err := e.ApplyTextDiff(text, ""); err != nil {
				t.Fatal(err)
			}
			for _, u := range [][]byte{stateOf(t, e), must(e.EncodeDiffSince(before))} {
				if got, want := hasNews(t, d, u), integrates(t, d, u); got != want {
					t.Fatalf("round %d step %d: news %v, yrs %v (%x)", round, step, got, want, u)
				}
			}
			if rng.Intn(2) == 0 {
				if err := d.ApplyUpdate(stateOf(t, e)); err != nil {
					t.Fatal(err)
				}
			}
			if rng.Intn(3) == 0 {
				sv, _ := reader.StateVectorV1()
				if err := reader.ApplyUpdate(must(d.EncodeDiffSince(sv))); err != nil {
					t.Fatal(err)
				}
				_ = e.ApplyUpdate(stateOf(t, d))
			}
			old := must(NewDoc().StateVectorV1())
			if hasNews(t, d, must(reader.EncodeDiffSince(old))) {
				t.Fatalf("round %d step %d: an echo is news", round, step)
			}
			sv, _ := d.StateVectorV1()
			if hasNews(t, d, must(reader.EncodeDiffSince(sv))) {
				t.Fatalf("round %d step %d: the answer to SyncStep1 is news", round, step)
			}
		}
		for _, x := range append(editors, d, reader) {
			x.Close()
		}
	}
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}

// quick fails when fn needs far longer than work that grows with the size does; the
// hostile shapes below took yrs 10 times that and more.
func quick(t *testing.T, fn func()) {
	t.Helper()
	start := time.Now()
	fn()
	took := time.Since(start)
	t.Logf("%v", took)
	if took > 3*time.Second {
		t.Errorf("took %v", took)
	}
}

// authorsAtOnePlace is n clients that each insert one character at the start of the
// text: yrs compares each with all before it.
func authorsAtOnePlace(n int) []byte {
	b := uv(nil, uint64(n))
	for i := 0; i < n; i++ {
		b = uv(b, 1, uint64(1000+i), 0)
		b = append(b, "\x04\x01\x07content\x01a"...)
	}
	return append(b, 0)
}

func TestHasNews_CostOfHostileUpdates(t *testing.T) {
	d := newDocWithID(7)
	defer d.Close()
	if _, err := d.ApplyTextDiff(string(bytes.Repeat([]byte("a"), 400_000)), ""); err != nil {
		t.Fatal(err)
	}
	authors := authorsAtOnePlace(50_000)
	deletes := uv(nil, 0, 1, 7, 200_000)
	for i := uint64(0); i < 200_000; i++ {
		deletes = uv(deletes, 2*(200_000-1-i), 1)
	}
	for name, u := range map[string][]byte{"authors": authors, "deletes": deletes} {
		t.Run(name, func(t *testing.T) {
			if len(u) > 1<<20 {
				t.Fatalf("%d bytes do not fit a frame", len(u))
			}
			quick(t, func() {
				if !hasNews(t, d, u) {
					t.Error("no news")
				}
			})
		})
	}
}

// Clients that the document does not have, chosen so that yrs keeps them in one place,
// never reach it, and the answer is the same without them.
func TestEncodeDiffSince_ForeignClients(t *testing.T) {
	d := newDocWithID(7)
	defer d.Close()
	for _, text := range []string{"abcdef", "abef", "abefgh"} {
		if _, err := d.ApplyTextDiff(text, ""); err != nil {
			t.Fatal(err)
		}
	}
	for clock := uint64(1); clock <= 9; clock++ {
		want := must(d.encodeDiffSince(StateVector{7: clock}.Encode()))
		if got := must(d.EncodeDiffSince(uv(nil, 3, 5, 1, 7, clock, 9, 4))); !bytes.Equal(got, want) {
			t.Errorf("since %d: %x, want %x", clock, got, want)
		}
	}
	if got, want := must(d.EncodeDiffSince([]byte{1, 7, 0})), stateOf(t, d); !bytes.Equal(got, want) {
		t.Errorf("since clock 0: %x, want %x", got, want)
	}
	for _, bad := range [][]byte{{0xff, 0xff, 0xff, 0xff, 0x0f}, {1, 7}, {1, 7, 1, 0}, uv(nil, 1, 1<<53+7, 6), uv(nil, 1, 7, 1<<32+1)} {
		if _, err := d.EncodeDiffSince(bad); err == nil {
			t.Errorf("%x was answered", bad)
		}
	}
	const n = 110_000
	sv := uv(nil, n)
	for i := uint64(1); i <= n; i++ {
		sv = uv(sv, i<<34, 1)
	}
	if len(sv) > 1<<20 {
		t.Fatalf("%d bytes do not fit a frame", len(sv))
	}
	quick(t, func() {
		if got, want := must(d.EncodeDiffSince(sv)), stateOf(t, d); !bytes.Equal(got, want) {
			t.Errorf("%x, want %x", got, want)
		}
	})
}
