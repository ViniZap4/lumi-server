package crdt

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/rand"
	"sort"
	"strings"
	"testing"
)

// repeatBase is a document whose items have a fixed author.
func repeatBase(t *testing.T, client uint64, text string) (*Doc, []byte) {
	t.Helper()
	d := newDocWithID(client)
	t.Cleanup(func() { _ = d.Close() })
	if _, err := d.ApplyTextDiff(text, "seed"); err != nil {
		t.Fatal(err)
	}
	state, err := d.EncodeStateAsUpdate()
	if err != nil {
		t.Fatal(err)
	}
	return d, state
}

func repeatable(t *testing.T, scope string, base []byte, text string, live *Doc) ThreeWayResult {
	t.Helper()
	res, err := ThreeWayUpdateRepeatable(scope, base, text, live)
	if err != nil {
		t.Fatal(err)
	}
	if res.Client == 0 || res.Client > MaxClientID32 {
		t.Fatalf("client id %d is not one every client decodes", res.Client)
	}
	return res
}

// author inserts text at the end of d as client.
func author(t *testing.T, d *Doc, client uint64, text string) {
	t.Helper()
	state, err := d.EncodeStateAsUpdate()
	if err != nil {
		t.Fatal(err)
	}
	res, err := threeWay(client, state, textOf(t, d)+text)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.ApplyUpdate(res.Update); err != nil {
		t.Fatal(err)
	}
}

// The same request twice is one edit, whatever others did in between.
func TestThreeWayRepeat_IsOneEdit(t *testing.T) {
	for _, foreign := range []bool{false, true} {
		live, base := repeatBase(t, 7, "one\ntwo\nthree\n")
		const edited = "ONE\ntwo\nthree and a half 😀\nfour\n"
		first := repeatable(t, "n", base, edited, live)
		if err := live.ApplyUpdate(first.Update); err != nil {
			t.Fatal(err)
		}
		if foreign {
			if _, err := live.ApplyTextDiff("zero\n"+textOf(t, live), "web"); err != nil {
				t.Fatal(err)
			}
			if _, err := live.ApplyTextDiff("zero\nONE\ntwo\nthree\nfour\n", "web"); err != nil { // part of the edit is gone again
				t.Fatal(err)
			}
		}
		want := textOf(t, live)
		again := repeatable(t, "n", base, edited, live)
		if again.Client != first.Client || again.End != first.End {
			t.Fatalf("ids %d:%d, then %d:%d", first.Client, first.End, again.Client, again.End)
		}
		changed, err := live.ApplyUpdateChanged(again.Update)
		if err != nil {
			t.Fatal(err)
		}
		if got := textOf(t, live); changed || got != want {
			t.Errorf("foreign=%v: changed=%v\n got %q\nwant %q", foreign, changed, got, want)
		}
	}
}

// Every part of the request counts, and no two parts run into each other.
func TestThreeWayRepeat_IDsDiffer(t *testing.T) {
	seen := map[uint64]string{}
	add := func(name string, id uint64) {
		t.Helper()
		if other, ok := seen[id]; ok {
			t.Errorf("%s and %s share the id %d", name, other, id)
		}
		seen[id] = name
	}
	add("plain", repeatableClientID("n", []byte("base"), "text", 0))
	add("scope", repeatableClientID("m", []byte("base"), "text", 0))
	add("base", repeatableClientID("n", []byte("bas"), "text", 0))
	add("shifted", repeatableClientID("n", []byte("bas"), "etext", 0))
	add("shifted scope", repeatableClientID("nb", []byte("ase"), "text", 0))
	add("attempt", repeatableClientID("n", []byte("base"), "text", 1))
	for i := range 2000 { // 2000 of 2^32: a repeat here is a fault of the hash input
		add(fmt.Sprint("text ", i), repeatableClientID("n", []byte("base"), fmt.Sprint("text ", i), 0))
	}
}

// An id that has another content is never used: not one from the base, not one
// that came into the live document since, not an alias of a large one.
func TestThreeWayRepeat_PassesOverTakenIDs(t *testing.T) {
	const edited = "seed, edited"
	t.Run("live", func(t *testing.T) {
		live, base := repeatBase(t, 7, "seed")
		taken := repeatableClientID("n", base, edited, 0)
		author(t, live, taken, "!!")
		res := repeatable(t, "n", base, edited, live)
		if res.Client != repeatableClientID("n", base, edited, 1) {
			t.Fatalf("used %d (taken %d)", res.Client, taken)
		}
		if err := live.ApplyUpdate(res.Update); err != nil {
			t.Fatal(err)
		}
		want := textOf(t, live)
		again := repeatable(t, "n", base, edited, live)
		if changed, err := live.ApplyUpdateChanged(again.Update); err != nil || changed || textOf(t, live) != want {
			t.Fatalf("again: %v %v %q", changed, err, textOf(t, live))
		}
	})
	t.Run("base", func(t *testing.T) {
		live, base := repeatBase(t, 7, "seed")
		res, err := threeWay(7, base, edited)
		if err != nil {
			t.Fatal(err)
		}
		if _, used := res.BaseSV[res.Client]; !used {
			t.Fatal("the base's own author is not in its vector: the check finds nothing")
		}
		if free, err := live.freeFor(ThreeWayResult{Client: 7, End: 99}); err != nil || free {
			t.Fatalf("free %v, %v", free, err)
		}
	})
	t.Run("alias", func(t *testing.T) {
		const large = 1<<40 + 12345
		live, _ := repeatBase(t, large, "seed")
		if free, err := live.freeFor(ThreeWayResult{Client: Alias32(large), End: 3}); err != nil || free {
			t.Fatalf("free %v, %v", free, err)
		}
		if free, err := live.freeFor(ThreeWayResult{Client: Alias32(large) + 1, End: 3}); err != nil || !free {
			t.Fatalf("another id: free %v, %v", free, err)
		}
	})
}

const goldenHow = "the same request now gives other items under the same client id. A repeat that spans the server's update " +
	"would then be mistaken for the first one, or corrupt the document. If the change is wanted (the diff, how hunks are applied, yrs), " +
	"change threeWayIDVersion together with these values; a repeat across that one update adds the text twice"

// What the server makes of one request must stay the same from one release to
// the next: a client may send it to the old server and repeat it to the new one.
func TestThreeWayRepeat_Golden(t *testing.T) {
	live, base := repeatBase(t, 7, "one\ntwo\nthree\nfour\n")
	res := repeatable(t, "vault/note/user", base, "ONE\ntwo\n2.5 😀\nthree\nfour!\n", live)
	const wantID = uint64(1864716194)
	const wantUpdate = "0103a29f95f90600c4071107120121c40707070809322e3520f09f98800ac407020703034f4e450107010003"
	if got := hex.EncodeToString(res.Update); res.Client != wantID || got != wantUpdate {
		t.Errorf("client %d, update %s: %s", res.Client, got, goldenHow)
	}

	// Many edits: repeated lines, several hunks, inserts at both ends.
	rnd := rand.New(rand.NewSource(1))
	text := func() string {
		words := []string{"a\n", "a\n", "b\n", "é\n", "😀 x\n", "\n", "tail", "- [ ] t\n"}
		var b strings.Builder
		for range rnd.Intn(12) {
			b.WriteString(words[rnd.Intn(len(words))])
		}
		return b.String()
	}
	all := sha256.New()
	for range 300 {
		live, base := repeatBase(t, 7, text())
		res := repeatable(t, "n", base, text(), live)
		fmt.Fprintf(all, "%d %d %x\n", res.Client, res.End, res.Update)
	}
	const wantAll = "e26a984725eec8a022445ec9bd3e7c093e276b3fcda3992a7c80fcc89a330b52"
	if got := hex.EncodeToString(all.Sum(nil)); got != wantAll {
		t.Errorf("300 edits hash to %s: %s", got, goldenHow)
	}
}

// The same for bases that several people wrote and deleted in, and for a change
// larger than the diff follows line by line. Compared are the items: with more
// than one author the order of the deleted ranges in the bytes is not fixed.
func TestThreeWayRepeat_GoldenItems(t *testing.T) {
	rnd := rand.New(rand.NewSource(2))
	words := []string{"a\n", "a\n", "b\n", "é\n", "😀 x\n", "\n", "tail", "- [ ] t\n"}
	text := func() string {
		var b strings.Builder
		for range rnd.Intn(12) {
			b.WriteString(words[rnd.Intn(len(words))])
		}
		return b.String()
	}
	all, deleted := sha256.New(), 0
	add := func(base []byte, edited string) {
		t.Helper()
		res, err := threeWay(77, base, edited)
		if err != nil {
			t.Fatal(err)
		}
		items, gone := itemsOf(t, res.Update)
		deleted += gone
		fmt.Fprintf(all, "%d %s\n", res.End, items)
	}
	for range 300 {
		d := newDocWithID(7)
		for _, client := range []uint64{8, 1 << 31, 9} {
			state, err := d.EncodeStateAsUpdate()
			if err != nil {
				t.Fatal(err)
			}
			res, err := threeWay(client, state, text())
			if err != nil {
				t.Fatal(err)
			}
			if err := d.ApplyUpdate(res.Update); err != nil {
				t.Fatal(err)
			}
		}
		base, err := d.EncodeStateAsUpdate()
		if err != nil {
			t.Fatal(err)
		}
		_ = d.Close()
		add(base, text())
	}
	if deleted < 300 {
		t.Fatalf("only %d deleted ranges: the bases do not test what they should", deleted)
	}
	var before, after strings.Builder
	for i := range 3 * maxDiffD {
		fmt.Fprintf(&before, "line %d\n", i)
		if i%2 == 0 {
			fmt.Fprintf(&after, "line %d\n", i)
		} else {
			fmt.Fprintf(&after, "other %d\n", i)
		}
	}
	_, base := repeatBase(t, 7, before.String())
	add(base, after.String())
	const want = "6a218274c322c98aa3836dee7c42979c77713d5a051ed093d404522512ef7154"
	if got := hex.EncodeToString(all.Sum(nil)); got != want {
		t.Errorf("the items hash to %s: %s", got, goldenHow)
	}
}

// itemsOf renders what an update holds, and counts its deleted ranges.
func itemsOf(t *testing.T, update []byte) (string, int) {
	t.Helper()
	if isEmptyUpdateV1(update) {
		return "", 0
	}
	r := updReader{b: update}
	num := func() uint64 {
		n, err := r.varUint()
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	var out []string
	for clients := num(); clients > 0; clients-- {
		blocks, client, clock := num(), num(), num()
		for ; blocks > 0; blocks-- {
			from := r.i
			if err := r.block(); err != nil {
				t.Fatal(err)
			}
			out = append(out, fmt.Sprintf("+%d:%d %x", client, clock, update[from:r.i]))
			clock += r.length
		}
	}
	gone := 0
	for clients := num(); clients > 0; clients-- {
		client := num()
		for ranges := num(); ranges > 0; ranges-- {
			out = append(out, fmt.Sprintf("-%d:%d+%d", client, num(), num()))
			gone++
		}
	}
	sort.Strings(out)
	return strings.Join(out, " "), gone
}

func FuzzThreeWayRepeat(f *testing.F) {
	seedTexts(f)
	f.Fuzz(func(t *testing.T, base, concurrent, edited string) {
		if !textInput(base) || !textInput(concurrent) || !textInput(edited) || len(base)+len(concurrent)+len(edited) > 1<<14 {
			return
		}
		live, state := repeatBase(t, 1+uint64(rand.Uint32()>>1), base)
		first := repeatable(t, "n", state, edited, live)
		if err := live.ApplyUpdate(first.Update); err != nil {
			t.Fatal(err)
		}
		if _, err := live.ApplyTextDiff(concurrent, "peer"); err != nil {
			t.Fatal(err)
		}
		again := repeatable(t, "n", state, edited, live)
		if changed, err := live.ApplyUpdateChanged(again.Update); err != nil || changed {
			t.Fatalf("a repeat changed the text: %v %v %q", changed, err, textOf(t, live))
		}
		if got := textOf(t, live); got != concurrent {
			t.Fatalf("got %q want %q", got, concurrent)
		}
	})
}
