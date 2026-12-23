package crdt

import (
	"context"
	"encoding/hex"
	"errors"
	"syscall"
	"testing"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/crdt/crdttest"
	"github.com/ViniZap4/lumi-server/internal/metrics"
)

// useDoc does with a document what the server does after an update: whatever the update
// broke must show here.
func useDoc(t *testing.T, d *Doc) {
	t.Helper()
	if _, err := d.Text(); err != nil {
		t.Error(err)
	}
	if _, err := d.ApplyTextDiff("still here", ""); err != nil {
		t.Error(err)
	}
	if _, err := d.EncodeStateAsUpdate(); err != nil {
		t.Error(err)
	}
}

func TestWireGuard_NoUpdateEndsTheProcess(t *testing.T) {
	doors := map[string]func(*Doc, []byte) error{
		"ApplyUpdate":        (*Doc).ApplyUpdate,
		"ApplyUpdateChanged": func(d *Doc, u []byte) error { _, err := d.ApplyUpdateChanged(u); return err },
		"base of a diff": func(_ *Doc, u []byte) error {
			_, err := ThreeWayUpdate(u, "x")
			return err
		},
	}
	for _, h := range crdttest.HostileUpdates() {
		for door, apply := range doors {
			t.Run(slug(h.Name)+"/"+slug(door), func(t *testing.T) {
				if !crdttest.InChild(t) {
					return
				}
				d := docWith(t, "before")
				defer d.Close()
				refused := 0
				for _, u := range h.Updates {
					err := apply(d, u)
					switch {
					case errors.Is(err, ErrUnsafeUpdate):
						refused++
						if got := RefusalReason(err); got != h.Reason {
							t.Errorf("reason %q, want %q", got, h.Reason)
						}
					case errors.Is(err, ErrBaseUnreconstructable):
						refused++
					case err != nil:
						t.Error(err)
					}
				}
				if refused == 0 {
					t.Error("accepted")
				}
				useDoc(t, d)
			})
		}
	}
}

// slug makes a subtest name that -test.run takes back as it is.
func slug(s string) string {
	b := []byte(s)
	for i, c := range b {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
			b[i] = '_'
		}
	}
	return string(b)
}

// The same as stored rows, which are loaded through the milder check.
func TestWireGuard_NoStoredRowEndsTheProcess(t *testing.T) {
	for _, h := range crdttest.HostileUpdates() {
		t.Run(slug(h.Name), func(t *testing.T) {
			if !crdttest.InChild(t) {
				return
			}
			store := newMemStore()
			v := uuid.New()
			for _, u := range h.Updates {
				if _, err := store.AppendUpdate(context.Background(), v, "n", u, uuid.Nil, "web"); err != nil {
					t.Fatal(err)
				}
			}
			d, err := NewRegistry(store).LoadDoc(context.Background(), v, "n")
			if got := RefusalReason(err); got != h.Stored {
				t.Errorf("reason %q (%v), want %q", got, err, h.Stored)
			}
			if err == nil {
				defer d.Close()
				useDoc(t, d)
			}
		})
	}
}

func TestWireGuard_AStateVectorCannotClaimMemory(t *testing.T) {
	if !crdttest.InChild(t) {
		return
	}
	peak := func() int64 {
		var ru syscall.Rusage
		if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
			t.Fatal(err)
		}
		return int64(ru.Maxrss)
	}
	d := NewDoc()
	defer d.Close()
	before := peak()
	_, err := d.EncodeDiffSince(crdttest.HugeStateVector)
	if after := peak(); after > 2*before {
		t.Errorf("peak memory went from %d to %d", before, after)
	}
	if err == nil {
		t.Error("accepted")
	}
	for name, sv := range map[string][]byte{"nothing": nil, "empty": {0}} {
		if diff, err := d.EncodeDiffSince(sv); err != nil || len(diff) == 0 {
			t.Errorf("%s: %v %v", name, diff, err)
		}
	}
}

func TestWireGuard_StateVectorValues(t *testing.T) {
	for name, c := range map[string]struct {
		sv string
		ok bool
	}{
		"client of 53 bits":  {"01ffffffffffffff0f05", true},
		"client of 54 bits":  {"01808080808080801005", false},
		"clock of 32 bits":   {"0107ffffffff0f", true},
		"clock of 33 bits":   {"01078080808010", false},
		"bits past the 64th": {"0107ffffffffffffffffff02", false},
		"cut short":          {"0207", false},
		"trailing byte":      {"0000", false},
	} {
		b, err := hex.DecodeString(c.sv)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := DecodeStateVector(b); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestWireGuard_Limits(t *testing.T) {
	for name, c := range map[string]struct {
		u            string
		wire, stored bool
	}{
		"start 2^31":              {"0101078080808008000100", false, true},
		"length 2^31":             {"0101070000808080800800", false, true},
		"sum 2^31":                {"0101070100ffffffff0700", false, true},
		"two blocks make 2^31":    {"0102070000ffffffff07000100", false, true},
		"origin 2^31":             {"01010700840880808080080161" + "00", false, true},
		"delete start 2^31":       {"00010701808080800800", false, true},
		"delete sum 2^31":         {"0001070101ffffffff07", false, true},
		"length 2^31-1":           {"0101070000ffffffff0700", true, true},
		"delete length 2^31-1":    {"0001070100ffffffff07", true, true},
		"length 2^32-1":           {"0101070000ffffffff0f00", false, true},
		"sum 2^32":                {"0101070100ffffffff0f00", false, false},
		"start 2^32":              {"0101078080808010000100", false, false},
		"delete start 2^32":       {"00010701808080801001", false, false},
		"delete sum 2^32":         {"0001070101ffffffff0f", false, false},
		"delete client 2^53":      {"0001808080808080801001" + "0001", false, false},
		"parent flag 2":           {"0101070004020701016100", false, false},
		"bits of a 32-bit length": {"010107000081808080808080808002" + "00", false, false},
	} {
		b, err := hex.DecodeString(c.u)
		if err != nil {
			t.Fatal(name, err)
		}
		if err := checkUpdateV1(b); (err == nil) != c.wire {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := CheckStoredUpdate(b); (err == nil) != c.stored {
			t.Errorf("stored, %s: %v", name, err)
		}
	}
}

// Odd, and legal: a real client writes some of these, and none may be refused.
func TestWireGuard_StaysLegal(t *testing.T) {
	const a = "040107636f6e74656e740161" // "a" in the root
	for name, updates := range map[string][]string{
		"empty string":                    {"01020100" + a + "8401000000"},
		"deleted of length 0":             {"01020100" + a + "8101000000"},
		"any of length 0":                 {"01020100" + a + "8801000000"},
		"skip":                            {"01030100" + a + "0a05" + "840100016200"},
		"skip of length 0":                {"01030100" + a + "0a00" + "840100016200"},
		"the same client twice":           {"02010100" + a + "010101840100016200"},
		"the same client twice, reversed": {"02010101840100016201" + "0100" + a + "00"},
		"starts above clock 0":            {"01010105840104016200"},
		"waits for another client":        {"010102008401090162" + "00", "01010100" + a + "00"},
		"id of 53 bits":                   {"0101ffffffffffffff0f00" + a + "00"},
		"id just past 32 bits":            {"0101808080801000" + a + "00"},
		"origin right before itself":      {"01020100" + a + "840100016200"},
		"bytes after the delete set":      {"01010100" + a + "00" + "0000"},
		"nothing, with a tail":            {"000000"},
		"padded number":                   {"0101010" + "0" + a + "8000"},
	} {
		d := NewDoc()
		for _, h := range updates {
			u, err := hex.DecodeString(h)
			if err != nil {
				t.Fatal(name, err)
			}
			if _, err := d.ApplyUpdateChanged(u); err != nil {
				t.Errorf("%s: %v", name, err)
			}
			if _, err := CheckStoredUpdate(u); err != nil {
				t.Errorf("stored, %s: %v", name, err)
			}
		}
		useDoc(t, d)
		d.Close()
	}
}

// A note that holds an odd item yrs copes with loads as before.
func TestWireGuard_StoredNotesLoad(t *testing.T) {
	if !crdttest.InChild(t) {
		return
	}
	// "abc", then "d" in front of it with an origin that is not before itself.
	odd := func(origin byte) []byte {
		b, _ := hex.DecodeString("01020700040107636f6e74656e7403616263c407030700016400")
		b[20] = origin
		return b
	}
	d, err := LoadDoc(odd(3))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if got := textOf(t, d); got != "dabc" {
		t.Errorf("text %q", got)
	}
	state, err := d.EncodeStateAsUpdate()
	if err != nil {
		t.Fatal(err)
	}
	again, err := LoadDoc(state)
	if err != nil {
		t.Fatalf("its own state: %v", err)
	}
	defer again.Close()
	if got := textOf(t, again); got != "dabc" {
		t.Errorf("text again %q", got)
	}
	if err := d.ApplyUpdate(odd(3)); RefusalReason(err) != "own_ref" || errors.Is(err, ErrStoredUnsafe) {
		t.Errorf("from a client: %v", err)
	}
	if _, err := LoadDoc(odd(4)); RefusalReason(err) != "own_ref" {
		t.Errorf("one that can end the process: %v", err)
	}
	for _, name := range []string{"mapAny", "xml"} {
		d, err := LoadDoc(mustHex(t, yjsUpdates[name]))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		useDoc(t, d)
		d.Close()
	}
}

// The deepest nesting a stored note may have goes through yrs, which deletes it level by
// level; one more does not reach it.
func TestWireGuard_DeepestStoredNesting(t *testing.T) {
	if !crdttest.InChild(t) {
		return
	}
	d, err := LoadDoc(crdttest.Nested(maxNested + 1)) // the outermost has no parent by id
	if err != nil {
		t.Fatal(err)
	}
	useDoc(t, d)
	d.Close()
	_, err = LoadDoc(crdttest.Nested(maxNested + 2))
	if RefusalReason(err) != "nested" || !errors.Is(err, ErrStoredUnsafe) {
		t.Errorf("one level more: %v", err)
	}
}

// The nesting of a note counts over all its rows.
func TestWireGuard_NestedTypesAddUp(t *testing.T) {
	row := mustHex(t, "0101010107"+"00010000"+"00") // one type inside item 0 of client 1
	d := NewDoc()
	defer d.Close()
	for i := range maxNested {
		if err := d.apply(row, guardStored); err != nil {
			t.Fatalf("row %d: %v", i, err)
		}
	}
	if err := d.apply(row, guardStored); RefusalReason(err) != "nested" {
		t.Errorf("one more: %v", err)
	}
}

func TestWireGuard_RefusalsAreCounted(t *testing.T) {
	c := metrics.CRDTRefused.With("own_ref")
	u := crdttest.HostileUpdates()[0].Updates[0]
	before := c.Value()
	d := NewDoc()
	defer d.Close()
	_, _ = d.ApplyUpdateChanged(u)
	if got := c.Value() - before; got != 1 {
		t.Errorf("counted %d times", got)
	}
	_, _ = CheckStoredUpdate(u)
	if got := c.Value() - before; got != 1 {
		t.Errorf("a stored row was counted")
	}
	if RefusalReason(errors.New("x")) != "" || RefusalReason(nil) != "" {
		t.Error("another error has a reason")
	}
	// yrs itself refuses a format whose value is not JSON.
	bad := mustHex(t, "01010100060107636f6e74656e740162017b00")
	if _, err := d.ApplyUpdateChanged(bad); RefusalReason(err) != "yrs" {
		t.Errorf("not JSON: %v", err)
	}
}

// A peer with the same check takes every state and diff this server writes.
func TestWireGuard_OwnDiffsPass(t *testing.T) {
	d := docWith(t, "linha um\nlinha dois\n")
	defer d.Close()
	for _, text := range []string{"linha\nlinha dois\nação\n", "", "ação\n", "nova linha dois\n"} {
		if _, err := d.ApplyTextDiff(text, ""); err != nil {
			t.Fatal(err)
		}
		raw, err := d.StateVectorV1()
		if err != nil {
			t.Fatal(err)
		}
		sv, err := DecodeStateVector(raw)
		if err != nil {
			t.Fatal(err)
		}
		for client, end := range sv {
			for clock := range end {
				diff, err := d.EncodeDiffSince(StateVector{client: clock}.Encode())
				if err != nil {
					t.Fatal(err)
				}
				if err := checkUpdateV1(diff); err != nil {
					t.Fatalf("%q from clock %d: %v", text, clock, err)
				}
			}
		}
	}
}
