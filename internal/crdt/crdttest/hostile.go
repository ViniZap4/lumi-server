// Package crdttest holds updates that ended the server inside yrs, for the tests of
// every package that takes bytes from a client or a peer. Only tests import it.
package crdttest

import (
	"encoding/hex"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// Hostile is a sequence of updates of which at least one must be refused.
type Hostile struct {
	Name    string
	Updates [][]byte
	Reason  string // why, when it comes from a client or a peer
	Stored  string // why, when it is a stored row; "" if it is not refused there
}

func unhex(s string) []byte {
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		panic(err)
	}
	return b
}

// Client 1 writes; 04 01 07 636f6e74656e74 is a string in the root "content".
const rootA = "04 01 07 636f6e74656e74 01 61 " // "a"

// HostileUpdates are made by hand: no Yjs client writes any of them.
func HostileUpdates() []Hostile {
	seq := func(updates ...string) (out [][]byte) {
		for _, u := range updates {
			out = append(out, unhex(u))
		}
		return out
	}
	return []Hostile{
		{"origin after itself", seq("01 02 01 00" + rootA + "84 01 05 01 62 00"), "own_ref", "own_ref"},
		{"origin at itself", seq("01 02 01 00" + rootA + "84 01 01 01 62 00"), "own_ref", "own_ref"},
		{"right origin after itself", seq("01 02 01 00" + rootA + "44 01 05 01 62 00"), "own_ref", "own_ref"},
		{"origin past the end of the list", seq(
			"01 03 01 00 04 01 07 636f6e74656e74 02 6161 84 01 01 01 62 84 01 09 01 63 00"), "own_ref", "own_ref"},
		{"first item refers to a later clock", seq(
			"01 01 01 00 84 01 05 02 6162 00"), "own_ref", "own_ref"},
		{"origin of the same client under another id", seq( // 1 + 2^53
			"01 02 01 00" + rootA + "84 81 80 80 80 80 80 80 10 05 01 62 00"), "client_id", "client_id"},
		{"the author's own id past 53 bits", seq(
			"01 02 81 80 80 80 80 80 80 10 00" + rootA + "84 01 05 01 62 00"), "client_id", "client_id"},
		{"parent after itself", seq("01 02 01 00" + rootA + "04 00 01 05 01 62 00"), "nested", "own_ref"},
		{"parent flag 2^32+1", seq(
			"01 01 01 00 08 81 80 80 80 10 02 78 01 74 75 ffffffffffffffff7f" + strings.Repeat("00", 109)), "parent_flag", "parent_flag"},
		{"empty GC block", seq("01 02 01 00"+rootA+"00 00 00", "01 01 02 00 84 01 00 01 62 00"), "empty_gc", "empty_gc"},
		{"clock wraps", seq("01 02 01 00 00 ffffffff0f 04 01 07 636f6e74656e74 02 6162 00"), "range", "range"},
		{"length past 32 bits", seq("01 02 01 00 00 81 80 80 80 10" + rootA + "00"), "range", "range"},
		{"delete range wraps", seq("01 01 01 00"+rootA+"00", "00 01 01 01 01 ffffffff0f"), "range", "range"},
		{"old JSON content", seq(
			// two strings where one is counted, then an item that waits for client 9
			"01 01 01 00 02 01 07 636f6e74656e74 01 01 31 01 32 00", "01 01 02 00 84 09 00 01 62 00"), "content", "content"},
		{"nested types", [][]byte{Nested(100_000)}, "nested", "nested"},
	}
}

// Nested is n types, each inside the one before, and the outermost deleted.
func Nested(n int) []byte {
	uv := func(out []byte, v int) []byte {
		for ; v >= 0x80; v >>= 7 {
			out = append(out, byte(v)|0x80)
		}
		return append(out, byte(v))
	}
	b := uv([]byte{1}, n)
	b = append(b, 1, 0, 7, 1, 1, 'c', 0)
	for i := 1; i < n; i++ {
		b = append(uv(append(b, 7, 0, 1), i-1), 0)
	}
	return append(b, 1, 1, 1, 0, 1)
}

// HugeStateVector claims 2^26 entries and brings none. The count goes up to 2^32-1,
// tens of GB; this one is enough to measure and does not fill the machine's memory.
var HugeStateVector = []byte{0x80, 0x80, 0x80, 0x20}

const childEnv = "LUMI_CRDT_CHILD"

// InChild runs the calling test again in a process of its own, so that a dead process
// is a failure and not the end of the run. It reports whether this is the child, which
// does the work.
func InChild(t *testing.T) bool {
	t.Helper()
	if os.Getenv(childEnv) == t.Name() {
		return true
	}
	parts := strings.Split(t.Name(), "/")
	for i, p := range parts {
		parts[i] = "^" + p + "$"
	}
	cmd := exec.Command(os.Args[0], "-test.run="+strings.Join(parts, "/"), "-test.count=1", "-test.v")
	cmd.Env = append(os.Environ(), childEnv+"="+t.Name())
	out, err := cmd.CombinedOutput()
	if len(out) > 900 {
		out = out[:900]
	}
	if err != nil {
		t.Fatalf("the process ended: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "--- PASS: "+t.Name()) {
		t.Fatalf("the child did not run the test:\n%s", out)
	}
	return false
}
