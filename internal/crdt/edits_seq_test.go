package crdt

import (
	"errors"
	"testing"
)

// A sequence of batches, each in the coordinates the previous left, lands
// as ONE update; non-BMP text and touching inserts keep their order.
func TestApplyPlannedSeq_Sequence(t *testing.T) {
	d := seededDoc(t, "a😀b\nc\n")
	defer d.Close()
	before, _ := d.EncodeStateAsUpdate()
	var seen []string
	u, err := d.ApplyPlannedSeq(func(text string) ([][]Edit, error) {
		seen = append(seen, text)
		return [][]Edit{
			{{Pos: 1, Del: 2, Ins: "🎉"}},              // a🎉b\nc\n   (replace the pair)
			{{Pos: 0, Ins: "> "}, {Pos: 4, Ins: "!"}}, // > a🎉b!\nc\n (offsets after batch 1)
			{},                 // empty batch: skipped
			{{Pos: 8, Del: 2}}, // drop "c\n" → > a🎉b!\n
		}, nil
	}, "op:test")
	if err != nil {
		t.Fatal(err)
	}
	want := "> a🎉b!\n"
	if got, _ := d.Text(); got != want {
		t.Fatalf("text %q, want %q", got, want)
	}
	if len(seen) != 1 {
		t.Fatalf("planner ran %d times", len(seen))
	}
	replayOnReplica(t, before, u, want)
}

// One invalid batch (here: the third splits a surrogate pair of the text
// the first two leave) refuses the whole sequence; nothing is applied.
func TestApplyPlannedSeq_InvalidBatchAppliesNothing(t *testing.T) {
	d := seededDoc(t, "xy")
	defer d.Close()
	_, err := d.ApplyPlannedSeq(func(string) ([][]Edit, error) {
		return [][]Edit{
			{{Pos: 0, Ins: "😀"}},
			{{Pos: 4, Ins: "z"}},
			{{Pos: 1, Ins: "!"}}, // inside 😀
		}, nil
	}, "op:test")
	if !errors.Is(err, ErrInvalidEdits) {
		t.Fatalf("err %v", err)
	}
	if got, _ := d.Text(); got != "xy" {
		t.Fatalf("text changed: %q", got)
	}
	plannerErr := errors.New("stale")
	if _, err := d.ApplyPlannedSeq(func(string) ([][]Edit, error) { return nil, plannerErr }, "op:test"); !errors.Is(err, plannerErr) {
		t.Fatalf("planner error not returned: %v", err)
	}
	u, err := d.ApplyPlannedSeq(func(string) ([][]Edit, error) { return [][]Edit{{}, nil}, nil }, "op:test")
	if err != nil || len(u) != 0 {
		t.Fatalf("no-op sequence: %v %v", u, err)
	}
}

func TestApplyUTF16(t *testing.T) {
	text := "a😀b"
	edits := []Edit{{Pos: 0, Del: 1, Ins: "x"}, {Pos: 3, Del: 1, Ins: "🎉🎉"}}
	if got, want := applyUTF16(text, edits), refApply(text, edits); got != want {
		t.Fatalf("%q != %q", got, want)
	}
}
