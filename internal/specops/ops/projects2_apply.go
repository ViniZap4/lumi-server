package ops

import (
	"sort"
	"strings"
)

// ApplyMeta applies a frontmatter patch to a copy of cur.
func ApplyMeta(cur map[string]any, p *MetaPatch) map[string]any {
	out := map[string]any{}
	for k, v := range cur {
		out[k] = v
	}
	if p == nil {
		return out
	}
	for k, v := range p.Set {
		out[k] = v
	}
	for _, k := range p.Unset {
		delete(out, k)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// ApplyMultiOutput is the book after a multi plan: creates add notes,
// edits and meta patches change them, a move renames the key. The vector
// runner and the generator use it for the idempotence and revert checks;
// it mirrors what the executor does with a plan.
func ApplyMultiOutput(notes map[string]NoteIn, out *MultiOutput) (map[string]NoteIn, error) {
	res := map[string]NoteIn{}
	for k, v := range notes {
		res[k] = v
	}
	for _, st := range out.Steps {
		cur := res[st.Note]
		if st.Create {
			cur = NoteIn{Kind: st.Kind}
		}
		text, err := ApplyWire(cur.Text, st.Edits)
		if err != nil {
			return nil, err
		}
		n := NoteIn{Text: text, Kind: cur.Kind, Meta: cur.Meta, CreatedAt: cur.CreatedAt, MTime: cur.MTime}
		if st.Meta != nil {
			n.Meta = ApplyMeta(cur.Meta, st.Meta)
		}
		if st.MoveTo != "" {
			delete(res, st.Note)
			res[st.MoveTo] = n
			continue
		}
		res[st.Note] = n
	}
	return res, nil
}

// RevertMultiOutput undoes ApplyMultiOutput: inverse edits and meta
// inverses in reverse order, creates removed, moves renamed back.
func RevertMultiOutput(notes map[string]NoteIn, out *MultiOutput) (map[string]NoteIn, error) {
	res := map[string]NoteIn{}
	for k, v := range notes {
		res[k] = v
	}
	for i := len(out.Steps) - 1; i >= 0; i-- {
		st := out.Steps[i]
		key := st.Note
		if st.MoveTo != "" {
			key = st.MoveTo
		}
		if st.Create {
			delete(res, key)
			continue
		}
		cur := res[key]
		text, err := ApplyWire(cur.Text, st.Inverse)
		if err != nil {
			return nil, err
		}
		n := NoteIn{Text: text, Kind: cur.Kind, Meta: cur.Meta, CreatedAt: cur.CreatedAt, MTime: cur.MTime}
		if st.MetaInverse != nil {
			n.Meta = ApplyMeta(cur.Meta, st.MetaInverse)
		}
		if st.MoveTo != "" {
			delete(res, key)
		}
		res[st.Note] = n
	}
	return res, nil
}

// NoteMetaOf is a note's frontmatter in either mode (for the runners).
func NoteMetaOf(n NoteIn, inline bool) map[string]any {
	if inline {
		return ReadFrontmatter(n.Text)
	}
	return n.Meta
}

// SortedKeys is the sorted paths of a note set.
func SortedKeys(m map[string]NoteIn) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

var _ = strings.TrimSpace
