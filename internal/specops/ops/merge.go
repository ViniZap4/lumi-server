package ops

import "strings"

// MergeConcurrent merges two edit sets planned against the same base the
// way Yjs merges two concurrent transactions (SPEC-OPS §8.3): deletions
// are unioned, inserted text is never deleted by the other side, and two
// inserts at the same gap of the base are ordered A then B (A is Yjs
// clientID 1, B is clientID 2; the lower clientID integrates to the left).
// Conformance runners in TS/Swift merge with real Yjs docs and must get
// the same text.
func MergeConcurrent(base string, a, b []WireEdit) (string, error) {
	ea, err := FromWire(base, a)
	if err != nil {
		return "", err
	}
	eb, err := FromWire(base, b)
	if err != nil {
		return "", err
	}
	if ea, err = Normalize(base, ea); err != nil {
		return "", err
	}
	if eb, err = Normalize(base, eb); err != nil {
		return "", err
	}
	deleted := make([]bool, len(base))
	insA := map[int]string{}
	insB := map[int]string{}
	for _, e := range ea {
		for i := e.From; i < e.To; i++ {
			deleted[i] = true
		}
		if e.Insert != "" {
			insA[e.From] += e.Insert
		}
	}
	for _, e := range eb {
		for i := e.From; i < e.To; i++ {
			deleted[i] = true
		}
		if e.Insert != "" {
			insB[e.From] += e.Insert
		}
	}
	var sb strings.Builder
	for g := 0; g <= len(base); g++ {
		sb.WriteString(insA[g])
		sb.WriteString(insB[g])
		if g < len(base) && !deleted[g] {
			sb.WriteByte(base[g])
		}
	}
	return sb.String(), nil
}
