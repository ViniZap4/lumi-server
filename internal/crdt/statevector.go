package crdt

import (
	"errors"
	"fmt"
)

// StateVector is a decoded lib0-v1 state vector: clientID → next clock.
type StateVector map[uint64]uint64

// ErrBaseMismatch is returned when a client-supplied base (state or state
// vector) does not describe a version this server's document descends
// from, or when a base-conditioned write finds that the document moved on.
var ErrBaseMismatch = errors.New("crdt: base does not match document")

// ErrBaseUnreconstructable is returned when a client-supplied base state
// cannot be rebuilt into a document at all (undecodable, or depends on
// history it does not carry) — typically a base kept from too long ago or
// truncated. It wraps ErrBaseMismatch so existing errors.Is checks hold;
// the REST layer reports it as 409 base_too_old.
var ErrBaseUnreconstructable = fmt.Errorf("%w: base state cannot be reconstructed", ErrBaseMismatch)

// DecodeStateVector parses a lib0-v1 encoded state vector:
//
//	varUint(n) · n × (varUint(clientID) · varUint(clock))
//
// The empty input decodes to an empty vector (the state of an empty doc).
func DecodeStateVector(b []byte) (StateVector, error) {
	sv := StateVector{}
	if len(b) == 0 {
		return sv, nil
	}
	r := updReader{b: b}
	n, err := r.count()
	if err != nil {
		return nil, fmt.Errorf("crdt: state vector: %w", err)
	}
	for ; n > 0; n-- {
		client, err := r.clientID()
		if err != nil {
			return nil, fmt.Errorf("crdt: state vector: %w", err)
		}
		clock, err := r.u32()
		if err != nil {
			return nil, fmt.Errorf("crdt: state vector: %w", err)
		}
		sv[client] = clock
	}
	if r.i != len(b) {
		return nil, fmt.Errorf("crdt: %d trailing bytes after state vector", len(b)-r.i)
	}
	return sv, nil
}

// Covers reports whether sv has seen everything other has (for every
// client, sv's clock >= other's). Zero-clock entries are ignored.
func (sv StateVector) Covers(other StateVector) bool {
	for c, clk := range other {
		if clk == 0 {
			continue
		}
		if sv[c] < clk {
			return false
		}
	}
	return true
}

// Equal reports whether both vectors describe the same set of insertions.
// Encoding order is not significant, so compare decoded maps.
func (sv StateVector) Equal(other StateVector) bool {
	return sv.Covers(other) && other.Covers(sv)
}

// readVarUint reads a lib0 unsigned varint of at most 64 bits and reports how many
// bytes it took.
func readVarUint(buf []byte) (uint64, int, error) {
	var v uint64
	for i, b := range buf {
		if i == 9 && b > 1 { // bits past the 64th: yrs folds them back in
			return 0, 0, errVarint
		}
		v |= uint64(b&0x7f) << (7 * i)
		if b&0x80 == 0 {
			return v, i + 1, nil
		}
	}
	return 0, 0, errShort
}

// Merge raises sv to cover other (per client, the higher clock).
func (sv StateVector) Merge(other StateVector) {
	for c, clk := range other {
		if clk > sv[c] {
			sv[c] = clk
		}
	}
}

// Encode renders sv as a lib0-v1 state vector (DecodeStateVector's input).
func (sv StateVector) Encode() []byte {
	out := appendVarUint(nil, uint64(len(sv)))
	for c, clk := range sv {
		out = appendVarUint(out, c)
		out = appendVarUint(out, clk)
	}
	return out
}

func appendVarUint(out []byte, v uint64) []byte {
	for v >= 0x80 {
		out = append(out, byte(v)|0x80)
		v >>= 7
	}
	return append(out, byte(v))
}
