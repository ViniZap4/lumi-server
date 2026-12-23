package crdt

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

// ThreeWayResult is the outcome of ThreeWayUpdate.
type ThreeWayResult struct {
	// Update holds only the operations that turn the base text into the
	// edited text (lib0 v1). Empty when the edit is a no-op.
	Update []byte
	// BaseText is the text the base state decodes to.
	BaseText string
	// BaseSV is the decoded state vector of the base.
	BaseSV StateVector
	// Client authored the inserted items of Update, up to clock End (0 when
	// the edit inserts nothing).
	Client uint64
	End    uint64
}

// ThreeWayUpdate implements the opaque-editor merge (CRDT client protocol
// §7): restore a temporary document from baseState (the full encoded
// state a client fetched from GET /snapshot), diff base text → newText,
// apply those hunks to the temporary document, and return the resulting
// update. Applied to the live document, the update deletes exactly the
// items the user saw and removed, and inserts relative to the items the
// user saw, so concurrent edits made after the base survive (vectors V9b,
// V10) instead of being overwritten (V9a).
//
// baseState must be self-contained: a state with unresolved dependencies
// cannot be rebuilt into text and yields ErrBaseUnreconstructable (which
// wraps ErrBaseMismatch).
func ThreeWayUpdate(baseState []byte, newText string) (ThreeWayResult, error) {
	return threeWay(randomClientID32(), baseState, newText)
}

// threeWayIDVersion is part of what a repeatable client ID is made of. Change
// it whenever the same base and text may give other items than before (the
// diff, the way hunks are applied, yrs): one ID with two contents corrupts a
// document. TestThreeWayRepeat_Golden fails when that happens.
const threeWayIDVersion = "lumi:3way:v1"

// maxRepeatAttempts bounds the search for a free ID; each further attempt
// needs another 32-bit collision.
const maxRepeatAttempts = 4

var errNoFreeClientID = errors.New("crdt: no free client id for the edit")

// ThreeWayUpdateRepeatable is ThreeWayUpdate for a request that may arrive
// twice: the client ID comes from scope (who edits which note), the base and
// the text, so the same request yields the same items under the same IDs, and
// a document that has them takes the second one as a no-op instead of
// inserting the text again. The Update bytes themselves may differ.
//
// live is the document the update is for. An ID that is already in the base, or
// that live holds with another content, is passed over; the next one is derived
// the same way, so a repeat finds it too.
func ThreeWayUpdateRepeatable(scope string, baseState []byte, newText string, live *Doc) (ThreeWayResult, error) {
	for attempt := byte(0); attempt < maxRepeatAttempts; attempt++ {
		id := repeatableClientID(scope, baseState, newText, attempt)
		if id == 0 {
			continue
		}
		res, err := threeWay(id, baseState, newText)
		if err != nil {
			return ThreeWayResult{}, err
		}
		if _, used := res.BaseSV[id]; used {
			continue
		}
		free, err := live.freeFor(res)
		if err != nil {
			return ThreeWayResult{}, err
		}
		if free {
			return res, nil
		}
	}
	return ThreeWayResult{}, errNoFreeClientID
}

// repeatableClientID derives a 32-bit client ID (0 is not a usable one). Every
// part is length-prefixed: no two different inputs give the same bytes to hash.
func repeatableClientID(scope string, baseState []byte, newText string, attempt byte) uint64 {
	h := sha256.New()
	for _, part := range [][]byte{[]byte(threeWayIDVersion), {attempt}, []byte(scope), baseState, []byte(newText)} {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(part)))
		h.Write(n[:])
		h.Write(part)
	}
	return uint64(binary.BigEndian.Uint32(h.Sum(nil)))
}

// freeFor reports whether res may be applied to d: d holds nothing of its
// client ID, or exactly as many items as res brings (the same request came
// before), and the ID is no 32-bit alias of a larger one (clientid.go).
func (d *Doc) freeFor(res ThreeWayResult) (bool, error) {
	raw, err := d.StateVectorV1()
	if err != nil {
		return false, err
	}
	sv, err := DecodeStateVector(raw)
	if err != nil {
		return false, err
	}
	if have := sv[res.Client]; have != 0 && have != res.End {
		return false, nil
	}
	if _, known := sv[res.Client]; !known {
		for k := range sv {
			if k > MaxClientID32 && Alias32(k) == res.Client {
				return false, nil
			}
		}
	}
	return true, nil
}

func threeWay(client uint64, baseState []byte, newText string) (ThreeWayResult, error) {
	tmp, err := loadInto(newDocWithID(client), baseState, guardWire)
	if err != nil {
		return ThreeWayResult{}, fmt.Errorf("%w: %v", ErrBaseUnreconstructable, err)
	}
	defer tmp.Close()
	if pending, err := tmp.HasPending(); err != nil {
		return ThreeWayResult{}, err
	} else if pending {
		return ThreeWayResult{}, fmt.Errorf("%w: base state is incomplete", ErrBaseUnreconstructable)
	}
	baseText, err := tmp.Text()
	if err != nil {
		return ThreeWayResult{}, err
	}
	rawSV, err := tmp.StateVectorV1()
	if err != nil {
		return ThreeWayResult{}, err
	}
	sv, err := DecodeStateVector(rawSV)
	if err != nil {
		return ThreeWayResult{}, err
	}
	update, err := tmp.ApplyTextDiff(newText, "lumi:3way")
	if err != nil {
		return ThreeWayResult{}, err
	}
	res := ThreeWayResult{Update: update, BaseText: baseText, BaseSV: sv, Client: client}
	if !isEmptyUpdateV1(update) {
		ends, err := UpdateStateVector(update)
		if err != nil {
			return ThreeWayResult{}, err
		}
		res.End = ends[client]
	}
	return res, nil
}
