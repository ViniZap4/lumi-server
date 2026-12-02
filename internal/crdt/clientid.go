package crdt

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
)

// Client IDs (CRDT client protocol §15).
//
// Every replica that authors CRDT items picks a random client ID. Yjs
// (web) picks a uint32; yrs >= 0.19 picks a 53-bit integer by default.
// The Apple client's CRDT is yswift 0.2.1, which embeds yrs 0.18.2, and
// yrs 0.18 decodes every client ID of an update as a u32 varint with a
// wrapping shift (`num |= (b & 0x7f).wrapping_shl(len)`): an ID >= 2^32
// is silently aliased to another 32-bit ID (Alias32). The Mac then holds
// the server's text under the aliased IDs, while it decodes the server's
// state vector correctly (u64), so the next SyncStep1 it answers yields
// a SyncStep2 carrying the WHOLE text again under the aliased IDs: the
// note's text is duplicated, exactly once (incident 2026-12-02, book
// "Exemplos").
//
// Two rules close it:
//
//  1. The server only ever authors items under 32-bit client IDs
//     (NewDoc), like Yjs. Every client decodes those identically.
//  2. A peer update that introduces items under an alias of a >= 2^32
//     client the doc already holds, or that references one, is refused
//     (CheckClientAlias). False positives need a random 32-bit ID to hit
//     one specific value: ~2^-32 per large client in the doc.

// MaxClientID32 is the largest client ID every lumi client decodes
// faithfully.
const MaxClientID32 = 1<<32 - 1

// ErrClientIDAlias refuses a peer update produced by a client that
// decoded the document's >= 2^32 client IDs as 32-bit (yrs 0.18 /
// yswift 0.2.1). Applying it would duplicate the note's text.
var ErrClientIDAlias = errors.New("crdt: update re-authors items under an aliased 32-bit client id")

// randomClientID32 returns a random non-zero client ID that fits in 32
// bits. crypto/rand never fails on supported platforms; a failure panics
// rather than falling back to a predictable ID (two replicas sharing an
// ID corrupt the document).
func randomClientID32() uint64 {
	var b [4]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			panic(fmt.Sprintf("crdt: crypto/rand: %v", err))
		}
		if id := binary.LittleEndian.Uint32(b[:]); id != 0 {
			return uint64(id)
		}
	}
}

// Alias32 is the client ID yrs 0.18 (yswift 0.2.1) decodes when it reads
// id as a lib0 varint into a u32: every 7-bit group is OR-ed in at
// shift (7*i) mod 32. Identity for id <= MaxClientID32.
func Alias32(id uint64) uint64 {
	var out uint32
	shift := uint(0)
	for {
		group := uint32(id & 0x7f)
		out |= group << (shift % 32)
		id >>= 7
		shift += 7
		if id == 0 {
			return uint64(out)
		}
	}
}

// updateClients lists the client IDs an update introduces items under
// (struct groups) and the client IDs its items reference (origin, right
// origin, parent item). Delete-set clients are not listed: a delete of an
// unknown item is a no-op.
func updateClients(update []byte) (authors, refs []uint64, err error) {
	r := updReader{b: update, collect: true}
	if err := r.update(); err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrUnsafeUpdate, err)
	}
	return r.authors, r.refs, nil
}

// checkAlias reports ErrClientIDAlias when the update authors items
// under, or references, Alias32(k) for a client k >= 2^32 of sv, unless
// that 32-bit ID is itself a client sv already knows (a document that
// already holds the aliased copy: re-sending it is a no-op and the
// client's further edits must still land).
func checkAlias(sv StateVector, update []byte) error {
	aliases := map[uint64]uint64{}
	for k := range sv {
		if k > MaxClientID32 {
			if a := Alias32(k); a != k {
				if _, known := sv[a]; !known {
					aliases[a] = k
				}
			}
		}
	}
	if len(aliases) == 0 {
		return nil
	}
	authors, refs, err := updateClients(update)
	if err != nil {
		return err
	}
	for _, list := range [][]uint64{authors, refs} {
		for _, c := range list {
			if k, ok := aliases[c]; ok {
				return fmt.Errorf("%w: %d aliases %d", ErrClientIDAlias, c, k)
			}
		}
	}
	return nil
}

// CheckClientAlias validates a peer update against the doc before it is
// applied (see ErrClientIDAlias). Callers that apply untrusted peer
// updates (WS sockets, REST update, federation) run it under the same
// lock as the apply. Replaying persisted state never runs it.
func (d *Doc) CheckClientAlias(update []byte) error {
	if isEmptyUpdateV1(update) {
		return nil
	}
	raw, err := d.StateVectorV1()
	if err != nil {
		return err
	}
	sv, err := DecodeStateVector(raw)
	if err != nil {
		return err
	}
	return checkAlias(sv, update)
}
