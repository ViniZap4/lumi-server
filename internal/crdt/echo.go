package crdt

/*
#include "libyrs.h"
*/
import "C"

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"unsafe"
)

// What a peer's bytes may cost this server before yrs sees them: a reader's update is
// judged here and never integrated, and a state vector reaches yrs only with clients
// that the document has.

// clientMask keeps the 53 bits of a client id that yrs keeps.
const clientMask = 1<<53 - 1

// maxVectorClock is the highest clock yrs reads without folding it.
const maxVectorClock = 1<<32 - 1

// farClock is above every clock yrs can hold and far below an overflow.
const farClock = 1 << 53

type clockRange struct{ from, to uint64 } // [from, to)

type clockRanges map[uint64][]clockRange

// normalize sorts the ranges of each client and joins those that touch.
func (m clockRanges) normalize() {
	for c, rs := range m {
		slices.SortFunc(rs, func(a, b clockRange) int { return cmp.Compare(a.from, b.from) })
		out := rs[:1]
		for _, r := range rs[1:] {
			if last := &out[len(out)-1]; r.from <= last.to {
				last.to = max(last.to, r.to)
			} else {
				out = append(out, r)
			}
		}
		m[c] = out
	}
}

// has reports whether the normalized m holds all of [from, to). An empty range is held
// where its clock touches one of the client's.
func (m clockRanges) has(client, from, to uint64) bool {
	rs := m[client]
	i, found := slices.BinarySearchFunc(rs, from, func(r clockRange, at uint64) int { return cmp.Compare(r.from, at) })
	if !found {
		i--
	}
	return i >= 0 && to <= rs[i].to
}

// walkRanges calls item for each run of items and del for each deleted range of
// update, until one returns false. Gaps (Skip blocks) are not items; a group without
// blocks is an item range that nothing holds.
func walkRanges(update []byte, item, del func(client, from, to uint64) bool) error {
	r := updReader{b: update}
	groups, err := r.count()
	if err != nil {
		return err
	}
	for ; groups > 0; groups-- {
		blocks, err := r.count()
		if err != nil {
			return err
		}
		client, err := r.varUint()
		if err != nil {
			return err
		}
		client &= clientMask
		clock, err := r.varUint()
		if err != nil {
			return err
		}
		if blocks == 0 || clock > farClock {
			if !item(client, farClock, farClock+1) {
				return nil
			}
			continue
		}
		for ; blocks > 0; blocks-- {
			gap := r.i < len(r.b) && r.b[r.i] == blockSkip
			if err := r.block(); err != nil {
				return err
			}
			end := min(clock, farClock) + min(r.length, farClock)
			if !gap && !item(client, clock, end) {
				return nil
			}
			clock = end
		}
	}
	clients, err := r.count()
	if err != nil {
		return err
	}
	for ; clients > 0; clients-- {
		client, err := r.varUint()
		if err != nil {
			return err
		}
		ranges, err := r.count()
		if err != nil {
			return err
		}
		for ; ranges > 0; ranges-- {
			clock, err := r.varUint()
			if err != nil {
				return err
			}
			n, err := r.varUint()
			if err != nil {
				return err
			}
			clock = min(clock, farClock)
			if !del(client&clientMask, clock, clock+min(n, farClock)) {
				return nil
			}
		}
	}
	return nil
}

// held is what d has: its items and deletes, with those that still wait for others
// (clients get and send back the waiting ones too).
func (d *Doc) held() (items, deletes clockRanges, err error) {
	items, deletes = clockRanges{}, clockRanges{}
	// First what waits: what is let in after this is in the rest below.
	waiting, err := d.waiting(deletes)
	if err != nil {
		return nil, nil, err
	}
	raw, err := d.StateVectorV1()
	if err != nil {
		return nil, nil, err
	}
	sv, err := DecodeStateVector(raw)
	if err != nil {
		return nil, nil, err
	}
	// Since its own state vector: every delete, and no item that is in.
	rest, err := d.encodeDiffSince(raw)
	if err != nil {
		return nil, nil, err
	}
	for c, clock := range sv {
		items[c&clientMask] = append(items[c&clientMask], clockRange{0, clock})
	}
	into := func(m clockRanges) func(client, from, to uint64) bool {
		return func(client, from, to uint64) bool {
			m[client] = append(m[client], clockRange{from, to})
			return true
		}
	}
	for _, u := range [][]byte{waiting, rest} {
		if len(u) == 0 {
			continue
		}
		if err := walkRanges(u, into(items), into(deletes)); err != nil {
			return nil, nil, err
		}
	}
	items.normalize()
	deletes.normalize()
	return items, deletes, nil
}

// waiting returns the update that waits for items d does not have yet, and adds the
// deletes that wait to deletes.
func (d *Doc) waiting(deletes clockRanges) ([]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil, errClosed
	}
	txn := C.ydoc_read_transaction(d.ptr)
	if txn == nil {
		return nil, errors.New("crdt: read transaction unavailable")
	}
	defer C.ytransaction_commit(txn)
	if ds := C.ytransaction_pending_ds(txn); ds != nil {
		if n := int(ds.entries_count); n > 0 && ds.client_ids != nil && ds.ranges != nil {
			seqs := unsafe.Slice(ds.ranges, n)
			for i, client := range unsafe.Slice(ds.client_ids, n) {
				if seqs[i].len == 0 || seqs[i].seq == nil {
					continue
				}
				c := uint64(client) & clientMask
				for _, r := range unsafe.Slice(seqs[i].seq, int(seqs[i].len)) {
					deletes[c] = append(deletes[c], clockRange{uint64(r.start), uint64(r.end)})
				}
			}
		}
		C.ydelete_set_destroy(ds)
	}
	pu := C.ytransaction_pending_update(txn)
	if pu == nil {
		return nil, nil
	}
	defer C.ypending_update_destroy(pu)
	if pu.update_v1 == nil || pu.update_len == 0 {
		return nil, nil
	}
	return C.GoBytes(unsafe.Pointer(pu.update_v1), C.int(pu.update_len)), nil
}

// HasNews reports whether update brings an item or a delete that d does not have, for
// a peer that may only send back what it got. Nothing is integrated: the cost grows
// with the sizes of the update and of the document, not with their product. What an
// item that d already has points at is not looked at: yrs skips such an item too.
func (d *Doc) HasNews(update []byte) (bool, error) {
	if isEmptyUpdateV1(update) {
		return false, nil
	}
	if err := checkUpdateV1(update); err != nil {
		return false, err
	}
	var items, deletes clockRanges
	var heldErr error
	news := false
	look := func(which *clockRanges) func(client, from, to uint64) bool {
		return func(client, from, to uint64) bool {
			if items == nil { // the first range: an update with none never gets here
				if items, deletes, heldErr = d.held(); heldErr != nil {
					return false
				}
			}
			if which == &deletes && from == to {
				// Deletes nothing: only its client has to be known.
				news = len(items[client]) == 0
			} else {
				news = !which.has(client, from, to)
			}
			return !news
		}
	}
	err := walkRanges(update, look(&items), look(&deletes))
	if heldErr != nil {
		return false, heldErr
	}
	return news, err
}

// knownVector is sv without what d does not have: other clients are dropped and clocks
// end at d's. The diff is the same. yrs keeps the vector in a map whose hash is the
// client id itself, so a peer that chose the ids could make every lookup a long one.
func (d *Doc) knownVector(sv []byte) ([]byte, error) {
	if len(sv) == 0 {
		return sv, nil
	}
	raw, err := d.StateVectorV1()
	if err != nil {
		return nil, err
	}
	ours, err := DecodeStateVector(raw)
	if err != nil {
		return nil, err
	}
	known := StateVector{}
	r := updReader{b: sv}
	n, err := r.count()
	if err != nil {
		return nil, fmt.Errorf("crdt: state vector: %w", err)
	}
	for ; n > 0; n-- { // read as it comes: a map of all of it would take 20 times its size
		client, err := r.varUint()
		if err != nil {
			return nil, fmt.Errorf("crdt: state vector: %w", err)
		}
		clock, err := r.varUint()
		if err != nil {
			return nil, fmt.Errorf("crdt: state vector: %w", err)
		}
		if client > clientMask || clock > maxVectorClock {
			return nil, errors.New("crdt: state vector: client id or clock out of range")
		}
		if have := ours[client]; have > 0 && clock > 0 {
			known[client] = min(clock, have)
		}
	}
	if r.i != len(sv) {
		return nil, fmt.Errorf("crdt: %d trailing bytes after state vector", len(sv)-r.i)
	}
	return known.Encode(), nil
}
