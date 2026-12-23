package crdt

import (
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/ViniZap4/lumi-server/internal/metrics"
)

// ErrUnsafeUpdate rejects a lib0 v1 update the server must not hand to
// yrs. yffi returns every string as a C string and calls
// `CString::new(..).unwrap()`, so a single U+0000 in the text aborts the
// whole process the next time anything reads it (Text, the FS mirror,
// SyncStep2). yrs also reads update strings with `from_utf8_unchecked`,
// so invalid UTF-8 reaches Rust as an invalid `str`. Both arrive from any
// editor socket, the REST update endpoint, federation, or a stored
// state. Found by FuzzApplyUpdate (Phase 3 quality harness).
var ErrUnsafeUpdate = errors.New("crdt: update rejected")

// ErrStoredUnsafe marks an ErrUnsafeUpdate about a row this server stored: its note
// does not open, and whoever asked for it did nothing wrong.
var ErrStoredUnsafe = errors.New("crdt: stored row refused")

// refusal is why an update is refused. The reason is a fixed word that logs,
// counters and `lumi-server crdt check` may show: never content, never an id.
type refusal struct{ reason, msg string }

func (r refusal) Error() string { return r.msg }

// RefusalReason is the reason of an ErrUnsafeUpdate, "" for any other error.
func RefusalReason(err error) string {
	var r refusal
	switch {
	case !errors.Is(err, ErrUnsafeUpdate):
		return ""
	case errors.As(err, &r):
		return r.reason
	}
	return "malformed"
}

// guard is how strict the walk is. Whatever Go and yrs would read differently is
// refused at every level: past such a value the walk checks other bytes than yrs reads.
type guard uint8

const (
	guardNone   guard = iota // read only
	guardStored              // what this server stored: refuse only what can end the process
	guardWire                // what comes from a client or a peer
)

const (
	// maxWireClock leaves room below maxClock: the server's own next edit must not
	// make a clock that a load then refuses.
	maxWireClock = 1<<31 - 1
	maxClock     = 1<<32 - 1
	// yrs keeps 53 bits of a client id: A and A+2^53 would be one client to it and
	// two to the walk.
	maxClientID = 1<<53 - 1
	// maxNested bounds the nested types of one note's stored rows. yrs deletes and
	// collects them by recursion, one level of stack each.
	maxNested = 256
)

// checkUpdateV1 walks a lib0 v1 update exactly the way yrs decodes it
// (yrs/src/update.rs Update::decode, block.rs ItemContent::decode, any.rs
// Any::decode) and refuses what can end the process inside yrs, where a panic
// does not unwind through cgo:
//   - a string with a NUL byte or invalid UTF-8;
//   - content no lumi client writes: move, weak links, subdocs, and the old
//     JSON strings, of which yrs reads one more than it writes;
//   - an item that points (origin, right origin, parent) at its own client's
//     clock at or after itself: yrs checks such dependencies for other clients
//     only, then looks the clock up in a list that does not reach it;
//   - an empty GC block, after which that lookup divides by zero;
//   - an item inside another item (parent by id): nesting has no limit in yrs;
//   - clocks and lengths past maxWireClock, client ids past maxClientID.
//
// It is a validator only: the bytes passed to yrs are unchanged. Trailing bytes
// after the delete set are ignored, as yrs does.
func checkUpdateV1(b []byte) error {
	_, err := checkUpdate(b, guardWire)
	return err
}

// CheckPeerUpdate is the check every update from a client or a peer passes.
func CheckPeerUpdate(b []byte) error { return checkUpdateV1(b) }

// CheckStoredUpdate is the check a stored snapshot or log row passes when its note is
// loaded; nested is how many nested types it brings (NestedTooDeep, over all rows of
// the note).
func CheckStoredUpdate(b []byte) (nested int, err error) { return checkUpdate(b, guardStored) }

// NestedTooDeep refuses a note with too many nested types.
func NestedTooDeep(nested int) error {
	if nested > maxNested {
		return refusedStored(errNested)
	}
	return nil
}

func checkUpdate(b []byte, g guard) (nested int, err error) {
	r := updReader{b: b, guard: g}
	if err := r.update(); err != nil {
		if g == guardWire {
			return 0, refusedPeer(err)
		}
		return 0, refusedStored(err)
	}
	return r.nested, nil
}

func refused(err error) error { return fmt.Errorf("%w: %w", ErrUnsafeUpdate, err) }

func refusedStored(err error) error { return fmt.Errorf("%w: %w", ErrStoredUnsafe, refused(err)) }

// refusedPeer is refused for what a client or a peer sent, and counts it.
func refusedPeer(err error) error {
	err = refused(err)
	metrics.CRDTRefused.With(RefusalReason(err)).Inc()
	return err
}

type updReader struct {
	b []byte
	i int
	// collect records the clients items are authored under (authors) and
	// the clients they reference (refs); see updateClients.
	collect bool
	authors []uint64
	refs    []uint64
	// clocks, when set, records each author's end clock (UpdateStateVector):
	// a struct group's start clock plus every block's length.
	clocks StateVector
	length uint64 // length of the block just read
	guard  guard
	nested int    // items with a parent by id
	client uint64 // author and clock of the block being read
	clock  uint64
}

var (
	errShort   = refusal{"malformed", "truncated update"}
	errVarint  = refusal{"malformed", "varint overflow"}
	errString  = refusal{"string", "string is not valid UTF-8 or contains U+0000"}
	errAny     = refusal{"malformed", "bad any value"}
	errRange   = refusal{"range", "clock or length out of range"}
	errClient  = refusal{"client_id", "client id out of range"}
	errFlag    = refusal{"parent_flag", "parent flag is neither 0 nor 1"}
	errOwnRef  = refusal{"own_ref", "item refers to a later clock of its own client"}
	errEmptyGC = refusal{"empty_gc", "empty GC block"}
	errNested  = refusal{"nested", "nested types"}
	errContent = refusal{"content", "content kind not allowed"}
	errYrs     = refusal{"yrs", "yrs refused the update"}
)

func (r *updReader) u8() (byte, error) {
	if r.i >= len(r.b) {
		return 0, errShort
	}
	c := r.b[r.i]
	r.i++
	return c, nil
}

// varUint reads a lib0 unsigned varint of at most 64 bits.
func (r *updReader) varUint() (uint64, error) {
	v, n, err := readVarUint(r.b[r.i:])
	r.i += n
	return v, err
}

// u32 reads a varint that yrs reads into 32 bits, folding the rest back in.
func (r *updReader) u32() (uint64, error) {
	v, err := r.varUint()
	if err == nil && v > maxClock {
		err = errRange
	}
	return v, err
}

func (r *updReader) clientID() (uint64, error) {
	v, err := r.varUint()
	if err == nil && v > maxClientID {
		err = errClient
	}
	return v, err
}

// skipVarInt skips a lib0 signed varint (same byte framing as unsigned).
func (r *updReader) skipVarInt() error {
	for n := 0; n < 10; n++ {
		c, err := r.u8()
		if err != nil {
			return err
		}
		if c&0x80 == 0 {
			return nil
		}
	}
	return errVarint
}

func (r *updReader) skip(n uint64) error {
	if n > uint64(len(r.b)-r.i) {
		return errShort
	}
	r.i += int(n)
	return nil
}

func (r *updReader) buf() ([]byte, error) {
	n, err := r.varUint()
	if err != nil {
		return nil, err
	}
	start := r.i
	if err := r.skip(n); err != nil {
		return nil, err
	}
	return r.b[start:r.i], nil
}

func (r *updReader) str() error {
	_, err := r.strLen()
	return err
}

// strLen reads a string and returns its length in UTF-16 code units (the
// unit Yjs clocks count).
func (r *updReader) strLen() (uint64, error) {
	s, err := r.buf()
	if err != nil {
		return 0, err
	}
	if !utf8.Valid(s) {
		return 0, errString
	}
	n := uint64(0)
	for _, c := range string(s) {
		if c == 0 {
			return 0, errString
		}
		if c > 0xFFFF {
			n += 2
		} else {
			n++
		}
	}
	return n, nil
}

// count reads a length and bounds it by the remaining bytes (every
// element takes at least one byte), so a forged length cannot make the
// walk loop for long.
func (r *updReader) count() (uint64, error) {
	n, err := r.varUint()
	if err != nil {
		return 0, err
	}
	if n > uint64(len(r.b)-r.i)+1 {
		return 0, errShort
	}
	return n, nil
}

// span reads a delete range: clock, length.
func (r *updReader) span() error {
	clock, err := r.u32()
	if err != nil {
		return err
	}
	n, err := r.u32()
	if err != nil {
		return err
	}
	return r.inRange(clock, n)
}

// inRange checks a clock and the length that starts there (both are u32).
func (r *updReader) inRange(clock, n uint64) error {
	limit := uint64(maxClock)
	if r.guard == guardWire {
		limit = maxWireClock
	}
	if clock+n > limit {
		return errRange
	}
	return nil
}

// refID reads an item ID an item points at (origin, right origin,
// parent item).
func (r *updReader) refID() error {
	client, err := r.clientID()
	if err != nil {
		return err
	}
	if r.collect {
		r.refs = append(r.refs, client)
	}
	clock, err := r.u32()
	if err != nil {
		return err
	}
	if client == r.client && clock >= r.clock && r.ownRefUnsafe(clock) {
		return errOwnRef
	}
	return r.inRange(clock, 0)
}

// ownRefUnsafe judges a reference to clock, at or after the block being read, of
// its own client. yrs looks it up in a list that ends at r.clock-1, from index
// clock/(r.clock-1) * (blocks-1) on (find_pivot): with r.clock 0 or 1 it can divide
// by zero, from a quotient of 2 on it can start past the end. With quotient 1 it
// finds nothing, and a note that holds such an item loads.
func (r *updReader) ownRefUnsafe(clock uint64) bool {
	switch r.guard {
	case guardWire:
		return true
	case guardStored:
		return r.clock < 2 || clock/(r.clock-1) >= 2
	}
	return false
}

const maxAnyDepth = 64

func (r *updReader) any(depth int) error {
	if depth > maxAnyDepth {
		return errAny
	}
	tag, err := r.u8()
	if err != nil {
		return err
	}
	switch tag {
	case 127, 126, 121, 120: // undefined, null, false, true
		return nil
	case 125: // integer
		return r.skipVarInt()
	case 124: // float32
		return r.skip(4)
	case 123, 122: // float64, bigint
		return r.skip(8)
	case 119:
		return r.str()
	case 118: // map
		n, err := r.count()
		if err != nil {
			return err
		}
		for ; n > 0; n-- {
			if err := r.str(); err != nil {
				return err
			}
			if err := r.any(depth + 1); err != nil {
				return err
			}
		}
		return nil
	case 117: // array
		n, err := r.count()
		if err != nil {
			return err
		}
		for ; n > 0; n-- {
			if err := r.any(depth + 1); err != nil {
				return err
			}
		}
		return nil
	case 116: // buffer
		_, err := r.buf()
		return err
	}
	return errAny
}

// Block info bits and content refs (yrs/src/block.rs).
const (
	blockGC         = 0
	blockSkip       = 10
	hasOrigin       = 0x80
	hasRightOrigin  = 0x40
	hasParentSub    = 0x20
	contentDeleted  = 1
	contentBinary   = 3
	contentString   = 4
	contentEmbed    = 5
	contentFormat   = 6
	contentType     = 7
	contentAny      = 8
	typeXMLElement  = 3
	typeRefsMaxSafe = 6 // array, map, text, xml element/fragment/hook/text
)

func (r *updReader) block() error {
	info, err := r.u8()
	if err != nil {
		return err
	}
	r.length = 1
	switch info {
	case blockSkip, blockGC:
		n, err := r.u32()
		r.length = n
		if err == nil && n == 0 && info == blockGC && r.guard != guardNone {
			err = errEmptyGC
		}
		return err
	}
	if info&hasOrigin != 0 {
		if err := r.refID(); err != nil {
			return err
		}
	}
	if info&hasRightOrigin != 0 {
		if err := r.refID(); err != nil {
			return err
		}
	}
	if info&(hasOrigin|hasRightOrigin) == 0 {
		named, err := r.varUint()
		if err != nil {
			return err
		}
		switch named {
		case 1:
			err = r.str()
		case 0:
			if r.nested++; r.guard == guardWire {
				return errNested
			}
			err = r.refID()
		default:
			err = errFlag
		}
		if err != nil {
			return err
		}
		if info&hasParentSub != 0 {
			if err := r.str(); err != nil {
				return err
			}
		}
	}
	switch info & 0x0f {
	case contentDeleted:
		n, err := r.u32()
		r.length = n
		return err
	case contentBinary:
		_, err := r.buf()
		return err
	case contentString:
		n, err := r.strLen()
		r.length = n
		return err
	case contentEmbed:
		return r.str()
	case contentFormat:
		if err := r.str(); err != nil {
			return err
		}
		return r.str()
	case contentType:
		ref, err := r.u8()
		if err != nil {
			return err
		}
		if ref > typeRefsMaxSafe {
			return errContent
		}
		if ref == typeXMLElement {
			return r.str()
		}
		return nil
	case contentAny:
		n, err := r.count()
		if err != nil {
			return err
		}
		r.length = n
		for ; n > 0; n-- {
			if err := r.any(0); err != nil {
				return err
			}
		}
		return nil
	}
	return errContent
}

func (r *updReader) update() error {
	clients, err := r.count()
	if err != nil {
		return err
	}
	for ; clients > 0; clients-- {
		blocks, err := r.count()
		if err != nil {
			return err
		}
		client, err := r.clientID()
		if err != nil {
			return err
		}
		clock, err := r.u32() // starting clock
		if err != nil {
			return err
		}
		if r.collect && blocks > 0 {
			r.authors = append(r.authors, client)
		}
		if err := r.inRange(clock, 0); err != nil {
			return err
		}
		r.client = client
		for ; blocks > 0; blocks-- {
			r.clock = clock
			if err := r.block(); err != nil {
				return err
			}
			if err := r.inRange(clock, r.length); err != nil {
				return err
			}
			clock += r.length
		}
		if r.clocks != nil && clock > r.clocks[client] {
			r.clocks[client] = clock
		}
	}
	// Delete set: clients × (client, ranges × (clock, len)).
	ds, err := r.count()
	if err != nil {
		return err
	}
	for ; ds > 0; ds-- {
		if _, err := r.clientID(); err != nil {
			return err
		}
		ranges, err := r.count()
		if err != nil {
			return err
		}
		for ; ranges > 0; ranges-- {
			if err := r.span(); err != nil {
				return err
			}
		}
	}
	return nil
}

// UpdateStateVector is the state an update brings a receiver up to, per
// author: for every client it carries items of, the clock after its last
// item. Delete sets add no clocks.
func UpdateStateVector(update []byte) (StateVector, error) {
	r := updReader{b: update, clocks: StateVector{}}
	if err := r.update(); err != nil {
		return nil, refused(err)
	}
	return r.clocks, nil
}
