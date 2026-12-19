package fedfiles

import (
	"encoding/hex"
	"errors"
	"fmt"
)

// Frame types of relay protocol 4 (§14.8.3).
const (
	FrameFileManifest = 13
	FrameFileAnnounce = 14
	FrameFileRemove   = 15
	FrameBlobWant     = 16
	FrameBlobChunk    = 17
	FrameBlobNack     = 18
	FrameFileAck      = 19
)

// Caps of the file frames (§14.8.3, §14.8.8).
const (
	MaxManifestPage = 5000
	MaxManifest     = 200_000
	ChunkBytes      = 64 << 10
	MaxWantBytes    = 4 << 20
	HashBytes       = 32
)

// Enumerations on the wire. Names are the vector and audit spelling.
var (
	RemoveReasons = map[uint64]string{1: "deleted", 2: "hidden"}
	NackCodes     = map[uint64]string{1: "unavailable", 2: "busy"}
	AckStates     = map[uint64]string{1: "present", 2: "removed", 3: "skipped"}
	SkipCauses    = map[uint64]string{1: "too_large", 2: "quota", 3: "type", 4: "integrity", 5: "scan", 6: "path"}
)

// Decode errors. A malformed frame closes the link (§14.8.3).
var (
	ErrTruncated = errors.New("truncated")
	ErrCap       = errors.New("cap")
	ErrInvalid   = errors.New("invalid")
)

// FileMeta is one manifest entry or announce.
type FileMeta struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"` // 64 lower-case hex characters
	Size   uint64 `json:"size"`
}

// Frame is any of frames 13–19, in the vector's field spelling. Fields a
// frame does not use stay zero.
type Frame struct {
	Type    string     `json:"type"`
	Entries []FileMeta `json:"entries,omitempty"` // fileManifest
	More    bool       `json:"more,omitempty"`    // fileManifest
	Path    string     `json:"path,omitempty"`
	SHA256  string     `json:"sha256,omitempty"`
	Size    uint64     `json:"size,omitempty"`   // fileAnnounce
	Reason  string     `json:"reason,omitempty"` // fileRemove
	Offset  uint64     `json:"offset,omitempty"` // blobWant, blobChunk
	Length  uint64     `json:"length,omitempty"` // blobWant
	Data    string     `json:"data,omitempty"`   // blobChunk, hex
	Code    string     `json:"code,omitempty"`   // blobNack
	Retry   *uint64    `json:"retry_after_ms,omitempty"`
	State   string     `json:"state,omitempty"` // fileAck
	Cause   string     `json:"cause,omitempty"` // fileAck skipped
}

var typeNames = map[uint64]string{
	FrameFileManifest: "fileManifest", FrameFileAnnounce: "fileAnnounce", FrameFileRemove: "fileRemove",
	FrameBlobWant: "blobWant", FrameBlobChunk: "blobChunk", FrameBlobNack: "blobNack", FrameFileAck: "fileAck",
}

func typeCode(name string) (uint64, bool) {
	for k, v := range typeNames {
		if v == name {
			return k, true
		}
	}
	return 0, false
}

func codeOf(m map[uint64]string, name string) (uint64, bool) {
	for k, v := range m {
		if v == name {
			return k, true
		}
	}
	return 0, false
}

// ---- lib0 varints --------------------------------------------------------

func putUint(dst []byte, v uint64) []byte {
	for v >= 0x80 {
		dst = append(dst, byte(v)|0x80)
		v >>= 7
	}
	return append(dst, byte(v))
}

func putBytes(dst, b []byte) []byte { return append(putUint(dst, uint64(len(b))), b...) }

type reader struct{ b []byte }

func (r *reader) uint() (uint64, error) {
	var v uint64
	var shift uint
	for i := 0; i < len(r.b); i++ {
		c := r.b[i]
		if shift == 63 && c > 1 {
			return 0, ErrInvalid
		}
		v |= uint64(c&0x7f) << shift
		if c < 0x80 {
			r.b = r.b[i+1:]
			return v, nil
		}
		shift += 7
		if shift > 63 {
			return 0, ErrInvalid
		}
	}
	return 0, ErrTruncated
}

func (r *reader) bytes(max uint64) ([]byte, error) {
	n, err := r.uint()
	if err != nil {
		return nil, err
	}
	if n > max {
		return nil, ErrCap
	}
	if uint64(len(r.b)) < n {
		return nil, ErrTruncated
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out, nil
}

func (r *reader) path() (string, error) {
	b, err := r.bytes(MaxPathBytes)
	if err != nil {
		return "", err
	}
	if len(b) == 0 {
		return "", ErrInvalid
	}
	return string(b), nil
}

func (r *reader) hash() (string, error) {
	b, err := r.bytes(HashBytes)
	if err != nil {
		return "", err
	}
	if len(b) != HashBytes {
		return "", ErrInvalid
	}
	return hex.EncodeToString(b), nil
}

func (r *reader) meta() (FileMeta, error) {
	p, err := r.path()
	if err != nil {
		return FileMeta{}, err
	}
	h, err := r.hash()
	if err != nil {
		return FileMeta{}, err
	}
	s, err := r.uint()
	if err != nil {
		return FileMeta{}, err
	}
	return FileMeta{Path: p, SHA256: h, Size: s}, nil
}

func (r *reader) enum(m map[uint64]string) (string, error) {
	v, err := r.uint()
	if err != nil {
		return "", err
	}
	s, ok := m[v]
	if !ok {
		return "", ErrInvalid
	}
	return s, nil
}

// ---- encode --------------------------------------------------------------

func putPath(dst []byte, p string) ([]byte, error) {
	if p == "" {
		return nil, ErrInvalid
	}
	if len(p) > MaxPathBytes {
		return nil, ErrCap
	}
	return putBytes(dst, []byte(p)), nil
}

func putHash(dst []byte, h string) ([]byte, error) {
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != HashBytes {
		return nil, ErrInvalid
	}
	return putBytes(dst, b), nil
}

func putMeta(dst []byte, m FileMeta) ([]byte, error) {
	dst, err := putPath(dst, m.Path)
	if err != nil {
		return nil, err
	}
	if dst, err = putHash(dst, m.SHA256); err != nil {
		return nil, err
	}
	return putUint(dst, m.Size), nil
}

// Encode writes one frame: varUint(type) body. It refuses what Decode
// would refuse, so a sender never emits a frame that closes the link.
func Encode(f Frame) ([]byte, error) {
	t, ok := typeCode(f.Type)
	if !ok {
		return nil, ErrInvalid
	}
	out := putUint(nil, t)
	var err error
	pathHash := func() {
		if out, err = putPath(out, f.Path); err == nil {
			out, err = putHash(out, f.SHA256)
		}
	}
	switch t {
	case FrameFileManifest:
		if len(f.Entries) > MaxManifestPage {
			return nil, ErrCap
		}
		out = putUint(out, uint64(len(f.Entries)))
		for _, m := range f.Entries {
			if out, err = putMeta(out, m); err != nil {
				return nil, err
			}
		}
		more := uint64(0)
		if f.More {
			more = 1
		}
		out = putUint(out, more)
	case FrameFileAnnounce:
		out, err = putMeta(out, FileMeta{Path: f.Path, SHA256: f.SHA256, Size: f.Size})
	case FrameFileRemove:
		if out, err = putPath(out, f.Path); err == nil {
			c, ok := codeOf(RemoveReasons, f.Reason)
			if !ok {
				return nil, ErrInvalid
			}
			out = putUint(out, c)
		}
	case FrameBlobWant:
		if pathHash(); err == nil {
			if f.Length == 0 {
				return nil, ErrInvalid
			}
			if f.Length > MaxWantBytes {
				return nil, ErrCap
			}
			out = putUint(putUint(out, f.Offset), f.Length)
		}
	case FrameBlobChunk:
		if pathHash(); err == nil {
			d, derr := hex.DecodeString(f.Data)
			if derr != nil || len(d) == 0 {
				return nil, ErrInvalid
			}
			if len(d) > ChunkBytes {
				return nil, ErrCap
			}
			out = putBytes(putUint(out, f.Offset), d)
		}
	case FrameBlobNack:
		if pathHash(); err == nil {
			c, ok := codeOf(NackCodes, f.Code)
			if !ok || (c == 2) != (f.Retry != nil) {
				return nil, ErrInvalid
			}
			out = putUint(out, c)
			if f.Retry != nil {
				out = putUint(out, *f.Retry)
			}
		}
	case FrameFileAck:
		if pathHash(); err == nil {
			s, ok := codeOf(AckStates, f.State)
			if !ok || (s == 3) != (f.Cause != "") {
				return nil, ErrInvalid
			}
			out = putUint(out, s)
			if s == 3 {
				c, ok := codeOf(SkipCauses, f.Cause)
				if !ok {
					return nil, ErrInvalid
				}
				out = putUint(out, c)
			}
		}
	}
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Decode reads one frame. Bytes after the defined fields are ignored, as
// for frames 1–12, so a later protocol may append optional fields.
func Decode(b []byte) (Frame, error) {
	r := &reader{b: b}
	t, err := r.uint()
	if err != nil {
		return Frame{}, err
	}
	name, ok := typeNames[t]
	if !ok {
		return Frame{}, fmt.Errorf("%w: frame type %d", ErrInvalid, t)
	}
	f := Frame{Type: name}
	pathHash := func() error {
		if f.Path, err = r.path(); err != nil {
			return err
		}
		f.SHA256, err = r.hash()
		return err
	}
	switch t {
	case FrameFileManifest:
		n, err := r.uint()
		if err != nil {
			return Frame{}, err
		}
		if n > MaxManifestPage {
			return Frame{}, ErrCap
		}
		f.Entries = []FileMeta{}
		for i := uint64(0); i < n; i++ {
			m, err := r.meta()
			if err != nil {
				return Frame{}, err
			}
			f.Entries = append(f.Entries, m)
		}
		more, err := r.uint()
		if err != nil {
			return Frame{}, err
		}
		if more > 1 {
			return Frame{}, ErrInvalid
		}
		f.More = more == 1
	case FrameFileAnnounce:
		m, err := r.meta()
		if err != nil {
			return Frame{}, err
		}
		f.Path, f.SHA256, f.Size = m.Path, m.SHA256, m.Size
	case FrameFileRemove:
		if f.Path, err = r.path(); err != nil {
			return Frame{}, err
		}
		if f.Reason, err = r.enum(RemoveReasons); err != nil {
			return Frame{}, err
		}
	case FrameBlobWant:
		if err := pathHash(); err != nil {
			return Frame{}, err
		}
		if f.Offset, err = r.uint(); err != nil {
			return Frame{}, err
		}
		if f.Length, err = r.uint(); err != nil {
			return Frame{}, err
		}
		if f.Length == 0 {
			return Frame{}, ErrInvalid
		}
		if f.Length > MaxWantBytes {
			return Frame{}, ErrCap
		}
	case FrameBlobChunk:
		if err := pathHash(); err != nil {
			return Frame{}, err
		}
		if f.Offset, err = r.uint(); err != nil {
			return Frame{}, err
		}
		d, err := r.bytes(ChunkBytes)
		if err != nil {
			return Frame{}, err
		}
		if len(d) == 0 {
			return Frame{}, ErrInvalid
		}
		f.Data = hex.EncodeToString(d)
	case FrameBlobNack:
		if err := pathHash(); err != nil {
			return Frame{}, err
		}
		if f.Code, err = r.enum(NackCodes); err != nil {
			return Frame{}, err
		}
		if f.Code == "busy" {
			v, err := r.uint()
			if err != nil {
				return Frame{}, err
			}
			f.Retry = &v
		}
	case FrameFileAck:
		if err := pathHash(); err != nil {
			return Frame{}, err
		}
		if f.State, err = r.enum(AckStates); err != nil {
			return Frame{}, err
		}
		if f.State == "skipped" {
			if f.Cause, err = r.enum(SkipCauses); err != nil {
				return Frame{}, err
			}
		}
	}
	return f, nil
}
