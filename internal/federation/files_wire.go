package federation

import (
	"encoding/hex"
	"errors"
	"fmt"
)

// Relay protocol 4: attachments on replica and mirror links
// (docs/SPEC-ENTERPRISE.md §14.8.3, LUMI-348). The receiver asks for each
// range it wants and the sender answers in chunks, on the same
// authenticated relay socket as the notes. The codec mirrors the spec's
// reference (spec/go/fedfiles, vendored as internal/specops/fedfiles)
// with raw bytes instead of hex; spec/vectors/fedfiles/frames.json pins
// both (TestFederation_AttachmentFramesRoundTripAndCaps).
const (
	frameFileManifest uint64 = 13 // varUint(n) n×fileMeta varUint(more)           home → follower
	frameFileAnnounce uint64 = 14 // fileMeta                                      home → follower
	frameFileRemove   uint64 = 15 // varBytes(path) varUint(reason)                home → follower
	frameBlobWant     uint64 = 16 // varBytes(path) sha256 varUint(off) varUint(len) follower → home
	frameBlobChunk    uint64 = 17 // varBytes(path) sha256 varUint(off) varBytes(data) home → follower
	frameBlobNack     uint64 = 18 // varBytes(path) sha256 varUint(code) [varUint(retry_after_ms)]
	frameFileAck      uint64 = 19 // varBytes(path) sha256 varUint(state) [varUint(cause)]
)

// filesMinProto is the first relay protocol that carries file frames.
const filesMinProto = 4

// File frame caps (§14.8.3, §14.8.8).
const (
	fileMaxPathBytes     = 4096
	fileHashBytes        = 32
	fileMaxManifestPage  = 5000
	fileMaxManifest      = 200_000
	fileChunkBytes       = 64 << 10
	fileMaxWantBytes     = 4 << 20
	minFileMetaBytes     = 1 + 1 + fileHashBytes + 1 // varBytes(path ≥1) varBytes(32) varUint
	partialLifetimeHours = 24
)

// Wire enumerations (§14.8.3). The names are the vector, audit and health
// spelling.
const (
	removeDeleted = 1
	removeHidden  = 2

	nackUnavailable = 1
	nackBusy        = 2

	ackPresent = 1
	ackRemoved = 2
	ackSkipped = 3
)

// Skip causes (fileAck, wire codes 1–6, §14.8.8).
const (
	causeTooLarge  = 1
	causeQuota     = 2
	causeType      = 3
	causeIntegrity = 4
	causeScan      = 5
	causePath      = 6
)

var (
	removeReasonNames = map[uint64]string{removeDeleted: "deleted", removeHidden: "hidden"}
	nackCodeNames     = map[uint64]string{nackUnavailable: "unavailable", nackBusy: "busy"}
	ackStateNames     = map[uint64]string{ackPresent: "present", ackRemoved: "removed", ackSkipped: "skipped"}
	skipCauseNames    = map[uint64]string{causeTooLarge: "too_large", causeQuota: "quota", causeType: "type",
		causeIntegrity: "integrity", causeScan: "scan", causePath: "path"}
	fileFrameNames = map[uint64]string{frameFileManifest: "fileManifest", frameFileAnnounce: "fileAnnounce",
		frameFileRemove: "fileRemove", frameBlobWant: "blobWant", frameBlobChunk: "blobChunk",
		frameBlobNack: "blobNack", frameFileAck: "fileAck"}
)

// Decode errors of a file frame (spec vectors `truncated`, `cap`,
// `invalid`). Any of them closes the link, like a malformed frame 1–12.
var (
	errFileTruncated = fmt.Errorf("%w (file frame)", errFrameTruncated)
	errFileCap       = fmt.Errorf("%w (file frame)", errFrameTooLarge)
	errFileInvalid   = errors.New("federation: invalid file frame")
)

// Hash is a raw SHA-256.
type Hash [fileHashBytes]byte

func (h Hash) String() string { return hex.EncodeToString(h[:]) }

// parseHash reads 64 hex characters.
func parseHash(s string) (Hash, bool) {
	var h Hash
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != fileHashBytes {
		return h, false
	}
	copy(h[:], b)
	return h, true
}

// FileMeta is one manifest entry or announce.
type FileMeta struct {
	Path string
	Hash Hash
	Size uint64
}

// FileFrame is a decoded frame 13–19; fields a frame does not use stay
// zero.
type FileFrame struct {
	Type    uint64
	Entries []FileMeta // fileManifest
	More    bool       // fileManifest
	Path    string
	Hash    Hash
	Size    uint64 // fileAnnounce
	Reason  uint64 // fileRemove
	Offset  uint64 // blobWant, blobChunk
	Length  uint64 // blobWant
	Data    []byte // blobChunk
	Code    uint64 // blobNack
	Retry   uint64 // blobNack busy
	HasRetr bool
	State   uint64 // fileAck
	Cause   uint64 // fileAck skipped
}

// ---- decode ----------------------------------------------------------------------

type fileReader struct{ b []byte }

func (r *fileReader) uint() (uint64, error) {
	var v uint64
	var shift uint
	for i := 0; i < len(r.b); i++ {
		c := r.b[i]
		if shift == 63 && c > 1 {
			return 0, errFileInvalid
		}
		v |= uint64(c&0x7f) << shift
		if c < 0x80 {
			r.b = r.b[i+1:]
			return v, nil
		}
		shift += 7
		if shift > 63 {
			return 0, errFileInvalid
		}
	}
	return 0, errFileTruncated
}

func (r *fileReader) bytes(max uint64) ([]byte, error) {
	n, err := r.uint()
	if err != nil {
		return nil, err
	}
	if n > max {
		return nil, errFileCap
	}
	if uint64(len(r.b)) < n {
		return nil, errFileTruncated
	}
	out := r.b[:n:n]
	r.b = r.b[n:]
	return out, nil
}

func (r *fileReader) path() (string, error) {
	b, err := r.bytes(fileMaxPathBytes)
	if err != nil {
		return "", err
	}
	if len(b) == 0 {
		return "", errFileInvalid
	}
	return string(b), nil
}

func (r *fileReader) hash() (Hash, error) {
	var h Hash
	b, err := r.bytes(fileHashBytes)
	if err != nil {
		return h, err
	}
	if len(b) != fileHashBytes {
		return h, errFileInvalid
	}
	copy(h[:], b)
	return h, nil
}

func (r *fileReader) meta() (FileMeta, error) {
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
	return FileMeta{Path: p, Hash: h, Size: s}, nil
}

func (r *fileReader) enum(m map[uint64]string) (uint64, error) {
	v, err := r.uint()
	if err != nil {
		return 0, err
	}
	if _, ok := m[v]; !ok {
		return 0, errFileInvalid
	}
	return v, nil
}

// decodeFileFrame reads a frame 13–19 (the type varint included). Bytes
// after the defined fields are ignored, as for frames 1–12. Data aliases
// buf.
func decodeFileFrame(buf []byte) (FileFrame, error) {
	r := &fileReader{b: buf}
	t, err := r.uint()
	if err != nil {
		return FileFrame{}, err
	}
	if _, ok := fileFrameNames[t]; !ok {
		return FileFrame{}, errFileInvalid
	}
	f := FileFrame{Type: t}
	pathHash := func() error {
		if f.Path, err = r.path(); err != nil {
			return err
		}
		f.Hash, err = r.hash()
		return err
	}
	switch t {
	case frameFileManifest:
		n, err := r.uint()
		if err != nil {
			return FileFrame{}, err
		}
		if n > fileMaxManifestPage {
			return FileFrame{}, errFileCap
		}
		// A count the body cannot hold is a lie: refuse before allocating.
		if n > uint64(len(r.b)/minFileMetaBytes) {
			return FileFrame{}, errFileTruncated
		}
		f.Entries = make([]FileMeta, 0, n)
		for i := uint64(0); i < n; i++ {
			m, err := r.meta()
			if err != nil {
				return FileFrame{}, err
			}
			f.Entries = append(f.Entries, m)
		}
		more, err := r.uint()
		if err != nil {
			return FileFrame{}, err
		}
		if more > 1 {
			return FileFrame{}, errFileInvalid
		}
		f.More = more == 1
	case frameFileAnnounce:
		m, err := r.meta()
		if err != nil {
			return FileFrame{}, err
		}
		f.Path, f.Hash, f.Size = m.Path, m.Hash, m.Size
	case frameFileRemove:
		if f.Path, err = r.path(); err != nil {
			return FileFrame{}, err
		}
		if f.Reason, err = r.enum(removeReasonNames); err != nil {
			return FileFrame{}, err
		}
	case frameBlobWant:
		if err := pathHash(); err != nil {
			return FileFrame{}, err
		}
		if f.Offset, err = r.uint(); err != nil {
			return FileFrame{}, err
		}
		if f.Length, err = r.uint(); err != nil {
			return FileFrame{}, err
		}
		if f.Length == 0 {
			return FileFrame{}, errFileInvalid
		}
		if f.Length > fileMaxWantBytes {
			return FileFrame{}, errFileCap
		}
	case frameBlobChunk:
		if err := pathHash(); err != nil {
			return FileFrame{}, err
		}
		if f.Offset, err = r.uint(); err != nil {
			return FileFrame{}, err
		}
		if f.Data, err = r.bytes(fileChunkBytes); err != nil {
			return FileFrame{}, err
		}
		if len(f.Data) == 0 {
			return FileFrame{}, errFileInvalid
		}
	case frameBlobNack:
		if err := pathHash(); err != nil {
			return FileFrame{}, err
		}
		if f.Code, err = r.enum(nackCodeNames); err != nil {
			return FileFrame{}, err
		}
		if f.Code == nackBusy {
			if f.Retry, err = r.uint(); err != nil {
				return FileFrame{}, err
			}
			f.HasRetr = true
		}
	case frameFileAck:
		if err := pathHash(); err != nil {
			return FileFrame{}, err
		}
		if f.State, err = r.enum(ackStateNames); err != nil {
			return FileFrame{}, err
		}
		if f.State == ackSkipped {
			if f.Cause, err = r.enum(skipCauseNames); err != nil {
				return FileFrame{}, err
			}
		}
	}
	return f, nil
}

// ---- encode ----------------------------------------------------------------------

func putFilePath(dst []byte, p string) ([]byte, error) {
	if p == "" {
		return nil, errFileInvalid
	}
	if len(p) > fileMaxPathBytes {
		return nil, errFileCap
	}
	return writeVarBytes(dst, []byte(p)), nil
}

func putFileMeta(dst []byte, m FileMeta) ([]byte, error) {
	dst, err := putFilePath(dst, m.Path)
	if err != nil {
		return nil, err
	}
	dst = writeVarBytes(dst, m.Hash[:])
	return writeVarUint(dst, m.Size), nil
}

// encodeFileFrame writes one frame 13–19. It refuses what the decoder
// would refuse, so a sender never emits a frame that closes the link.
func encodeFileFrame(f FileFrame) ([]byte, error) {
	if _, ok := fileFrameNames[f.Type]; !ok {
		return nil, errFileInvalid
	}
	out := writeVarUint(nil, f.Type)
	var err error
	pathHash := func() {
		if out, err = putFilePath(out, f.Path); err == nil {
			out = writeVarBytes(out, f.Hash[:])
		}
	}
	switch f.Type {
	case frameFileManifest:
		if len(f.Entries) > fileMaxManifestPage {
			return nil, errFileCap
		}
		out = writeVarUint(out, uint64(len(f.Entries)))
		for _, m := range f.Entries {
			if out, err = putFileMeta(out, m); err != nil {
				return nil, err
			}
		}
		more := uint64(0)
		if f.More {
			more = 1
		}
		out = writeVarUint(out, more)
	case frameFileAnnounce:
		out, err = putFileMeta(out, FileMeta{Path: f.Path, Hash: f.Hash, Size: f.Size})
	case frameFileRemove:
		if out, err = putFilePath(out, f.Path); err == nil {
			if _, ok := removeReasonNames[f.Reason]; !ok {
				return nil, errFileInvalid
			}
			out = writeVarUint(out, f.Reason)
		}
	case frameBlobWant:
		if pathHash(); err == nil {
			if f.Length == 0 {
				return nil, errFileInvalid
			}
			if f.Length > fileMaxWantBytes {
				return nil, errFileCap
			}
			out = writeVarUint(writeVarUint(out, f.Offset), f.Length)
		}
	case frameBlobChunk:
		if pathHash(); err == nil {
			if len(f.Data) == 0 {
				return nil, errFileInvalid
			}
			if len(f.Data) > fileChunkBytes {
				return nil, errFileCap
			}
			out = writeVarBytes(writeVarUint(out, f.Offset), f.Data)
		}
	case frameBlobNack:
		if pathHash(); err == nil {
			if _, ok := nackCodeNames[f.Code]; !ok || (f.Code == nackBusy) != f.HasRetr {
				return nil, errFileInvalid
			}
			out = writeVarUint(out, f.Code)
			if f.HasRetr {
				out = writeVarUint(out, f.Retry)
			}
		}
	case frameFileAck:
		if pathHash(); err == nil {
			if _, ok := ackStateNames[f.State]; !ok || (f.State == ackSkipped) != (f.Cause != 0) {
				return nil, errFileInvalid
			}
			out = writeVarUint(out, f.State)
			if f.State == ackSkipped {
				if _, ok := skipCauseNames[f.Cause]; !ok {
					return nil, errFileInvalid
				}
				out = writeVarUint(out, f.Cause)
			}
		}
	}
	if err != nil {
		return nil, err
	}
	return out, nil
}

// mustFileFrame encodes a frame built by this server (always well formed
// by construction); a programming error drops the frame, never the link.
func mustFileFrame(f FileFrame) []byte {
	b, err := encodeFileFrame(f)
	if err != nil {
		return nil
	}
	return b
}

// isFileFrame reports a frame type of relay protocol 4.
func isFileFrame(t uint64) bool { return t >= frameFileManifest && t <= frameFileAck }
