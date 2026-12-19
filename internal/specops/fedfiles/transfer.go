package fedfiles

import (
	"crypto/sha256"
	"encoding/hex"
)

// PartialLifetimeSeconds is how long a partial survives (§14.8.4).
const PartialLifetimeSeconds = 24 * 60 * 60

// Span is a byte range.
type Span struct {
	Offset uint64 `json:"offset"`
	Length uint64 `json:"length"`
}

// Chunks splits a want into the blobChunk ranges the sender answers with,
// in order: 64 KiB each, the last one shorter.
func Chunks(want Span) []Span {
	out := []Span{}
	for off, end := want.Offset, want.Offset+want.Length; off < end; off += ChunkBytes {
		n := uint64(ChunkBytes)
		if end-off < n {
			n = end - off
		}
		out = append(out, Span{off, n})
	}
	return out
}

// NextWant is the want a receiver sends for a file of size with have bytes
// already in its partial: from have, at most MaxWantBytes. ok is false when
// nothing is left to ask.
func NextWant(size, have uint64) (Span, bool) {
	if have >= size {
		return Span{}, false
	}
	n := size - have
	if n > MaxWantBytes {
		n = MaxWantBytes
	}
	return Span{have, n}, true
}

// Resume actions.
const (
	ResumeWant    = "want"
	ResumeVerify  = "verify"
	ResumeDiscard = "discard"
)

// Partial is a receiver's partial at a reopening (§14.8.4).
type Partial struct {
	Size       uint64 `json:"size"`        // announced size
	Have       uint64 `json:"have"`        // bytes on disk
	AgeSeconds uint64 `json:"age_seconds"` // since the partial was created
	InManifest bool   `json:"in_manifest"` // (path, sha256) still in home's manifest
}

// Resume says what a receiver does with a partial when the link reopens:
// discard it (too old, left the manifest, longer than announced), verify
// it (complete), or ask for the rest.
func Resume(p Partial) (string, Span) {
	switch {
	case p.AgeSeconds >= PartialLifetimeSeconds, !p.InManifest, p.Have > p.Size:
		return ResumeDiscard, Span{}
	}
	if w, ok := NextWant(p.Size, p.Have); ok {
		return ResumeWant, w
	}
	return ResumeVerify, Span{}
}

// Receive outcomes. Skipped carries a cause; pending means the scan hook
// failed (not a rejection) and the file stays out while it is retried.
const (
	AckPresent = "present"
	AckSkipped = "skipped"
	AckPending = "pending"
)

// Chunk is one received blobChunk.
type Chunk struct {
	Offset uint64 `json:"offset"`
	Data   string `json:"data"` // hex
}

// Receipt is one file a receiver is offered and the bytes it gets.
type Receipt struct {
	Announce     FileMeta `json:"announce"`
	MaxFileBytes uint64   `json:"max_file_bytes"`
	QuotaBytes   uint64   `json:"quota_bytes"`
	UsedBytes    uint64   `json:"used_bytes"`
	Chunks       []Chunk  `json:"chunks"`
	SniffOK      bool     `json:"sniff_ok"`
	Scan         string   `json:"scan"` // none | clean | rejected | error
}

// Receive runs the receiver's checks in the normative order. At the
// announce, before any transfer: path, type, too_large, quota. Per chunk:
// it must start at the partial's length and not pass the announced size
// (integrity). At the last byte (§14.8.4): size, hash (integrity), sniff
// (type), then the scan hook.
func Receive(r Receipt) (ack, cause string) {
	a := r.Announce
	switch {
	case !ValidPath(a.Path):
		return AckSkipped, "path"
	case !Allowed(a.Path):
		return AckSkipped, "type"
	case a.Size > r.MaxFileBytes:
		return AckSkipped, "too_large"
	case r.UsedBytes+a.Size > r.QuotaBytes:
		return AckSkipped, "quota"
	}
	var buf []byte
	for _, c := range r.Chunks {
		d, err := hex.DecodeString(c.Data)
		if err != nil || c.Offset != uint64(len(buf)) || uint64(len(buf)+len(d)) > a.Size {
			return AckSkipped, "integrity"
		}
		buf = append(buf, d...)
	}
	if uint64(len(buf)) != a.Size {
		return AckSkipped, "integrity"
	}
	sum := sha256.Sum256(buf)
	if hex.EncodeToString(sum[:]) != a.SHA256 {
		return AckSkipped, "integrity"
	}
	if !r.SniffOK {
		return AckSkipped, "type"
	}
	switch r.Scan {
	case "rejected":
		return AckSkipped, "scan"
	case "error":
		return AckPending, ""
	}
	return AckPresent, ""
}
