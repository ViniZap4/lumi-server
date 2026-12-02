package files

import (
	"bytes"
	"fmt"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// MaxPathBytes bounds a file's book-relative path (same as notes).
const MaxPathBytes = domain.MaxNotePathBytes

// SniffLen is how many leading bytes the content check looks at.
const SniffLen = 512

// kind groups the extensions whose content shares one signature check.
type kind int

const (
	kindPNG kind = iota
	kindJPEG
	kindGIF
	kindWebP
	kindAVIF
	kindMP4 // ISO BMFF video (mp4) and audio (m4a)
	kindMOV
	kindWebM
	kindMP3
	kindOgg
	kindWAV
	kindPDF
)

type fileType struct {
	mime string
	kind kind
}

// allowlist maps a lower-case extension to the exact Content-Type the
// server sends and the content signature the upload must carry
// (SPEC.md "Files" §allowlist). No SVG, HTML or anything scriptable: the
// GET route serves user bytes from the API origin.
var allowlist = map[string]fileType{
	".png":  {"image/png", kindPNG},
	".jpg":  {"image/jpeg", kindJPEG},
	".jpeg": {"image/jpeg", kindJPEG},
	".gif":  {"image/gif", kindGIF},
	".webp": {"image/webp", kindWebP},
	".avif": {"image/avif", kindAVIF},
	".mp4":  {"video/mp4", kindMP4},
	".webm": {"video/webm", kindWebM},
	".mov":  {"video/quicktime", kindMOV},
	".mp3":  {"audio/mpeg", kindMP3},
	".m4a":  {"audio/mp4", kindMP4},
	".ogg":  {"audio/ogg", kindOgg},
	".wav":  {"audio/wav", kindWAV},
	".pdf":  {"application/pdf", kindPDF},
}

// TypeOf returns the allow-listed type of a path by its extension
// (case-insensitive). ok is false for every other extension, notes
// (.md, .canvas) included.
func TypeOf(p string) (mime string, ok bool) {
	t, ok := allowlist[strings.ToLower(path.Ext(p))]
	return t.mime, ok
}

// Allowed reports whether p has an allow-listed extension.
func Allowed(p string) bool {
	_, ok := TypeOf(p)
	return ok
}

// ValidatePath enforces the canonical shape of a book-relative file path:
// the note rules (domain.ValidateNotePath) without the note extension.
//
//   - non-empty, at most MaxPathBytes, valid UTF-8, no NUL, no control
//     characters, no backslash;
//   - relative, no empty segments, no segment starting with "." (so no
//     ".", "..", hidden files or .lumi/);
//
// The extension is checked separately (TypeOf → 415). fs.SafeJoin stays
// the authoritative containment check on disk access.
func ValidatePath(p string) error {
	bad := func(why string) error {
		return fmt.Errorf("%w: invalid file path: %s", domain.ErrValidation, why)
	}
	if p == "" {
		return bad("empty")
	}
	if len(p) > MaxPathBytes {
		return bad("too long")
	}
	if !utf8.ValidString(p) {
		return bad("not UTF-8")
	}
	for _, r := range p {
		if r == '\\' || unicode.IsControl(r) {
			return bad("backslash or control character")
		}
	}
	if strings.HasPrefix(p, "/") {
		return bad("absolute")
	}
	for _, seg := range strings.Split(p, "/") {
		switch {
		case seg == "":
			return bad("empty segment")
		case strings.HasPrefix(seg, "."):
			return bad("dot-segment")
		case strings.TrimSpace(seg) != seg:
			return bad("segment with leading or trailing space")
		}
	}
	return nil
}

// ValidatePrefix checks a list prefix ("" or a directory such as
// "attachments/"): the path rules on its segments, trailing "/" allowed.
func ValidatePrefix(p string) error {
	p = strings.TrimSuffix(p, "/")
	if p == "" {
		return nil
	}
	return ValidatePath(p)
}

// SniffMatches reports whether head (the first SniffLen bytes or fewer)
// carries the content signature of p's extension. Extension and content
// must agree; a file whose bytes say something else is refused (415).
func SniffMatches(p string, head []byte) bool {
	t, ok := allowlist[strings.ToLower(path.Ext(p))]
	if !ok {
		return false
	}
	switch t.kind {
	case kindPNG:
		return bytes.HasPrefix(head, []byte("\x89PNG\r\n\x1a\n"))
	case kindJPEG:
		return bytes.HasPrefix(head, []byte{0xFF, 0xD8, 0xFF})
	case kindGIF:
		return bytes.HasPrefix(head, []byte("GIF87a")) || bytes.HasPrefix(head, []byte("GIF89a"))
	case kindWebP:
		return riff(head, "WEBP")
	case kindWAV:
		return riff(head, "WAVE")
	case kindAVIF:
		major, compat, ok := ftyp(head)
		if !ok {
			return false
		}
		for _, b := range append([]string{major}, compat...) {
			if b == "avif" || b == "avis" {
				return true
			}
		}
		return false
	case kindMP4:
		major, _, ok := ftyp(head)
		return ok && !isImageBrand(major) && major != "qt  "
	case kindMOV:
		if major, _, ok := ftyp(head); ok {
			return !isImageBrand(major)
		}
		// Classic QuickTime files start straight with an atom.
		if len(head) < 8 {
			return false
		}
		switch string(head[4:8]) {
		case "moov", "mdat", "wide", "free", "skip", "pnot":
			return true
		}
		return false
	case kindWebM:
		return bytes.HasPrefix(head, []byte{0x1A, 0x45, 0xDF, 0xA3})
	case kindMP3:
		if bytes.HasPrefix(head, []byte("ID3")) {
			return true
		}
		return len(head) >= 2 && head[0] == 0xFF && head[1]&0xE0 == 0xE0
	case kindOgg:
		return bytes.HasPrefix(head, []byte("OggS"))
	case kindPDF:
		return bytes.HasPrefix(head, []byte("%PDF-"))
	}
	return false
}

func riff(head []byte, form string) bool {
	return len(head) >= 12 && string(head[0:4]) == "RIFF" && string(head[8:12]) == form
}

// ftyp parses an ISO BMFF leading "ftyp" box: major brand and the
// compatible brands that fit in head.
func ftyp(head []byte) (major string, compat []string, ok bool) {
	if len(head) < 12 || string(head[4:8]) != "ftyp" {
		return "", nil, false
	}
	size := int(head[0])<<24 | int(head[1])<<16 | int(head[2])<<8 | int(head[3])
	major = string(head[8:12])
	end := min(size, len(head))
	for i := 16; i+4 <= end; i += 4 {
		compat = append(compat, string(head[i:i+4]))
	}
	return major, compat, true
}

// isImageBrand: HEIF/AVIF still images are not video.
func isImageBrand(b string) bool {
	switch b {
	case "avif", "avis", "heic", "heix", "mif1", "msf1":
		return true
	}
	return false
}
