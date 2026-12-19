package federation

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The vendored vectors of spec/vectors/fedfiles (scripts/sync-spec.sh).
func fedfilesVector(t *testing.T, name string, into any) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "specops", "testdata", "fedfiles", name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, into); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

// hexSpec decodes a vector byte string: hex, {"repeat": hex, "count": n},
// or a list of those concatenated.
func hexSpec(t *testing.T, v any) []byte {
	t.Helper()
	switch x := v.(type) {
	case nil:
		return nil
	case string:
		b, err := hex.DecodeString(x)
		if err != nil {
			t.Fatalf("hex %q: %v", x, err)
		}
		return b
	case map[string]any:
		unit := hexSpec(t, x["repeat"])
		return bytes.Repeat(unit, int(x["count"].(float64)))
	case []any:
		var out []byte
		for _, e := range x {
			out = append(out, hexSpec(t, e)...)
		}
		return out
	}
	t.Fatalf("byte spec %T", v)
	return nil
}

// mustRaw encodes a file frame without the encoder's checks (tests that
// play a hostile peer).
func mustRaw(f FileFrame) []byte {
	out := writeVarUint(nil, f.Type)
	out = writeVarBytes(out, []byte(f.Path))
	out = writeVarBytes(out, f.Hash[:])
	out = writeVarUint(out, f.Offset)
	return writeVarBytes(out, f.Data)
}

func enumOf(t *testing.T, names map[uint64]string, v any) uint64 {
	t.Helper()
	if v == nil {
		return 0
	}
	for k, n := range names {
		if n == v.(string) {
			return k
		}
	}
	t.Fatalf("unknown enum %v", v)
	return 0
}

func vectorFrame(t *testing.T, in map[string]any) FileFrame {
	t.Helper()
	f := FileFrame{Type: enumOf(t, fileFrameNames, in["type"])}
	if p, ok := in["path"].(string); ok {
		f.Path = p
	}
	if h, ok := in["sha256"].(string); ok {
		f.Hash, _ = parseHash(h)
	}
	num := func(k string) uint64 {
		if v, ok := in[k].(float64); ok {
			return uint64(v)
		}
		return 0
	}
	f.Size, f.Offset, f.Length = num("size"), num("offset"), num("length")
	f.More, _ = in["more"].(bool)
	if es, ok := in["entries"].([]any); ok {
		f.Entries = []FileMeta{}
		for _, e := range es {
			m := e.(map[string]any)
			h, _ := parseHash(m["sha256"].(string))
			f.Entries = append(f.Entries, FileMeta{Path: m["path"].(string), Hash: h, Size: uint64(m["size"].(float64))})
		}
	}
	f.Reason = enumOf(t, removeReasonNames, in["reason"])
	f.Code = enumOf(t, nackCodeNames, in["code"])
	f.State = enumOf(t, ackStateNames, in["state"])
	f.Cause = enumOf(t, skipCauseNames, in["cause"])
	if r, ok := in["retry_after_ms"].(float64); ok {
		f.Retry, f.HasRetr = uint64(r), true
	}
	if d, ok := in["data"]; ok {
		f.Data = hexSpec(t, d)
	}
	return f
}

func sameFrame(a, b FileFrame) bool {
	if len(a.Entries) == 0 && len(b.Entries) == 0 {
		a.Entries, b.Entries = nil, nil
	}
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return bytes.Equal(ja, jb)
}

// The wire contract of relay protocol 4: every vector frame encodes to
// its bytes and decodes back; every malformed one is refused with its
// class (truncated, cap, invalid), so the link closes; trailing bytes are
// ignored; the encoder never emits what the decoder refuses.
func TestFederation_AttachmentFramesRoundTripAndCaps(t *testing.T) {
	var v struct {
		Caps   map[string]int `json:"caps"`
		Frames []struct {
			Name  string         `json:"name"`
			Frame map[string]any `json:"frame"`
			Hex   any            `json:"hex"`
		} `json:"frames"`
		DecodeErrors []struct {
			Name  string `json:"name"`
			Hex   any    `json:"hex"`
			Error string `json:"error"`
		} `json:"decode_errors"`
	}
	fedfilesVector(t, "frames.json", &v)
	caps := map[string]int{"max_path_bytes": fileMaxPathBytes, "hash_bytes": fileHashBytes,
		"max_manifest_page": fileMaxManifestPage, "max_manifest_entries": fileMaxManifest,
		"chunk_bytes": fileChunkBytes, "max_want_bytes": fileMaxWantBytes}
	for k, want := range v.Caps {
		if caps[k] != want {
			t.Errorf("cap %s = %d, vector %d", k, caps[k], want)
		}
	}
	for _, c := range v.Frames {
		want := vectorFrame(t, c.Frame)
		raw := hexSpec(t, c.Hex)
		got, err := decodeFileFrame(raw)
		if err != nil {
			t.Errorf("%s: decode: %v", c.Name, err)
			continue
		}
		if !sameFrame(got, want) {
			t.Errorf("%s: decoded %+v, want %+v", c.Name, got, want)
		}
		if strings.HasPrefix(c.Name, "trailing") {
			continue
		}
		enc, err := encodeFileFrame(want)
		if err != nil || !bytes.Equal(enc, raw) {
			t.Errorf("%s: encoded %x (%v), want %x", c.Name, enc, err, raw)
		}
		// Through the relay's frame decoder too.
		if fr, err := DecodeFrame(raw); err != nil || fr.File == nil || !sameFrame(*fr.File, want) {
			t.Errorf("%s: DecodeFrame: %v", c.Name, err)
		}
	}
	for _, c := range v.DecodeErrors {
		raw := hexSpec(t, c.Hex)
		_, err := decodeFileFrame(raw)
		var class error
		switch c.Error {
		case "truncated":
			class = errFrameTruncated
		case "cap":
			class = errFrameTooLarge
		case "invalid":
			class = errFileInvalid
		}
		if err == nil || !errors.Is(err, class) {
			t.Errorf("%s: err %v, want %s", c.Name, err, c.Error)
		}
	}
	// The encoder refuses what the decoder would refuse.
	bad := []FileFrame{
		{Type: frameFileRemove, Path: "", Reason: removeDeleted},
		{Type: frameFileRemove, Path: strings.Repeat("a", fileMaxPathBytes+1), Reason: removeDeleted},
		{Type: frameFileRemove, Path: "a.png", Reason: 3},
		{Type: frameBlobWant, Path: "a.png", Length: 0},
		{Type: frameBlobWant, Path: "a.png", Length: fileMaxWantBytes + 1},
		{Type: frameBlobChunk, Path: "a.png", Data: make([]byte, fileChunkBytes+1)},
		{Type: frameBlobChunk, Path: "a.png"},
		{Type: frameFileAck, Path: "a.png", State: ackSkipped, Cause: 7},
		{Type: frameFileManifest, Entries: make([]FileMeta, fileMaxManifestPage+1)},
	}
	for i, f := range bad {
		if _, err := encodeFileFrame(f); err == nil {
			t.Errorf("bad frame %d encoded", i)
		}
	}
}
