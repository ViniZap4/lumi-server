package federation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/folders"
	"github.com/ViniZap4/lumi-server/internal/specops/fedfiles"
)

// The server's implementation against spec/vectors/fedfiles (vendored):
// refs.json (the reference extractor and resolver), eligibility.json
// (E(L) per link), transfer.json (the sender's chunking, the receiver's
// resume and its checks, through a real receiver). frames.json runs in
// TestFederation_AttachmentFramesRoundTripAndCaps.
func TestFederation_AttachmentVectors(t *testing.T) {
	t.Run("refs", vectorRefs)
	t.Run("eligibility", vectorEligibility)
	t.Run("transfer/chunks", vectorChunks)
	t.Run("transfer/resume", vectorResume)
	t.Run("transfer/receive", vectorReceive)
}

func vectorRefs(t *testing.T) {
	var v struct {
		Books map[string][]string `json:"books"`
		Cases []struct {
			Name        string         `json:"name"`
			Files       string         `json:"files"`
			Note        string         `json:"note"`
			Body        string         `json:"body"`
			Frontmatter map[string]any `json:"frontmatter"`
			Expect      []string       `json:"expect"`
		} `json:"cases"`
	}
	fedfilesVector(t, "refs.json", &v)
	for _, c := range v.Cases {
		book := v.Books[c.Files]
		atts := map[string]bool{}
		for _, p := range book {
			if isAttachment(p) {
				atts[p] = true
			}
		}
		rr := newRefResolver(book, atts)
		set := map[string]bool{}
		for _, r := range extractRefs(c.Body, c.Frontmatter) {
			if p, ok := rr.resolve(c.Note, r); ok {
				set[p] = true
			}
		}
		got := []string{}
		for p := range set {
			got = append(got, p)
		}
		sort.Strings(got)
		if len(c.Expect) == 0 {
			c.Expect = []string{}
		}
		if !equalStrings(got, c.Expect) {
			t.Errorf("%s: got %q, want %q", c.Name, got, c.Expect)
		}
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func vectorEligibility(t *testing.T) {
	var v struct {
		Cases []struct {
			Name string `json:"name"`
			fedfiles.World
			Expect struct {
				Eligible []string          `json:"eligible"`
				Excluded map[string]string `json:"excluded"`
			} `json:"expect"`
		} `json:"cases"`
	}
	fedfilesVector(t, "eligibility.json", &v)
	for _, c := range v.Cases {
		w := c.World
		got := map[string]string{}
		var eligible []string
		if why := linkReason(w.Link.Proto, w.Link.Mode, w.Link.Files, w.Link.Sealed); why != "" {
			for _, f := range w.Files {
				got[f.Path] = why
			}
		} else {
			ew := eligWorld{Carries: w.Carries, Refs: map[string][]RawRef{}}
			hidden := map[string]bool{}
			for _, n := range w.Notes {
				if n.Deleted {
					continue
				}
				ew.Notes = append(ew.Notes, eligNote{ID: n.Path, Path: n.Path})
				ew.Refs[n.Path] = extractRefs(n.Body, n.Frontmatter)
				hidden[n.Path] = n.Hidden
			}
			ew.NoteCarried = func(n eligNote) bool { return !hidden[n.ID] && w.Carries(n.Path) }
			for _, f := range w.Files {
				ew.Files = append(ew.Files, FileMeta{Path: f.Path})
			}
			res := classifyFiles(ew)
			for p, why := range res.Excluded {
				if why == reasonHiddenRefs {
					why = reasonUnref // the server's split of `unreferenced`
				}
				got[p] = why
			}
			// The follower's held-folder gate (offer): a new file waits.
			var held []*folders.Rule
			for _, h := range w.HeldFolders {
				held = append(held, &folders.Rule{Prefix: h, PrefixFold: folders.Fold(h)})
			}
			received := map[string]bool{}
			for _, p := range w.Received {
				received[p] = true
			}
			for p := range res.Eligible {
				if !received[p] && folders.UnderAny(held, p) {
					got[p] = reasonHeld
					continue
				}
				eligible = append(eligible, p)
			}
		}
		sort.Strings(eligible)
		if eligible == nil {
			eligible = []string{}
		}
		if !equalStrings(eligible, c.Expect.Eligible) {
			t.Errorf("%s: eligible %q, want %q", c.Name, eligible, c.Expect.Eligible)
		}
		for p, why := range c.Expect.Excluded {
			if got[p] != why {
				t.Errorf("%s: %s excluded as %q, want %q", c.Name, p, got[p], why)
			}
		}
		if len(got) != len(c.Expect.Excluded) {
			t.Errorf("%s: %d excluded, want %d", c.Name, len(got), len(c.Expect.Excluded))
		}
	}
}

type span struct {
	Offset uint64 `json:"offset"`
	Length uint64 `json:"length"`
}

type transferVectors struct {
	Chunks []struct {
		Name   string `json:"name"`
		Want   span   `json:"want"`
		Expect []span `json:"expect"`
	} `json:"chunks"`
	Resume []struct {
		Name    string           `json:"name"`
		Partial fedfiles.Partial `json:"partial"`
		Expect  struct {
			Action string `json:"action"`
			Want   *span  `json:"want"`
		} `json:"expect"`
	} `json:"resume"`
	Receive []struct {
		Name    string `json:"name"`
		Receipt struct {
			Announce struct {
				Path   string `json:"path"`
				SHA256 string `json:"sha256"`
				Size   uint64 `json:"size"`
			} `json:"announce"`
			MaxFileBytes uint64 `json:"max_file_bytes"`
			QuotaBytes   uint64 `json:"quota_bytes"`
			UsedBytes    uint64 `json:"used_bytes"`
			Chunks       []struct {
				Offset uint64 `json:"offset"`
				Data   any    `json:"data"`
			} `json:"chunks"`
			SniffOK bool   `json:"sniff_ok"`
			Scan    string `json:"scan"`
		} `json:"receipt"`
		Expect struct {
			Ack   string `json:"ack"`
			Cause string `json:"cause"`
		} `json:"expect"`
	} `json:"receive"`
}

// The sender splits each want into chunks of at most 64 KiB.
func vectorChunks(t *testing.T) {
	var v transferVectors
	fedfilesVector(t, "transfer.json", &v)
	var size uint64
	for _, c := range v.Chunks {
		size = max(size, c.Want.Offset+c.Want.Length)
	}
	home, _ := newPair(t)
	home.links.deps.Files.BytesPerSecond = 1 << 30
	data := pngBytes(int(size), 3)
	home.put("v/big.png", data)
	home.note("n", "n.md", "![[big.png]]\n")
	p := peerFollower(t, home, linkOpts{})
	m := p.manifest()["v/big.png"]
	for _, c := range v.Chunks {
		before := len(p.files())
		p.send(FileFrame{Type: frameBlobWant, Path: m.Path, Hash: m.Hash, Offset: c.Want.Offset, Length: c.Want.Length})
		var got []span
		waitFor(t, c.Name, func() bool {
			got = got[:0]
			var n uint64
			for _, f := range p.files()[before:] {
				if f.Type == frameBlobChunk {
					got = append(got, span{f.Offset, uint64(len(f.Data))})
					n += uint64(len(f.Data))
				}
			}
			return n == c.Want.Length
		})
		if len(got) != len(c.Expect) {
			t.Fatalf("%s: %d chunks, want %d", c.Name, len(got), len(c.Expect))
		}
		for i := range got {
			if got[i] != c.Expect[i] {
				t.Errorf("%s: chunk %d = %+v, want %+v", c.Name, i, got[i], c.Expect[i])
			}
		}
	}
}

// A partial found at the opening: resumed, verified or discarded.
func vectorResume(t *testing.T) {
	var v transferVectors
	fedfilesVector(t, "transfer.json", &v)
	for _, c := range v.Resume {
		t.Run(c.Name, func(t *testing.T) {
			_, fol := newPair(t)
			data := pngBytes(int(c.Partial.Size), 5)
			m := meta("v/f.png", data)
			fed := uuid.New()
			dir := filepath.Join(fol.partial, fed.String())
			_ = os.MkdirAll(dir, 0o700)
			part := filepath.Join(dir, m.Hash.String()+".part")
			body := data
			if c.Partial.Have <= uint64(len(data)) {
				body = data[:c.Partial.Have]
			} else {
				body = pngBytes(int(c.Partial.Have), 6)
			}
			if err := os.WriteFile(part, body, 0o600); err != nil {
				t.Fatal(err)
			}
			at := time.Now().Add(-time.Duration(c.Partial.AgeSeconds) * time.Second)
			_ = os.Chtimes(part, at, at)
			// Nothing is served: only the first decision is checked (a
			// transfer still running at the end would race the cleanup).
			h := peerHome(t, fol, linkOpts{followFed: fed})
			entries := []FileMeta{}
			if c.Partial.InManifest {
				entries = append(entries, m)
			}
			h.send(FileFrame{Type: frameFileManifest, Entries: entries})
			switch c.Expect.Action {
			case fedfiles.ResumeWant:
				w := h.waitFile("want", func(f FileFrame) bool { return f.Type == frameBlobWant })
				if w.Offset != c.Expect.Want.Offset || w.Length != c.Expect.Want.Length {
					t.Fatalf("want %d+%d, vector %+v", w.Offset, w.Length, *c.Expect.Want)
				}
			case fedfiles.ResumeVerify:
				if c.Partial.Size == 0 {
					// Verified at once; an empty .png then fails the
					// content check (a server rule, not the resume's).
					h.waitFile("ack", func(f FileFrame) bool { return f.Type == frameFileAck && f.Path == m.Path })
				} else {
					h.ack(m.Path, ackPresent, 0)
				}
				if h.wantCount(m.Path) != 0 {
					t.Fatal("a complete partial was fetched again")
				}
			case fedfiles.ResumeDiscard:
				if !c.Partial.InManifest {
					waitFor(t, "partial discarded", func() bool { _, err := os.Stat(part); return err != nil })
					return
				}
				w := h.waitFile("want", func(f FileFrame) bool { return f.Type == frameBlobWant })
				if w.Offset != 0 {
					t.Fatalf("discarded partial resumed at %d", w.Offset)
				}
			default:
				t.Fatalf("action %q", c.Expect.Action)
			}
		})
	}
}

// A receipt through a real receiver: the announce checks, the chunks as
// the vector sends them (on every want), then size, hash, sniff, scan.
func vectorReceive(t *testing.T) {
	var v transferVectors
	fedfilesVector(t, "transfer.json", &v)
	for _, c := range v.Receive {
		t.Run(c.Name, func(t *testing.T) {
			fastRetries(t)
			r := c.Receipt
			if !r.SniffOK {
				// The vectors pass the sniff verdict as an input; the
				// server sniffs for real: the same PNG bytes announced as
				// a .jpg fail the content check after the hash.
				r.Announce.Path = strings.TrimSuffix(r.Announce.Path, filepath.Ext(r.Announce.Path)) + ".jpg"
			}
			fol := newFileSide(t, uuid.New(), int64(r.MaxFileBytes))
			fol.links.deps.Files.QuotaBytes = func(context.Context, string) int64 { return int64(r.QuotaBytes) }
			switch r.Scan {
			case "none":
				fol.links.deps.Files.Scan = nil
			case "clean":
				fol.scan = func(string) ScanResult { return ScanClean }
			case "rejected":
				fol.scan = func(string) ScanResult { return ScanRejected }
			case "error":
				fol.scan = func(string) ScanResult { return ScanError }
			}
			fed := uuid.New()
			if r.UsedBytes > 0 {
				_ = fol.store.UpsertFileLinks(context.Background(), []FileLink{{FederationID: fed, Direction: fileDirIn,
					Path: "used/other.png", Hash: Hash{9}, Size: int64(r.UsedBytes), State: fileStatePresent}})
			}
			h := peerHome(t, fol, linkOpts{followFed: fed})
			hash, _ := hex.DecodeString(r.Announce.SHA256)
			var hh Hash
			copy(hh[:], hash)
			h.script = func(w FileFrame) []FileFrame {
				var out []FileFrame
				for _, ch := range r.Chunks {
					out = append(out, FileFrame{Type: frameBlobChunk, Path: w.Path, Hash: w.Hash, Offset: ch.Offset, Data: hexSpec(t, ch.Data)})
				}
				return out
			}
			h.send(FileFrame{Type: frameFileAnnounce, Path: r.Announce.Path, Hash: hh, Size: r.Announce.Size})
			switch c.Expect.Ack {
			case "present":
				h.ack(r.Announce.Path, ackPresent, 0)
				if sha256.Sum256(fol.read(r.Announce.Path)) != hh {
					t.Fatal("landed bytes differ")
				}
			case "skipped":
				h.ack(r.Announce.Path, ackSkipped, enumOf(t, skipCauseNames, c.Expect.Cause))
				if files := fol.has(r.Announce.Path); files {
					t.Fatal("skipped file stored")
				}
			case "pending":
				time.Sleep(300 * time.Millisecond)
				for _, f := range h.files() {
					if f.Type == frameFileAck {
						t.Fatalf("acknowledged %+v while the scan fails", f)
					}
				}
				if fol.has(r.Announce.Path) {
					t.Fatal("stored while the scan fails")
				}
			default:
				t.Fatalf("ack %q", c.Expect.Ack)
			}
		})
	}
}
