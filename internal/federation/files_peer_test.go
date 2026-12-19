package federation

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

// peerEnd is the test's end of one relay socket: it plays the other
// server by hand (a fake follower against a real home, or a fake home
// against a real follower), decoding everything the real side writes.
type peerEnd struct {
	t      *testing.T
	conn   *pipeConn
	sess   *Session
	cancel func()

	mu     sync.Mutex
	frames []Frame
	at     []time.Time
	// serve answers blobWant frames (fake home): data per path.
	serve map[string][]byte
	// serveLimit caps the bytes answered per want (0: all).
	serveLimit uint64
	// script, when set, answers every blobWant instead of serve.
	script func(w FileFrame) []FileFrame
	wants  []FileFrame
}

// peerFollower runs a real home session against the test.
func peerFollower(t *testing.T, home *fileSide, o linkOpts) *peerEnd {
	t.Helper()
	if o.peer == "" {
		o.peer = peerA
	}
	if o.proto == 0 {
		o.proto = RelayProtoVersion
	}
	if o.homeFed == uuid.Nil {
		o.homeFed = uuid.New()
	}
	home.store.register(o.homeFed, home.vault, o.peer)
	sessConn, testConn := newPipePair()
	ctx, cancel := context.WithCancel(context.Background())
	s := home.links.NewSessionWith(ctx, sessConn, home.vault, o.peer, "home", SessionOptions{
		PeerProto: o.proto, Mode: o.mode, FederationID: o.homeFed, FilesOff: o.homeOff})
	p := &peerEnd{t: t, conn: testConn, sess: s, cancel: cancel}
	go func() { _ = s.Run() }()
	go p.loop()
	t.Cleanup(cancel)
	return p
}

// peerHome runs a real follower session against the test.
func peerHome(t *testing.T, fol *fileSide, o linkOpts) *peerEnd {
	t.Helper()
	if o.proto == 0 {
		o.proto = RelayProtoVersion
	}
	if o.followFed == uuid.Nil {
		o.followFed = uuid.New()
	}
	fol.store.register(o.followFed, fol.vault, "https://home.example")
	sessConn, testConn := newPipePair()
	ctx, cancel := context.WithCancel(context.Background())
	s := fol.links.NewSessionWith(ctx, sessConn, fol.vault, "https://home.example", "follower", SessionOptions{
		PeerProto: o.proto, Mode: o.mode, FederationID: o.followFed, FilesOff: o.followOff})
	p := &peerEnd{t: t, conn: testConn, sess: s, cancel: cancel, serve: map[string][]byte{}}
	go func() { _ = s.Run() }()
	go p.loop()
	t.Cleanup(cancel)
	return p
}

func (p *peerEnd) loop() {
	for {
		_, b, err := p.conn.ReadMessage()
		if err != nil {
			return
		}
		f, err := DecodeFrame(b)
		if err != nil {
			continue
		}
		p.mu.Lock()
		p.frames = append(p.frames, f)
		p.at = append(p.at, time.Now())
		var answer [][]byte
		if f.File != nil && f.File.Type == frameBlobWant {
			p.wants = append(p.wants, *f.File)
			if p.script != nil {
				for _, r := range p.script(*f.File) {
					b, err := encodeFileFrame(r)
					if err != nil {
						b = mustRaw(r)
					}
					answer = append(answer, b)
				}
			} else if data, ok := p.serve[f.File.Path]; ok {
				end := min(f.File.Offset+f.File.Length, uint64(len(data)))
				if p.serveLimit > 0 {
					end = min(end, f.File.Offset+p.serveLimit)
				}
				for off := f.File.Offset; off < end; off += fileChunkBytes {
					e := min(off+fileChunkBytes, end)
					answer = append(answer, mustFileFrame(FileFrame{Type: frameBlobChunk, Path: f.File.Path, Hash: f.File.Hash, Offset: off, Data: data[off:e]}))
				}
			}
		}
		p.mu.Unlock()
		for _, a := range answer {
			_ = p.conn.WriteMessage(binaryMessage, a)
		}
	}
}

func (p *peerEnd) send(f FileFrame) {
	p.t.Helper()
	b, err := encodeFileFrame(f)
	if err != nil {
		p.t.Fatalf("encode %d: %v", f.Type, err)
	}
	_ = p.conn.WriteMessage(binaryMessage, b)
}

func (p *peerEnd) files() []FileFrame {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []FileFrame
	for _, f := range p.frames {
		if f.File != nil {
			out = append(out, *f.File)
		}
	}
	return out
}

func (p *peerEnd) all() []Frame {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]Frame(nil), p.frames...)
}

func (p *peerEnd) wantCount(path string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, w := range p.wants {
		if w.Path == path {
			n++
		}
	}
	return n
}

// waitFile waits for a file frame matching pred and returns it.
func (p *peerEnd) waitFile(what string, pred func(FileFrame) bool) FileFrame {
	p.t.Helper()
	var got FileFrame
	waitFor(p.t, what, func() bool {
		for _, f := range p.files() {
			if pred(f) {
				got = f
				return true
			}
		}
		return false
	})
	return got
}

// manifest waits for the last fileManifest page and returns every entry.
func (p *peerEnd) manifest() map[string]FileMeta {
	p.t.Helper()
	p.waitFile("last file manifest page", func(f FileFrame) bool { return f.Type == frameFileManifest && !f.More })
	out := map[string]FileMeta{}
	for _, f := range p.files() {
		if f.Type == frameFileManifest {
			for _, e := range f.Entries {
				out[e.Path] = e
			}
		}
	}
	return out
}

// named: every path any file frame named.
func (p *peerEnd) named() map[string]bool {
	out := map[string]bool{}
	for _, f := range p.files() {
		if f.Type == frameFileManifest {
			for _, e := range f.Entries {
				out[e.Path] = true
			}
			continue
		}
		out[f.Path] = true
	}
	return out
}

func (p *peerEnd) ack(path string, state, cause uint64) FileFrame {
	p.t.Helper()
	return p.waitFile("fileAck for "+path, func(f FileFrame) bool {
		return f.Type == frameFileAck && f.Path == path && f.State == state && (cause == 0 || f.Cause == cause)
	})
}

func (p *peerEnd) chunkBytes(path string) int {
	n := 0
	for _, f := range p.files() {
		if f.Type == frameBlobChunk && f.Path == path {
			n += len(f.Data)
		}
	}
	return n
}

// want sends a blobWant for a whole file (≤ 4 MiB).
func (p *peerEnd) want(m FileMeta) {
	p.send(FileFrame{Type: frameBlobWant, Path: m.Path, Hash: m.Hash, Offset: 0, Length: max(1, min(m.Size, fileMaxWantBytes))})
}

func (p *peerEnd) hasNoteFrames() bool {
	for _, f := range p.all() {
		if f.File == nil {
			return true
		}
	}
	return false
}
