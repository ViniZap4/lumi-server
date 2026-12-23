package federation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
)

// Attachments in federation, wave E10a (docs/SPEC-ENTERPRISE.md §14.8).
// Every test name of §14.8.11 lives here; the wire round trip is in
// files_wire_test.go and the vectors in files_vectors_test.go.

const testMax = 25 << 20

func meta(p string, data []byte) FileMeta {
	return FileMeta{Path: p, Hash: sha256.Sum256(data), Size: uint64(len(data))}
}

func pdfBytes(n int) []byte {
	b := bytes.Repeat([]byte{'x'}, n)
	copy(b, "%PDF-1.4\n")
	return b
}

func newPair(t *testing.T) (home, fol *fileSide) {
	vault := uuid.New()
	return newFileSide(t, vault, testMax), newFileSide(t, vault, testMax)
}

// restrictedHome gives home the rule RH/ readable by peerA's group only.
func restrictedHome(home *fileSide) *e6Home {
	e6 := &e6Home{}
	e6.set(folders.ACL{SubjectKind: folders.SubjectRemoteGroup, SubjectRef: "eng@" + peerA, Level: folders.Read})
	e6.install(home.relaySide, "RH/")
	return e6
}

// ---- eligibility (§14.8.1) ------------------------------------------------------------

func TestFederation_AttachmentOnlyReferencedTravels(t *testing.T) {
	home, fol := newPair(t)
	foto, doc, orfao := pngBytes(70000, 1), pdfBytes(3000), pngBytes(500, 2)
	home.put("attachments/foto.png", foto)
	home.put("attachments/doc.pdf", doc)
	home.put("attachments/orfao.png", orfao)
	home.note("n1", "Comece aqui.md", "![[foto.png]] e ![](attachments/doc.pdf)\n")
	l := linkFiles(t, home, fol, linkOpts{})

	waitFor(t, "referenced files on the follower", func() bool {
		return bytes.Equal(fol.read("attachments/foto.png"), foto) && bytes.Equal(fol.read("attachments/doc.pdf"), doc)
	})
	waitFor(t, "home's out rows acknowledged", func() bool {
		r1, ok1 := home.store.row(l.homeFed, fileDirOut, "attachments/foto.png")
		r2, ok2 := home.store.row(l.homeFed, fileDirOut, "attachments/doc.pdf")
		return ok1 && ok2 && r1.State == fileStatePresent && r2.State == fileStatePresent
	})
	if r, ok := fol.store.row(l.followFed, fileDirIn, "attachments/foto.png"); !ok || r.State != fileStatePresent || r.Hash != sha256.Sum256(foto) {
		t.Fatalf("follower in row: %+v %v", r, ok)
	}
	if fol.has("attachments/orfao.png") || l.spy.namedPaths(t)["attachments/orfao.png"] {
		t.Fatal("an orphan travelled")
	}
}

func TestFederation_AttachmentOrphanNeverSent(t *testing.T) {
	home, _ := newPair(t)
	foto, orfao := pngBytes(1000, 1), pngBytes(1000, 2)
	home.put("attachments/foto.png", foto)
	home.put("attachments/orfao.png", orfao)
	home.note("n1", "a.md", "![[foto.png]]\n")
	p := peerFollower(t, home, linkOpts{})
	got := p.manifest()
	if len(got) != 1 || got["attachments/foto.png"].Hash != sha256.Sum256(foto) {
		t.Fatalf("manifest = %v", got)
	}
	home.put("attachments/outro.png", pngBytes(900, 3)) // a later orphan
	home.links.ReconcileFilesNow()
	time.Sleep(2 * fileRecomputeDelay)
	// A want for the orphan with its true hash: the same refusal as for
	// a path that does not exist.
	p.want(meta("attachments/orfao.png", orfao))
	p.waitFile("nack", func(f FileFrame) bool { return f.Type == frameBlobNack && f.Path == "attachments/orfao.png" })
	for path := range p.named() {
		if path != "attachments/foto.png" && path != "attachments/orfao.png" {
			t.Fatalf("orphan %q named on the link", path)
		}
	}
	if p.chunkBytes("attachments/orfao.png") != 0 {
		t.Fatal("orphan bytes served")
	}
}

func TestFederation_AttachmentRestrictedNeverToUnentitledPeer(t *testing.T) {
	home, _ := newPair(t)
	restrictedHome(home)
	folha := pngBytes(2000, 7)
	home.put("RH/folha.png", folha)
	home.note("rh", "RH/Folha.md", "![[folha.png]]\n")
	// An open note pointing at the restricted file does not carry it.
	home.note("pub", "Pub.md", "![](RH/folha.png)\n")
	a := peerFollower(t, home, linkOpts{peer: peerA})
	b := peerFollower(t, home, linkOpts{peer: peerB})
	if _, ok := a.manifest()["RH/folha.png"]; !ok {
		t.Fatal("the entitled peer did not get the restricted file")
	}
	if len(b.manifest()) != 0 {
		t.Fatalf("unentitled peer's manifest: %v", b.manifest())
	}
	b.want(meta("RH/folha.png", folha))
	b.waitFile("nack", func(f FileFrame) bool { return f.Type == frameBlobNack })
	if b.chunkBytes("RH/folha.png") != 0 {
		t.Fatal("restricted bytes served to the unentitled peer")
	}
	for _, f := range b.files() {
		if f.Type != frameFileManifest && f.Type != frameBlobNack {
			t.Fatalf("unentitled peer got file frame %d for %q", f.Type, f.Path)
		}
	}
}

func TestFederation_AttachmentReferencedOnlyByHiddenNoteNotSent(t *testing.T) {
	home, _ := newPair(t)
	restrictedHome(home)
	home.put("attachments/anexo.png", pngBytes(800, 4))
	home.note("rh", "RH/Sec.md", "![[anexo.png]]\n")
	b := peerFollower(t, home, linkOpts{peer: peerB})
	if len(b.manifest()) != 0 || b.named()["attachments/anexo.png"] {
		t.Fatal("a file referenced only by a note the peer cannot see was named")
	}
	// Control: the entitled peer gets it through the same note.
	a := peerFollower(t, home, linkOpts{peer: peerA})
	if _, ok := a.manifest()["attachments/anexo.png"]; !ok {
		t.Fatal("entitled peer did not get the file")
	}
}

func TestFederation_AttachmentPreProto4PeerGetsNoFileFrames(t *testing.T) {
	home, _ := newPair(t)
	data := pngBytes(800, 4)
	home.put("attachments/foto.png", data)
	home.note("n1", "a.md", "![[foto.png]]\n")
	p := peerFollower(t, home, linkOpts{proto: 3})
	waitFor(t, "note opening", p.hasNoteFrames)
	p.want(meta("attachments/foto.png", data)) // even when asked
	time.Sleep(300 * time.Millisecond)
	if n := len(p.files()); n != 0 {
		t.Fatalf("a v3 peer got %d file frames", n)
	}
}

func TestFederation_AttachmentSwitchOffSendsNothing(t *testing.T) {
	home, fol := newPair(t)
	data := pngBytes(800, 4)
	home.put("attachments/foto.png", data)
	home.note("n1", "a.md", "![[foto.png]] ![[novo.png]]\n")
	p := peerFollower(t, home, linkOpts{homeOff: true})
	if got := p.manifest(); len(got) != 0 {
		t.Fatalf("switch off: manifest %v", got)
	}
	home.put("attachments/novo.png", pngBytes(500, 9))
	time.Sleep(3 * fileRecomputeDelay)
	p.want(meta("attachments/foto.png", data))
	p.waitFile("nack", func(f FileFrame) bool { return f.Type == frameBlobNack })
	for _, f := range p.files() {
		if f.Type == frameFileAnnounce || f.Type == frameBlobChunk {
			t.Fatalf("switch off sent frame %d", f.Type)
		}
	}
	// The follower's own switch: it ignores home's frames, asks nothing.
	l := linkFiles(t, home, fol, linkOpts{peer: peerB, followOff: true})
	waitFor(t, "note on the follower", func() bool { return hasNote(fol.relaySide, fol.vault, "n1") })
	time.Sleep(300 * time.Millisecond)
	if l.back.countFile(t, frameBlobWant, "") != 0 || fol.has("attachments/foto.png") {
		t.Fatal("a follower with the switch off fetched files")
	}
}

func TestFederation_AttachmentSealedBookNoFrames(t *testing.T) {
	home, _ := newPair(t)
	data := pngBytes(800, 4)
	home.put("attachments/foto.png", data)
	home.note("n1", "a.md", "![[foto.png]]\n")
	home.links.deps.Files.Sealed = func(context.Context, uuid.UUID) bool { return true }
	p := peerFollower(t, home, linkOpts{})
	waitFor(t, "note opening", p.hasNoteFrames)
	p.want(meta("attachments/foto.png", data))
	time.Sleep(300 * time.Millisecond)
	if n := len(p.files()); n != 0 {
		t.Fatalf("sealed book: %d file frames", n)
	}
}

// ---- no oracle (§14.8.3) -------------------------------------------------------------

func TestFederation_AttachmentWantUnannouncedIsUniformUnavailable(t *testing.T) {
	home, _ := newPair(t)
	restrictedHome(home)
	orfao, folha := pngBytes(700, 1), pngBytes(900, 2)
	home.put("attachments/orfao.png", orfao)
	home.put("RH/folha.png", folha)
	home.note("rh", "RH/Folha.md", "![[folha.png]]\n")
	p := peerFollower(t, home, linkOpts{peer: peerB})
	p.manifest()
	probes := []FileMeta{
		{Path: "nao/existe.png", Hash: sha256.Sum256([]byte("x")), Size: 1},
		meta("attachments/orfao.png", orfao),
		meta("RH/folha.png", folha),
	}
	for _, m := range probes {
		p.want(m)
	}
	var shapes [][]byte
	for _, m := range probes {
		n := p.waitFile("nack "+m.Path, func(f FileFrame) bool { return f.Type == frameBlobNack && f.Path == m.Path })
		if n.Code != nackUnavailable || n.HasRetr || n.Hash != m.Hash {
			t.Fatalf("%s: nack %+v", m.Path, n)
		}
		n.Path, n.Hash = "", Hash{}
		b, _ := encodeFileFrame(n)
		shapes = append(shapes, b)
	}
	if !bytes.Equal(shapes[0], shapes[1]) || !bytes.Equal(shapes[1], shapes[2]) {
		t.Fatal("refusals differ: an oracle")
	}
	waitFor(t, "probes counted", func() bool {
		for _, h := range home.links.Health() {
			if h.PeerURL == peerB && h.Denied[DenyFile] >= 3 {
				return true
			}
		}
		return false
	})
	denied := home.auditsOf(domain.ActionFederationPeerDenied)
	if len(denied) != 1 || denied[0].payload["reason"] != "file" {
		t.Fatalf("peer_denied audits = %+v (want one per minute)", denied)
	}
	for k, v := range denied[0].payload {
		if s, ok := v.(string); ok && (strings.Contains(s, "png") || strings.Contains(s, "RH")) {
			t.Fatalf("audit %q leaks a path: %q", k, s)
		}
	}
}

func TestFederation_AttachmentWantRecheckedAfterACLChange(t *testing.T) {
	home, _ := newPair(t)
	e6 := restrictedHome(home)
	folha := pngBytes(200000, 5)
	home.put("RH/folha.png", folha)
	home.note("rh", "RH/Folha.md", "![[folha.png]]\n")
	p := peerFollower(t, home, linkOpts{peer: peerA})
	m := p.manifest()["RH/folha.png"]
	p.send(FileFrame{Type: frameBlobWant, Path: m.Path, Hash: m.Hash, Offset: 0, Length: fileChunkBytes})
	waitFor(t, "first chunk", func() bool { return p.chunkBytes(m.Path) == fileChunkBytes })
	// The row goes; no control push yet: the next want is rechecked now.
	e6.set()
	p.send(FileFrame{Type: frameBlobWant, Path: m.Path, Hash: m.Hash, Offset: fileChunkBytes, Length: fileChunkBytes})
	n := p.waitFile("nack", func(f FileFrame) bool { return f.Type == frameBlobNack })
	if n.Code != nackUnavailable {
		t.Fatalf("nack %+v", n)
	}
	time.Sleep(100 * time.Millisecond)
	if got := p.chunkBytes(m.Path); got != fileChunkBytes {
		t.Fatalf("served %d bytes after the ACL change", got)
	}
}

func TestFederation_AttachmentDedupeOnlyFromSameLink(t *testing.T) {
	home, fol := newPair(t)
	data := pngBytes(150000, 6)
	// The follower already holds the same bytes as its own file.
	fol.put("minha/copia.png", data)
	home.put("attachments/foto.png", data)
	home.note("n1", "a.md", "![[foto.png]]\n")
	l := linkFiles(t, home, fol, linkOpts{})
	waitFor(t, "file landed", func() bool { return bytes.Equal(fol.read("attachments/foto.png"), data) })
	if got := l.spy.chunkBytes(t, "attachments/foto.png"); got != len(data) {
		t.Fatalf("home sent %d of %d bytes: the receiver deduped against a replica-own file", got, len(data))
	}
}

// ---- integrity and safety (§14.8.4, §14.8.7) -------------------------------------------

func TestFederation_AttachmentHashMismatchDiscarded(t *testing.T) {
	fastRetries(t)
	_, fol := newPair(t)
	good, bad := pngBytes(5000, 1), pngBytes(5000, 2)
	h := peerHome(t, fol, linkOpts{})
	h.serve["attachments/foto.png"] = bad
	m := meta("attachments/foto.png", good)
	h.send(FileFrame{Type: frameFileAnnounce, Path: m.Path, Hash: m.Hash, Size: m.Size})
	h.ack(m.Path, ackSkipped, causeIntegrity)
	if n := h.wantCount(m.Path); n != fileIntegrityRetries {
		t.Fatalf("fetched %d times, want %d", n, fileIntegrityRetries)
	}
	if fol.has(m.Path) {
		t.Fatal("bytes with the wrong hash landed")
	}
	if _, err := os.Stat(filepath.Join(fol.partial, h.sess.fedID.String(), m.Hash.String()+".part")); err == nil {
		t.Fatal("partial kept")
	}
	rej := fol.auditsOf(domain.ActionFederationFileRejected)
	if len(rej) != 1 || rej[0].payload["cause"] != "integrity" || rej[0].payload["sha256_prefix"] != m.Hash.String()[:12] {
		t.Fatalf("file_rejected = %+v", rej)
	}
	if _, ok := rej[0].payload["path"]; ok {
		t.Fatal("audit holds a path")
	}
}

func TestFederation_AttachmentSizeOverReceiverLimitSkipped(t *testing.T) {
	fol := newFileSide(t, uuid.New(), 1000)
	h := peerHome(t, fol, linkOpts{})
	data := pngBytes(5000, 1)
	h.serve["attachments/grande.png"] = data
	m := meta("attachments/grande.png", data)
	h.send(FileFrame{Type: frameFileAnnounce, Path: m.Path, Hash: m.Hash, Size: m.Size})
	h.ack(m.Path, ackSkipped, causeTooLarge)
	time.Sleep(100 * time.Millisecond)
	if h.wantCount(m.Path) != 0 || fol.has(m.Path) {
		t.Fatal("an over-limit file was fetched")
	}
}

func TestFederation_AttachmentSniffMismatchRejected(t *testing.T) {
	_, fol := newPair(t)
	h := peerHome(t, fol, linkOpts{})
	html := []byte("<html><script>alert(1)</script></html>" + strings.Repeat(" ", 500))
	h.serve["attachments/foto.png"] = html
	m := meta("attachments/foto.png", html)
	h.send(FileFrame{Type: frameFileAnnounce, Path: m.Path, Hash: m.Hash, Size: m.Size})
	h.ack(m.Path, ackSkipped, causeType)
	if fol.has(m.Path) {
		t.Fatal("content that is not a PNG landed as .png")
	}
	if rej := fol.auditsOf(domain.ActionFederationFileRejected); len(rej) != 1 || rej[0].payload["cause"] != "type" {
		t.Fatalf("file_rejected = %+v", rej)
	}
}

func TestFederation_AttachmentNonAllowlistedPathNeverStored(t *testing.T) {
	_, fol := newPair(t)
	h := peerHome(t, fol, linkOpts{})
	for _, p := range []string{"x/script.svg", "Notas/x.md", "dados.csv", "pagina.html"} {
		data := []byte("<svg onload=alert(1)>")
		h.serve[p] = data
		m := meta(p, data)
		h.send(FileFrame{Type: frameFileAnnounce, Path: m.Path, Hash: m.Hash, Size: m.Size})
		h.ack(p, ackSkipped, causeType)
		if h.wantCount(p) != 0 || fol.has(p) {
			t.Fatalf("%s fetched or stored", p)
		}
	}
}

func TestFederation_AttachmentPathTraversalRefused(t *testing.T) {
	_, fol := newPair(t)
	h := peerHome(t, fol, linkOpts{})
	data := pngBytes(300, 1)
	for _, p := range []string{"../evil.png", "/abs.png", `a\b.png`, ".lumi/x.png", "RH/../../x.png", "a/./b.png"} {
		h.serve[p] = data
		h.send(FileFrame{Type: frameFileAnnounce, Path: p, Hash: sha256.Sum256(data), Size: uint64(len(data))})
		h.ack(p, ackSkipped, causePath)
		if h.wantCount(p) != 0 {
			t.Fatalf("%q fetched", p)
		}
	}
	for _, p := range []string{filepath.Join(fol.root, "..", "evil.png"), filepath.Join(fol.root, "..", "x.png"), "/abs.png"} {
		if _, err := os.Stat(p); err == nil {
			t.Fatalf("%s written", p)
		}
	}
	waitFor(t, "path refusals counted", func() bool {
		for _, hh := range fol.links.Health() {
			if hh.Denied[DenyFile] >= 6 {
				return true
			}
		}
		return false
	})
}

func TestFederation_AttachmentScanHookRejectsAndFailsClosed(t *testing.T) {
	fastRetries(t)
	_, fol := newPair(t)
	bad, later := pngBytes(400, 1), pngBytes(400, 2)
	var verdict atomic.Int32 // for `later`: 0 error, 1 clean
	fol.scan = func(p string) ScanResult {
		if strings.HasPrefix(filepath.Base(p), Hash(sha256.Sum256(bad)).String()) {
			return ScanRejected
		}
		if verdict.Load() == 1 {
			return ScanClean
		}
		return ScanError
	}
	h := peerHome(t, fol, linkOpts{})
	h.serve["a/bad.png"], h.serve["a/later.png"] = bad, later
	for p, d := range map[string][]byte{"a/bad.png": bad, "a/later.png": later} {
		m := meta(p, d)
		h.send(FileFrame{Type: frameFileAnnounce, Path: m.Path, Hash: m.Hash, Size: m.Size})
	}
	h.ack("a/bad.png", ackSkipped, causeScan)
	time.Sleep(200 * time.Millisecond)
	if fol.has("a/bad.png") || fol.has("a/later.png") {
		t.Fatal("a file the scan did not pass landed")
	}
	for _, f := range h.files() {
		if f.Type == frameFileAck && f.Path == "a/later.png" {
			t.Fatalf("scan error acknowledged: %+v", f)
		}
	}
	verdict.Store(1)
	h.ack("a/later.png", ackPresent, 0)
	if !bytes.Equal(fol.read("a/later.png"), later) {
		t.Fatal("file did not land after the scan passed")
	}

	// The hook itself: exit 0 clean, 1 rejected, else fail closed; no
	// shell, an empty environment.
	dir := t.TempDir()
	script := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ctx := context.Background()
	if got := NewScanHook(script("ok", `[ -z "$HOME$USER$LUMI_DATABASE_URL" ] && [ -f "$1" ] && exit 0; exit 3`))(ctx, script("arg", "")); got != ScanClean {
		t.Fatalf("clean hook = %v (env not empty or arg missing)", got)
	}
	if got := NewScanHook(script("rej", "exit 1"))(ctx, dir); got != ScanRejected {
		t.Fatalf("rejecting hook = %v", got)
	}
	if got := NewScanHook(script("err", "exit 2"))(ctx, dir); got != ScanError {
		t.Fatalf("failing hook = %v", got)
	}
	if got := NewScanHook(filepath.Join(dir, "missing"))(ctx, dir); got != ScanError {
		t.Fatalf("missing hook = %v", got)
	}
	if CheckScanCmd("scan.sh") == nil || CheckScanCmd(filepath.Join(dir, "missing")) == nil || CheckScanCmd(dir) == nil {
		t.Fatal("boot accepted a relative, missing or non-file scan command")
	}
	noexec := filepath.Join(dir, "noexec")
	_ = os.WriteFile(noexec, []byte("#!/bin/sh\n"), 0o600)
	if CheckScanCmd(noexec) == nil || CheckScanCmd(script("good", "exit 0")) != nil {
		t.Fatal("boot check of the executable bit")
	}
}

func TestFederation_AttachmentServedWithPinnedType(t *testing.T) {
	_, fol := newPair(t)
	h := peerHome(t, fol, linkOpts{})
	// A PNG head followed by markup: it lands, and is served as a PNG.
	poly := append(pngBytes(64, 1), []byte("<html><script>alert(1)</script>")...)
	h.serve["attachments/foto.png"] = poly
	m := meta("attachments/foto.png", poly)
	h.send(FileFrame{Type: frameFileAnnounce, Path: m.Path, Hash: m.Hash, Size: m.Size})
	h.ack(m.Path, ackPresent, 0)
	f, info, err := fol.book.Open(context.Background(), fol.vault, m.Path)
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if info.MIME != "image/png" || info.SHA256 != m.Hash.String() {
		t.Fatalf("served as %q (%s)", info.MIME, info.SHA256)
	}
	if fi, _ := os.Stat(filepath.Join(fol.root, "attachments", "foto.png")); fi.Mode().Perm()&0o111 != 0 {
		t.Fatal("received file is executable")
	}
}

// ---- transport (§14.8.2, §14.8.4, §14.8.8) ---------------------------------------------------

func TestFederation_AttachmentResumeFromPartial(t *testing.T) {
	_, fol := newPair(t)
	data := pngBytes(200000, 3)
	m := meta("attachments/grande.png", data)
	fed := uuid.New()
	h1 := peerHome(t, fol, linkOpts{followFed: fed})
	h1.serve[m.Path] = data
	h1.serveLimit = fileChunkBytes // only the first chunk, then the link drops
	h1.send(FileFrame{Type: frameFileManifest, Entries: []FileMeta{m}})
	part := filepath.Join(fol.partial, fed.String(), m.Hash.String()+".part")
	waitFor(t, "partial with one chunk", func() bool {
		fi, err := os.Stat(part)
		return err == nil && fi.Size() == fileChunkBytes
	})
	if fi, _ := os.Stat(part); fi.Mode().Perm() != 0o600 {
		t.Fatalf("partial mode %v", fi.Mode().Perm())
	}
	h1.cancel()
	waitFor(t, "session closed", func() bool { return len(fol.links.sessionsFor(fol.vault)) == 0 })

	h2 := peerHome(t, fol, linkOpts{followFed: fed})
	h2.serve[m.Path] = data
	h2.send(FileFrame{Type: frameFileManifest, Entries: []FileMeta{m}})
	w := h2.waitFile("want", func(f FileFrame) bool { return f.Type == frameBlobWant })
	if w.Offset != fileChunkBytes {
		t.Fatalf("resumed at %d, want %d", w.Offset, fileChunkBytes)
	}
	h2.ack(m.Path, ackPresent, 0)
	if !bytes.Equal(fol.read(m.Path), data) {
		t.Fatal("resumed file differs")
	}
	if _, err := os.Stat(part); err == nil {
		t.Fatal("partial left after landing")
	}
}

// slowConn writes slowly and records the order of frame types.
type slowConn struct {
	*pipeConn
	mu    sizedLog
	delay time.Duration
}

type sizedLog struct {
	m     chan struct{}
	types []uint64
}

func (c *slowConn) WriteMessage(_ int, b []byte) error {
	time.Sleep(c.delay)
	f, _ := DecodeFrame(b)
	c.mu.m <- struct{}{}
	c.mu.types = append(c.mu.types, f.Type)
	<-c.mu.m
	return nil
}

func (c *slowConn) order() []uint64 {
	c.mu.m <- struct{}{}
	defer func() { <-c.mu.m }()
	return append([]uint64(nil), c.mu.types...)
}

func TestFederation_AttachmentNoteFramesPreemptChunks(t *testing.T) {
	// Writer level: with the bulk lane saturated, a burst of note frames
	// goes out back to back, at most one chunk (the one being written)
	// in between (§14.8.2).
	rs := newRelaySide(t)
	a, _ := newPipePair()
	conn := &slowConn{pipeConn: a, delay: 2 * time.Millisecond, mu: sizedLog{m: make(chan struct{}, 1)}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := rs.links.NewSessionWith(ctx, conn, uuid.New(), peerA, "home", SessionOptions{PeerProto: RelayProtoVersion})
	go s.writePump()
	defer s.close()
	chunk := mustFileFrame(FileFrame{Type: frameBlobChunk, Path: "a.png", Hash: Hash{1}, Offset: 0, Data: make([]byte, fileChunkBytes)})
	go func() {
		for {
			select {
			case s.bulkCh <- chunk:
			case <-s.done:
				return
			}
		}
	}()
	waitFor(t, "chunks flowing", func() bool { return len(conn.order()) >= 5 })
	note := EncodeNoteHide("n1")
	for i := 0; i < 20; i++ {
		s.send(note)
	}
	waitFor(t, "notes written", func() bool {
		n := 0
		for _, ty := range conn.order() {
			if ty == frameNoteHide {
				n++
			}
		}
		return n == 20
	})
	first, last := -1, -1
	for i, ty := range conn.order() {
		if ty == frameNoteHide {
			if first < 0 {
				first = i
			}
			last = i
		}
	}
	if last-first+1 > 21 {
		t.Fatalf("%d chunks interleaved with 20 note frames", last-first+1-20)
	}

	// End to end: a 25 MiB transfer at the default rate; a live edit's
	// update reaches the peer behind at most one chunk.
	home, fol := newPair(t)
	big := pngBytes(25<<20, 9)
	home.put("attachments/video.png", big)
	home.note("n1", "a.md", "![[video.png]]\n")
	l := linkFiles(t, home, fol, linkOpts{})
	waitFor(t, "transfer under way", func() bool { return l.spy.chunkBytes(t, "attachments/video.png") > 1<<20 })
	var worst time.Duration
	for i := 0; i < 10; i++ {
		before := len(l.spy.decoded(t))
		start := time.Now()
		home.localEdit(t, home.vault, "n1", "![[video.png]]\nedit "+strings.Repeat("x", i+1)+"\n")
		var lat time.Duration
		waitFor(t, "edit relayed", func() bool {
			fr := l.spy.decoded(t)
			for j := before; j < len(fr); j++ {
				if fr[j].File == nil && fr[j].Type == frameNoteSync {
					lat = time.Since(start)
					chunks := 0
					for k := before; k < j; k++ {
						if fr[k].File != nil && fr[k].File.Type == frameBlobChunk {
							chunks++
						}
					}
					if chunks > 1 {
						t.Fatalf("edit waited behind %d chunks", chunks)
					}
					return true
				}
			}
			return false
		})
		worst = max(worst, lat)
		time.Sleep(20 * time.Millisecond)
	}
	if l.spy.chunkBytes(t, "attachments/video.png") >= len(big) {
		t.Log("transfer finished before the edits; the ordering check still held")
	}
	// Generous under -race on a shared machine; the ordering check above
	// is the contract, this bounds the absolute cost.
	if worst > 250*time.Millisecond {
		t.Fatalf("worst edit relay latency %v during a 25 MiB transfer", worst)
	}
	t.Logf("worst edit relay latency during a 25 MiB transfer: %v", worst)
}

func TestFederation_AttachmentBusyAndRateLimit(t *testing.T) {
	home, _ := newPair(t)
	home.links.deps.Files.BytesPerSecond = 512 << 10 // link share: 128 KiB/s
	var metas []FileMeta
	body := ""
	for i := 0; i < 6; i++ {
		p := "big/" + string(rune('a'+i)) + ".png"
		d := pngBytes(1<<20, byte(i))
		home.put(p, d)
		metas = append(metas, meta(p, d))
		body += "![[" + p + "]]\n"
	}
	home.note("n1", "a.md", body)
	p := peerFollower(t, home, linkOpts{})
	p.manifest()
	start := time.Now()
	for _, m := range metas {
		p.want(m)
	}
	busy := 0
	waitFor(t, "two busy nacks", func() bool {
		busy = 0
		for _, f := range p.files() {
			if f.Type == frameBlobNack && f.Code == nackBusy {
				if !f.HasRetr || f.Retry != fileBusyRetry {
					t.Fatalf("busy without retry_after_ms: %+v", f)
				}
				busy++
			}
		}
		return busy == 2
	})
	time.Sleep(time.Second - time.Since(start))
	sent := 0
	for _, m := range metas {
		sent += p.chunkBytes(m.Path)
	}
	// One second at 128 KiB/s plus the burst and the chunk in flight.
	if limit := 128<<10 + 128<<10 + fileChunkBytes; sent > limit {
		t.Fatalf("sent %d bytes in 1 s, limit %d", sent, limit)
	}
	if sent == 0 {
		t.Fatal("nothing served")
	}
}

func TestFederation_AttachmentQuotaSkipsAndAuditsOncePerDay(t *testing.T) {
	_, fol := newPair(t)
	fol.links.deps.Files.QuotaBytes = func(context.Context, string) int64 { return 1000 }
	h := peerHome(t, fol, linkOpts{})
	for i, p := range []string{"q/a.png", "q/b.png", "q/c.png"} {
		d := pngBytes(600, byte(i))
		h.serve[p] = d
		m := meta(p, d)
		h.send(FileFrame{Type: frameFileAnnounce, Path: m.Path, Hash: m.Hash, Size: m.Size})
		if i == 0 {
			h.ack(p, ackPresent, 0)
		} else {
			h.ack(p, ackSkipped, causeQuota)
		}
	}
	q := fol.auditsOf(domain.ActionFederationFileQuota)
	if len(q) != 1 {
		t.Fatalf("file_quota audits = %d, want 1 a day", len(q))
	}
	if q[0].payload["used_bytes"] != int64(600) || q[0].payload["quota_bytes"] != int64(1000) {
		t.Fatalf("payload %+v", q[0].payload)
	}
	if fol.has("q/b.png") || fol.has("q/c.png") {
		t.Fatal("over-quota file stored")
	}
	// Quota 0 (trust override): no files from this peer.
	fol.links.deps.Files.QuotaBytes = func(context.Context, string) int64 { return 0 }
	d := pngBytes(10, 9)
	h.send(FileFrame{Type: frameFileAnnounce, Path: "q/d.png", Hash: sha256.Sum256(d), Size: 10})
	h.ack("q/d.png", ackSkipped, causeQuota)
}

// ---- lifecycle (§14.8.5, §14.8.6) -----------------------------------------------------------

func TestFederation_AttachmentDeleteOnlyToHoldingLinks(t *testing.T) {
	home, _ := newPair(t)
	restrictedHome(home)
	folha := pngBytes(500, 1)
	home.put("RH/folha.png", folha)
	home.note("rh", "RH/Folha.md", "![[folha.png]]\n")
	fedA := uuid.New()
	a := peerFollower(t, home, linkOpts{peer: peerA, homeFed: fedA})
	b := peerFollower(t, home, linkOpts{peer: peerB})
	m := a.manifest()["RH/folha.png"]
	b.manifest()
	a.send(FileFrame{Type: frameFileAck, Path: m.Path, Hash: m.Hash, State: ackPresent})
	waitFor(t, "row present", func() bool {
		r, ok := home.store.row(fedA, fileDirOut, m.Path)
		return ok && r.State == fileStatePresent
	})
	if err := home.book.Delete(context.Background(), home.vault, m.Path, uuid.New(), "", ""); err != nil {
		t.Fatal(err)
	}
	rm := a.waitFile("fileRemove", func(f FileFrame) bool { return f.Type == frameFileRemove && f.Path == m.Path })
	if rm.Reason != removeDeleted {
		t.Fatalf("reason %d", rm.Reason)
	}
	if r, _ := home.store.row(fedA, fileDirOut, m.Path); r.State != fileStateRemoving {
		t.Fatalf("row %+v, want removing until the ack", r)
	}
	a.send(FileFrame{Type: frameFileAck, Path: m.Path, Hash: m.Hash, State: ackRemoved})
	waitFor(t, "erasure trail cleared on ack", func() bool {
		_, ok := home.store.row(fedA, fileDirOut, m.Path)
		return !ok
	})
	time.Sleep(100 * time.Millisecond)
	if b.named()[m.Path] {
		t.Fatal("a link that never held the file learnt its path")
	}
}

func TestFederation_AttachmentOfflineDeleteReconciledOnOpening(t *testing.T) {
	home, fol := newPair(t)
	data := pngBytes(800, 1)
	home.put("attachments/foto.png", data)
	home.note("n1", "a.md", "![[foto.png]]\n")
	hf, ff := uuid.New(), uuid.New()
	l := linkFiles(t, home, fol, linkOpts{homeFed: hf, followFed: ff})
	waitFor(t, "landed and acknowledged", func() bool {
		r, ok := home.store.row(hf, fileDirOut, "attachments/foto.png")
		return fol.has("attachments/foto.png") && ok && r.State == fileStatePresent
	})
	l.cancel()
	waitFor(t, "link down", func() bool { return len(home.links.sessionsFor(home.vault)) == 0 })
	if err := home.book.Delete(context.Background(), home.vault, "attachments/foto.png", uuid.New(), "", ""); err != nil {
		t.Fatal(err)
	}
	if r, _ := home.store.row(hf, fileDirOut, "attachments/foto.png"); r.State != fileStateRemoving {
		t.Fatalf("offline link's row %+v, want removing", r)
	}
	linkFiles(t, home, fol, linkOpts{homeFed: hf, followFed: ff})
	waitFor(t, "removed on the follower at reopening", func() bool { return !fol.has("attachments/foto.png") })
	waitFor(t, "ack cleared the trail", func() bool {
		_, ok := home.store.row(hf, fileDirOut, "attachments/foto.png")
		_, ok2 := fol.store.row(ff, fileDirIn, "attachments/foto.png")
		return !ok && !ok2
	})
}

func TestFederation_AttachmentRuleCreatedRemovesBeforeControl(t *testing.T) {
	home, _ := newPair(t)
	plano := pngBytes(600, 2)
	home.put("Docs/plano.png", plano)
	home.note("d", "Docs/Plano.md", "![[plano.png]]\n")
	// The rule does not exist yet: the folder is open.
	e6 := &e6Home{}
	e6.install(home.relaySide, "Docs/")
	var created atomic.Bool
	rules := home.links.deps.FolderRules
	home.links.deps.FolderRules = func(ctx context.Context, v uuid.UUID) ([]*folders.Rule, error) {
		if !created.Load() {
			return nil, nil
		}
		return rules(ctx, v)
	}
	p := peerFollower(t, home, linkOpts{peer: peerA})
	if _, ok := p.manifest()["Docs/plano.png"]; !ok {
		t.Fatal("open file not sent")
	}
	// A rule is created over the folder; the peer is not on it.
	opening := len(p.all()) // has a document of its own
	created.Store(true)
	home.links.PushControl(home.vault, nil, nil)
	rmAt, docAt := -1, -1
	waitFor(t, "the new document", func() bool {
		rmAt, docAt = -1, -1
		for i, f := range p.all() {
			if f.File != nil && f.File.Type == frameFileRemove && f.File.Path == "Docs/plano.png" && f.File.Reason == removeHidden && rmAt < 0 {
				rmAt = i
			}
			if f.Type == frameControlState && i >= opening && docAt < 0 {
				docAt = i
			}
		}
		return docAt >= 0
	})
	if rmAt < 0 || docAt < rmAt {
		t.Fatalf("fileRemove at %d, new document at %d: the remove must come first", rmAt, docAt)
	}
	p.want(meta("Docs/plano.png", plano))
	p.waitFile("nack", func(f FileFrame) bool { return f.Type == frameBlobNack })
	if p.chunkBytes("Docs/plano.png") != 0 {
		t.Fatal("served after the rule")
	}
}

func TestFederation_AttachmentRenameDedupedNoTransfer(t *testing.T) {
	home, fol := newPair(t)
	data := pngBytes(120000, 4)
	home.put("attachments/foto.png", data)
	home.note("n1", "a.md", "![[foto.png]]\n")
	l := linkFiles(t, home, fol, linkOpts{})
	waitFor(t, "landed", func() bool { return bytes.Equal(fol.read("attachments/foto.png"), data) })
	// The rename: a put at the new path, the note follows, the old path
	// is deleted.
	home.put("attachments/renomeada.png", data)
	home.editRefs("n1", "![[renomeada.png]]\n")
	if err := home.book.Delete(context.Background(), home.vault, "attachments/foto.png", uuid.New(), "", ""); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "renamed on the follower", func() bool {
		return bytes.Equal(fol.read("attachments/renomeada.png"), data) && !fol.has("attachments/foto.png")
	})
	if n := l.spy.chunkBytes(t, "attachments/renomeada.png"); n != 0 {
		t.Fatalf("rename transferred %d bytes", n)
	}
}

func TestFederation_AttachmentHeldFolderNotFetchedUntilSettled(t *testing.T) {
	_, fol := newPair(t)
	var held atomic.Bool
	held.Store(true)
	fol.links.deps.HeldFolders = func(context.Context, uuid.UUID) []*folders.Rule {
		if !held.Load() {
			return nil
		}
		return []*folders.Rule{{Prefix: "RH/", PrefixFold: folders.Fold("RH/")}}
	}
	fol.links.deps.ReleaseHeld = func(context.Context, uuid.UUID, []string) { held.Store(false) }
	h := peerHome(t, fol, linkOpts{})
	data := pngBytes(300, 1)
	m := meta("RH/novo.png", data)
	h.serve[m.Path] = data
	h.send(FileFrame{Type: frameFileManifest, Entries: []FileMeta{m}})
	time.Sleep(300 * time.Millisecond)
	if h.wantCount(m.Path) != 0 || fol.has(m.Path) {
		t.Fatal("a new file under a held folder was fetched")
	}
	// The note opening is done and the folder settles.
	h.sess.opened.Store(true)
	h.sess.flushHeld()
	h.ack(m.Path, ackPresent, 0)
}

func TestFederation_AttachmentSeverPurgesRestrictedKeepsOpen(t *testing.T) {
	for _, how := range []string{"unlink", "home_revoke", "trust_revoke", "promote_sweep"} {
		t.Run(how, func(t *testing.T) {
			fx := newFileSeverFixture(t)
			fx.receive("RH/folha.png", pngBytes(300, 1))
			fx.receive("Docs/aberto.png", pngBytes(300, 2))
			fx.sever(how)
			if fx.side.has("RH/folha.png") {
				t.Fatal("restricted attachment kept after sever")
			}
			if !fx.side.has("Docs/aberto.png") {
				t.Fatal("open attachment purged")
			}
			if rows, _ := fx.side.store.FileLinks(context.Background(), fx.fed.ID, fileDirIn); len(rows) != 0 {
				t.Fatalf("rows left: %v", rows)
			}
			if _, err := os.Stat(filepath.Join(fx.side.partial, fx.fed.ID.String())); err == nil {
				t.Fatal("partials of the ended link kept")
			}
			if !fx.marked() {
				t.Fatal("ended link not marked swept")
			}
		})
	}
}

func TestFederation_AttachmentSweepRetriesFailedPurge(t *testing.T) {
	fx := newFileSeverFixture(t)
	fx.receive("RH/folha.png", pngBytes(300, 1))
	fx.side.store.failDel = true
	fx.sever("unlink")
	if fx.marked() {
		t.Fatal("marked swept although the purge failed")
	}
	fx.side.store.failDel = false
	fx.svc.SweepSevered(context.Background())
	if fx.side.has("RH/folha.png") || !fx.marked() {
		t.Fatal("sweep did not finish the purge")
	}
}

func TestFederation_AttachmentReplicaOwnFileBecomesConflictCopy(t *testing.T) {
	_, fol := newPair(t)
	mine, theirs := pngBytes(400, 1), pngBytes(400, 2)
	fol.put("attachments/foto.png", mine)
	h := peerHome(t, fol, linkOpts{})
	m := meta("attachments/foto.png", theirs)
	h.serve[m.Path] = theirs
	h.send(FileFrame{Type: frameFileAnnounce, Path: m.Path, Hash: m.Hash, Size: m.Size})
	h.ack(m.Path, ackPresent, 0)
	if !bytes.Equal(fol.read("attachments/foto.png"), theirs) {
		t.Fatal("home's file did not win the path")
	}
	if !bytes.Equal(fol.read("attachments/foto (conflito offline).png"), mine) {
		t.Fatal("replica's own file not kept as the conflict copy")
	}
	// Home removes it later: only home's file goes, never the copy.
	h.send(FileFrame{Type: frameFileRemove, Path: m.Path, Reason: removeDeleted})
	h.ack(m.Path, ackRemoved, 0)
	if fol.has(m.Path) || !fol.has("attachments/foto (conflito offline).png") {
		t.Fatal("removal touched the conflict copy")
	}
}

func TestFederation_AttachmentErasureLaggingAudited(t *testing.T) {
	fx := newErasureFixture(t)
	fx.removing(2, 30*time.Hour)
	lag := fx.svc.CheckErasureSLA(context.Background())
	if len(lag) != 1 {
		t.Fatalf("lagging links = %d", len(lag))
	}
	audits := fx.audits(domain.ActionFederationErasureLagging)
	if len(audits) != 1 || audits[0]["pending_file_deletes"] != int64(2) {
		t.Fatalf("erasure_lagging = %+v", audits)
	}
	fx.svc.CheckErasureSLA(context.Background())
	if n := len(fx.audits(domain.ActionFederationErasureLagging)); n != 1 {
		t.Fatalf("audited %d times in a day", n)
	}
}

func TestFederation_AttachmentMirrorIntegrityRefetches(t *testing.T) {
	_, fol := newPair(t)
	h := peerHome(t, fol, linkOpts{mode: ModeMirror})
	data := pngBytes(700, 3)
	m := meta("attachments/foto.png", data)
	h.serve[m.Path] = data
	h.send(FileFrame{Type: frameFileManifest, Entries: []FileMeta{m}})
	h.ack(m.Path, ackPresent, 0)
	// The file drifts on disk (an external editor, a bad sector).
	if err := os.WriteFile(filepath.Join(fol.root, "attachments", "foto.png"), pngBytes(700, 99), 0o644); err != nil {
		t.Fatal(err)
	}
	wants := h.wantCount(m.Path)
	checked, refetched := h.sess.fs.fileIntegrity()
	if checked != 1 || refetched != 1 {
		t.Fatalf("checked %d, refetched %d", checked, refetched)
	}
	waitFor(t, "refetched", func() bool {
		return h.wantCount(m.Path) > wants && bytes.Equal(fol.read(m.Path), data)
	})
	if fol.has("attachments/foto (conflito offline).png") {
		t.Fatal("a mirror made a conflict copy")
	}
}

func bytesReader(b []byte) *bytes.Reader { return bytes.NewReader(b) }
