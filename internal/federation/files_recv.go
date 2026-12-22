package federation

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/files"
	"github.com/ViniZap4/lumi-server/internal/folders"
)

// Receiver side of relay protocol 4 (the follower in E10a, §14.8.4).
// Chunks land in a partial outside every book
// (<data dir>/fed-partial/<federation id>/<sha256>.part, 0600). At the
// last byte the receiver checks, in order, the size, the SHA-256, its own
// allowlist and content sniff, then the operator scan hook, and only then
// moves the bytes into the book through files.Service (ValidatePath,
// SafeJoin, the parent check, a temp file and one rename; logged in
// vault_files at a vault seq).

// recvTimes are the receiver's backoffs (tests shorten them): a failed
// integrity check, a scan hook error, and the stall after which a want
// with no progress (no chunk, no busy nack) counts as a failed transfer,
// so a stalled or hostile sender cannot hold the link's transfer slots.
type recvTimes struct {
	integrity func(n int) time.Duration
	scan      func(n int) time.Duration
	stall     time.Duration
	// manifest bounds how long held folders wait for home's file
	// manifest after the note opening: a home that sends none (no files
	// on its side, a failed opening) must not keep them held for ever.
	manifest time.Duration
}

var recvTiming atomic.Pointer[recvTimes]

func init() {
	recvTiming.Store(&recvTimes{
		integrity: func(n int) time.Duration { return time.Duration(1<<n) * time.Second },
		scan:      func(n int) time.Duration { return min(time.Duration(1<<min(n, 12))*time.Second, time.Hour) },
		stall:     60 * time.Second,
		manifest:  30 * time.Second,
	})
}

func integrityBackoff(n int) time.Duration { return recvTiming.Load().integrity(n) }
func scanBackoff(n int) time.Duration      { return recvTiming.Load().scan(n) }
func wantStall() time.Duration             { return recvTiming.Load().stall }
func fileManifestWait() time.Duration      { return recvTiming.Load().manifest }

type transfer struct {
	meta       FileMeta
	partial    string
	f          *os.File
	have       uint64
	wantEnd    uint64
	created    time.Time
	finalizing bool
	dedupe     bool
	activity   time.Time // last chunk or busy nack (r.mu)
	watch      *time.Timer
}

type receiver struct {
	fs *fileSession

	// landMu serialises landings: two received paths that fold to one
	// key never land side by side (collisionFree).
	landMu sync.Mutex

	mu       sync.Mutex
	loaded   bool
	rows     map[string]*FileLink // in rows of the link
	pages    map[string]FileMeta  // manifest pages so far
	paging   bool                 // a page came, and not the last one
	listed   map[string]FileMeta  // the last complete manifest
	settled  bool                 // a complete manifest arrived on this session
	queue    []FileMeta
	queued   map[string]bool
	inflight map[string]*transfer
	heldWait map[string]FileMeta
	attempts map[string]int    // toldKey → integrity failures
	skipped  map[string]uint64 // toldKey → cause, for paths with an older version present
	retries  map[string]*time.Timer
	lastQuot time.Time
	rejected map[string]bool // toldKey → file_rejected audited
	// waitSince: held folders first waited for the file manifest.
	waitSince time.Time
}

func newReceiver(fs *fileSession) *receiver {
	return &receiver{fs: fs, rows: map[string]*FileLink{}, pages: map[string]FileMeta{}, queued: map[string]bool{},
		inflight: map[string]*transfer{}, heldWait: map[string]FileMeta{}, attempts: map[string]int{},
		skipped: map[string]uint64{}, retries: map[string]*time.Timer{}, rejected: map[string]bool{}}
}

// rxLink: the follower takes erasures (fileRemove, the manifest's
// removal pass) from a v4 home whatever its own switch says: the switch
// stops new content, never a removal (§14.8.9).
func (fs *fileSession) rxLink() bool {
	s := fs.s
	return fs.rx != nil && s.role == "follower" && s.peerProto.Load() >= filesMinProto
}

// rxActive: the follower also takes new content (offers, wants, chunks)
// while its own switch is on.
func (fs *fileSession) rxActive() bool {
	return fs.rxLink() && fs.s.filesOn.Load()
}

// filesSettled (follower) reports that held folders may settle as far as
// files go: no file manifest is expected, or the last page arrived. The
// release itself removes what the manifest did not list (purgeHeld).
func (s *Session) filesSettled() bool {
	if s.fs == nil || !s.fs.rxLink() {
		return true
	}
	r := s.fs.rx
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.settled {
		return true
	}
	if r.waitSince.IsZero() {
		r.waitSince = time.Now()
		time.AfterFunc(fileManifestWait(), func() {
			select {
			case <-s.done:
			default:
				s.flushHeld()
			}
		})
		return false
	}
	return time.Since(r.waitSince) >= fileManifestWait()
}

func (fs *fileSession) partialDir() string {
	return filepath.Join(fs.d.PartialDir, fs.s.fedID.String())
}

func (fs *fileSession) partialPath(h Hash) string {
	return filepath.Join(fs.partialDir(), h.String()+".part")
}

func (fs *fileSession) ack(path string, h Hash, state, cause uint64) {
	if b := mustFileFrame(FileFrame{Type: frameFileAck, Path: path, Hash: h, State: state, Cause: cause}); b != nil {
		fs.s.send(b)
	}
}

func (r *receiver) load() error {
	if r.loaded {
		return nil
	}
	fs := r.fs
	rows, err := fs.d.Store.FileLinks(fs.s.ctx, fs.s.fedID, fileDirIn)
	if err != nil {
		return err
	}
	for i := range rows {
		row := rows[i]
		r.rows[row.Path] = &row
	}
	r.loaded = true
	return nil
}

// rxFrame handles a file frame on the follower.
func (fs *fileSession) rxFrame(f *FileFrame) error {
	if !fs.rxLink() {
		return nil
	}
	s := fs.s
	r := fs.rx
	r.mu.Lock()
	if err := r.load(); err != nil {
		r.mu.Unlock()
		s.close()
		return fmt.Errorf("federation: file rows: %w", err)
	}
	r.mu.Unlock()
	switch f.Type {
	case frameFileManifest:
		return fs.rxManifest(f)
	case frameFileAnnounce:
		r.mu.Lock()
		if r.paging {
			// Between two pages of the manifest, which then names it, also
			// when it was removed and is back.
			r.pages[f.Path] = FileMeta{Path: f.Path, Hash: f.Hash, Size: f.Size}
		}
		r.mu.Unlock()
		if fs.rxActive() {
			fs.offer(FileMeta{Path: f.Path, Hash: f.Hash, Size: f.Size}, false)
		}
	case frameFileRemove:
		h, err := fs.rxRemoveLocal(f.Path)
		if err != nil {
			s.deps.Log.Warn().Err(err).Str("peer", s.peerURL).Msg("federation: received file not removed; the next opening retries")
			return nil
		}
		fs.ack(f.Path, h, ackRemoved, 0)
	case frameBlobChunk:
		if fs.rxActive() {
			fs.rxChunk(f)
		}
	case frameBlobNack:
		if fs.rxActive() {
			fs.rxNack(f)
		}
	default:
		s.health.deny(DenyFile) // wants and acks go the other way
	}
	return nil
}

func (fs *fileSession) rxManifest(f *FileFrame) error {
	r := fs.rx
	r.mu.Lock()
	for _, m := range f.Entries {
		r.pages[m.Path] = m
	}
	if len(r.pages) > fileMaxManifest {
		r.mu.Unlock()
		fs.s.close()
		return errors.New("federation: file manifest over 200 000 entries")
	}
	r.paging = f.More
	if f.More {
		r.mu.Unlock()
		return nil
	}
	listed := r.pages
	r.pages = map[string]FileMeta{}
	r.listed = maps.Clone(listed) // removals change it
	var gone []string
	for p := range r.rows {
		if _, ok := listed[p]; !ok {
			gone = append(gone, p)
		}
	}
	for p := range r.heldWait {
		if _, ok := listed[p]; !ok {
			delete(r.heldWait, p)
		}
	}
	r.mu.Unlock()
	// The receiver removes every file it holds from this link that the
	// manifest does not list (offline deletes, lazy removals, §14.8.5).
	failed := 0
	for _, p := range gone {
		h, err := fs.rxRemoveLocal(p)
		if err != nil {
			failed++
			continue
		}
		fs.ack(p, h, ackRemoved, 0)
	}
	fs.gcPartials(listed)
	if fs.rxActive() {
		for _, m := range sortedMetas(listed) {
			fs.offer(m, false)
		}
	}
	r.mu.Lock()
	r.settled = failed == 0
	r.mu.Unlock()
	if failed == 0 {
		// Held folders settle after the note manifest and the last file
		// manifest page (§14.8.5).
		fs.s.flushHeld()
	}
	return nil
}

// offer handles one announced file: the announce checks (path, type,
// too_large, quota), what is already held, the held-folder gate, a dedupe
// within the link, else a fetch. force refetches bytes held at the same
// hash (mirror integrity).
func (fs *fileSession) offer(m FileMeta, force bool) {
	s := fs.s
	r := fs.rx
	if !fs.rxActive() {
		return // switch off: nothing new is fetched (retries included)
	}
	key := toldKey(m.Path, m.Hash)
	if files.ValidatePath(m.Path) != nil {
		fs.skip(m, causePath)
		s.health.deny(DenyFile)
		fs.auditDenied()
		return
	}
	if !files.Allowed(m.Path) {
		fs.skip(m, causeType)
		return
	}
	if max := fs.d.MaxFileBytes; max > 0 && m.Size > uint64(max) {
		fs.skip(m, causeTooLarge)
		return
	}
	r.mu.Lock()
	row := r.rows[m.Path]
	if !force && row != nil && row.State == fileStatePresent && row.Hash == m.Hash {
		r.mu.Unlock()
		fs.ack(m.Path, m.Hash, ackPresent, 0)
		return
	}
	if row != nil && row.State == fileStateSkipped && row.Hash == m.Hash && row.Cause != skipCauseNames[causeQuota] {
		cause := causeOf(row.Cause)
		r.mu.Unlock()
		fs.ack(m.Path, m.Hash, ackSkipped, cause)
		return
	}
	if c, ok := r.skipped[key]; ok && c != causeQuota {
		r.mu.Unlock()
		fs.ack(m.Path, m.Hash, ackSkipped, c)
		return
	}
	if r.attempts[key] >= fileIntegrityRetries {
		r.mu.Unlock()
		fs.ack(m.Path, m.Hash, ackSkipped, causeIntegrity)
		return
	}
	used := r.reservedBytes(m.Path)
	if t, ok := r.inflight[m.Path]; ok {
		if t.meta.Hash == m.Hash {
			r.mu.Unlock()
			return // already on its way
		}
		if !t.finalizing {
			// A newer version replaces the one on its way.
			r.mu.Unlock()
			fs.dropTransfer(t, true)
			r.mu.Lock()
		}
	}
	if r.queued[m.Path] {
		r.dropQueued(m.Path)
	}
	r.mu.Unlock()
	quota := int64(DefaultFileQuotaMB) << 20
	if fs.d.QuotaBytes != nil {
		quota = fs.d.QuotaBytes(s.ctx, s.peerURL)
	}
	if used+int64(m.Size) > quota {
		fs.skip(m, causeQuota)
		fs.auditQuota(used, quota)
		return
	}
	// A new file under a held folder waits until the folder settles; one
	// it already holds stays (§14.8.1, follower gate).
	if s.deps.HeldFolders != nil && (row == nil || row.State != fileStatePresent) {
		if held := s.deps.HeldFolders(s.links.rootCtx, s.vaultID); len(held) > 0 && folders.UnderAny(held, m.Path) {
			r.mu.Lock()
			r.heldWait[m.Path] = m
			r.mu.Unlock()
			return
		}
	}
	r.mu.Lock()
	if row == nil {
		nr := FileLink{FederationID: s.fedID, Direction: fileDirIn, Path: m.Path, Hash: m.Hash, Size: int64(m.Size),
			State: fileStatePending, UpdatedAt: fs.d.now().UTC()}
		r.rows[m.Path] = &nr
		r.mu.Unlock()
		if err := fs.d.Store.UpsertFileLinks(s.ctx, []FileLink{nr}); err != nil {
			s.deps.Log.Warn().Err(err).Str("peer", s.peerURL).Msg("federation: pending file row not stored")
		}
		r.mu.Lock()
	} else if row.State != fileStatePresent && (row.Hash != m.Hash || row.State == fileStateSkipped) {
		row.Hash, row.Size, row.State, row.Cause, row.UpdatedAt = m.Hash, int64(m.Size), fileStatePending, "", fs.d.now().UTC()
		c := *row
		r.mu.Unlock()
		_ = fs.d.Store.UpsertFileLinks(s.ctx, []FileLink{c})
		r.mu.Lock()
	}
	// Dedupe only against bytes received on this same link (§14.8.4).
	var src string
	for p, x := range r.rows {
		if p != m.Path && x.State == fileStatePresent && x.Hash == m.Hash {
			src = x.localPath()
			break
		}
	}
	if src != "" && !force {
		r.mu.Unlock()
		// The source is opened now, on the read loop: a removal of the
		// old path that follows the announce (a rename) cannot take the
		// bytes away first.
		in, info, err := fs.d.Book.Open(context.WithoutCancel(s.ctx), s.vaultID, src)
		r.mu.Lock()
		if err == nil {
			if h, _ := parseHash(info.SHA256); h == m.Hash {
				t := &transfer{meta: m, partial: fs.partialPath(m.Hash), created: fs.d.now(), dedupe: true, finalizing: true}
				r.inflight[m.Path] = t
				r.mu.Unlock()
				go fs.dedupe(t, in)
				return
			}
			_ = in.Close()
		}
	}
	r.queue = append(r.queue, m)
	r.queued[m.Path] = true
	r.mu.Unlock()
	fs.startNext()
}

// reservedBytes (r.mu) is the quota this link already takes, path
// excepted: the files it holds plus every transfer queued or on its way,
// reserved at the offered size from the want on (§14.8.4), so concurrent
// offers cannot together overrun the quota. A path held at one size and
// fetched at another counts once, at the larger.
func (r *receiver) reservedBytes(except string) int64 {
	by := map[string]int64{}
	for p, x := range r.rows {
		if x.State == fileStatePresent {
			by[p] = x.Size
		}
	}
	reserve := func(m FileMeta) {
		by[m.Path] = max(by[m.Path], int64(min(m.Size, uint64(1<<62))))
	}
	for _, t := range r.inflight {
		reserve(t.meta)
	}
	for _, q := range r.queue {
		reserve(q)
	}
	delete(by, except)
	var used int64
	for _, n := range by {
		used += n
	}
	return used
}

func (r *receiver) dropQueued(p string) {
	delete(r.queued, p)
	kept := r.queue[:0]
	for _, q := range r.queue {
		if q.Path != p {
			kept = append(kept, q)
		}
	}
	r.queue = kept
}

func causeOf(name string) uint64 {
	for k, v := range skipCauseNames {
		if v == name {
			return k
		}
	}
	return causeIntegrity
}

// skip acknowledges a file the receiver will not hold at this hash.
func (fs *fileSession) skip(m FileMeta, cause uint64) {
	s := fs.s
	r := fs.rx
	s.health.skip(skipCauseNames[cause])
	key := toldKey(m.Path, m.Hash)
	r.mu.Lock()
	row := r.rows[m.Path]
	var write *FileLink
	if row != nil && row.State == fileStatePresent {
		r.skipped[key] = cause // an older version stays held
	} else if files.ValidatePath(m.Path) == nil {
		nr := FileLink{FederationID: s.fedID, Direction: fileDirIn, Path: m.Path, Hash: m.Hash, Size: int64(m.Size),
			State: fileStateSkipped, Cause: skipCauseNames[cause], UpdatedAt: fs.d.now().UTC()}
		r.rows[m.Path] = &nr
		write = &nr
	} else {
		r.skipped[key] = cause
	}
	audit := cause != causeQuota && cause != causeTooLarge && !r.rejected[key]
	if audit {
		r.rejected[key] = true
	}
	r.mu.Unlock()
	if write != nil {
		_ = fs.d.Store.UpsertFileLinks(s.ctx, []FileLink{*write})
	}
	if audit && s.deps.Audit != nil {
		// No path, file name or note title (§16.1).
		s.deps.Audit(s.ctx, s.vaultID, domain.ActionFederationFileRejected, map[string]any{
			"peer_url": s.peerURL, "cause": skipCauseNames[cause], "sha256_prefix": m.Hash.String()[:12], "size": m.Size,
		})
	}
	fs.ack(m.Path, m.Hash, ackSkipped, cause)
}

func (fs *fileSession) auditDenied() {
	s := fs.s
	fs.mu.Lock()
	due := fs.d.now().Sub(fs.lastProbeAudit) >= unannouncedAuditEvery
	if due {
		fs.lastProbeAudit = fs.d.now()
	}
	fs.mu.Unlock()
	if due && s.deps.Audit != nil {
		s.deps.Audit(s.ctx, s.vaultID, domain.ActionFederationPeerDenied, map[string]any{
			"peer_url": s.peerURL, "frame": "fileAnnounce", "reason": "file",
		})
	}
}

func (fs *fileSession) auditQuota(used, quota int64) {
	s := fs.s
	r := fs.rx
	r.mu.Lock()
	due := r.lastQuot.IsZero() || fs.d.now().Sub(r.lastQuot) >= fileQuotaAuditEvery
	if due {
		r.lastQuot = fs.d.now()
	}
	r.mu.Unlock()
	if !due {
		return
	}
	if l := s.links; l != nil {
		due = l.quotaAuditDue(s.fedID, fs.d.now())
	}
	if due && s.deps.Audit != nil {
		s.deps.Audit(s.ctx, s.vaultID, domain.ActionFederationFileQuota, map[string]any{
			"peer_url": s.peerURL, "used_bytes": used, "quota_bytes": quota,
		})
	}
}

// startNext starts transfers up to the per-link limit.
func (fs *fileSession) startNext() {
	r := fs.rx
	for {
		r.mu.Lock()
		if len(r.inflight) >= filePathsInFlight || len(r.queue) == 0 {
			r.mu.Unlock()
			return
		}
		m := r.queue[0]
		r.queue = r.queue[1:]
		delete(r.queued, m.Path)
		busy := false
		for _, t := range r.inflight {
			if t.meta.Hash == m.Hash {
				busy = true // same partial: dedupe once the first lands
			}
		}
		if busy {
			r.queue = append(r.queue, m)
			r.queued[m.Path] = true
			r.mu.Unlock()
			return
		}
		t := &transfer{meta: m, partial: fs.partialPath(m.Hash)}
		r.inflight[m.Path] = t
		r.mu.Unlock()
		if err := fs.openPartial(t); err != nil {
			fs.s.deps.Log.Warn().Err(err).Str("peer", fs.s.peerURL).Msg("federation: partial not opened")
			r.mu.Lock()
			delete(r.inflight, m.Path)
			r.mu.Unlock()
			continue
		}
		fs.next(t)
	}
}

// openPartial opens (or resumes) the partial of a transfer: a partial
// survives reconnects and restarts for 24 h; an older one, or one longer
// than announced, is discarded (§14.8.4).
func (fs *fileSession) openPartial(t *transfer) error {
	if !filepath.IsAbs(fs.d.PartialDir) {
		return errors.New("federation: no partial dir (LUMI_ROOT)")
	}
	if err := os.MkdirAll(fs.partialDir(), 0o700); err != nil {
		return err
	}
	now := fs.d.now()
	if fi, err := os.Lstat(t.partial); err == nil {
		age := now.Sub(fi.ModTime())
		if !fi.Mode().IsRegular() || age >= partialLifetimeHours*time.Hour || age < -time.Hour || uint64(fi.Size()) > t.meta.Size {
			_ = os.Remove(t.partial)
		} else {
			f, err := os.OpenFile(t.partial, os.O_WRONLY|os.O_APPEND, 0o600)
			if err != nil {
				return err
			}
			t.f, t.have, t.created = f, uint64(fi.Size()), fi.ModTime()
			return nil
		}
	}
	f, err := os.OpenFile(t.partial, os.O_WRONLY|os.O_CREATE|os.O_EXCL|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	t.f, t.have, t.created = f, 0, now
	_ = os.Chtimes(t.partial, now, now)
	return nil
}

// next asks for the next range, or verifies a complete partial.
func (fs *fileSession) next(t *transfer) {
	if t.have >= t.meta.Size {
		fs.finalize(t)
		return
	}
	n := min(t.meta.Size-t.have, uint64(fileMaxWantBytes))
	t.wantEnd = t.have + n
	fs.sendWant(t, t.have, n)
}

func (fs *fileSession) sendWant(t *transfer, off, n uint64) {
	fs.touch(t)
	if b := mustFileFrame(FileFrame{Type: frameBlobWant, Path: t.meta.Path, Hash: t.meta.Hash, Offset: off, Length: n}); b != nil {
		fs.s.send(b)
	}
}

// touch records progress on a transfer and arms its stall watchdog.
func (fs *fileSession) touch(t *transfer) {
	r := fs.rx
	r.mu.Lock()
	defer r.mu.Unlock()
	t.activity = time.Now()
	if t.watch != nil {
		return
	}
	var check func()
	check = func() {
		r.mu.Lock()
		live := r.inflight[t.meta.Path] == t && !t.finalizing
		idle := time.Since(t.activity)
		if !live {
			t.watch = nil
			r.mu.Unlock()
			return
		}
		if stall := wantStall(); idle < stall {
			t.watch = time.AfterFunc(stall-idle, check)
			r.mu.Unlock()
			return
		}
		t.watch = nil
		r.mu.Unlock()
		select {
		case <-fs.s.done:
			return
		default:
		}
		fs.failIntegrity(t)
	}
	t.watch = time.AfterFunc(wantStall(), check)
}

func (fs *fileSession) rxChunk(f *FileFrame) {
	r := fs.rx
	r.mu.Lock()
	t := r.inflight[f.Path]
	if t == nil || t.meta.Hash != f.Hash || t.finalizing || t.f == nil {
		r.mu.Unlock()
		return // a dropped or finished transfer
	}
	if f.Offset != t.have || t.have+uint64(len(f.Data)) > t.meta.Size || t.have+uint64(len(f.Data)) > t.wantEnd {
		// Out of order or past the announced size: discard (§14.8.7).
		r.mu.Unlock()
		fs.failIntegrity(t)
		return
	}
	if _, err := t.f.Write(f.Data); err != nil {
		r.mu.Unlock()
		fs.dropTransfer(t, true)
		return
	}
	t.have += uint64(len(f.Data))
	t.activity = time.Now()
	_ = os.Chtimes(t.partial, t.created, t.created) // the age counts from creation
	fs.s.health.fileBytes("in", int64(len(f.Data)))
	done := t.have == t.wantEnd
	r.mu.Unlock()
	if done {
		fs.next(t)
	}
}

func (fs *fileSession) rxNack(f *FileFrame) {
	r := fs.rx
	r.mu.Lock()
	t := r.inflight[f.Path]
	if t == nil || t.meta.Hash != f.Hash || t.finalizing {
		r.mu.Unlock()
		return
	}
	r.mu.Unlock()
	if f.Code == nackBusy {
		r.mu.Lock()
		t.activity = time.Now()
		r.mu.Unlock()
		retry := time.Duration(max(f.Retry, 50)) * time.Millisecond
		time.AfterFunc(min(retry, time.Minute), func() {
			r.mu.Lock()
			cur := r.inflight[f.Path]
			r.mu.Unlock()
			if cur == t && !t.finalizing {
				fs.sendWant(t, t.have, t.wantEnd-t.have)
			}
		})
		return
	}
	// unavailable: drop the partial of that pair; a changed file comes
	// back with a new announce (§14.8.3).
	fs.dropTransfer(t, true)
	r.mu.Lock()
	row := r.rows[f.Path]
	var del bool
	if row != nil && row.State == fileStatePending {
		delete(r.rows, f.Path)
		del = true
	}
	r.mu.Unlock()
	if del {
		_ = fs.d.Store.DeleteFileLink(fs.s.ctx, fs.s.fedID, fileDirIn, f.Path)
	}
	fs.startNext()
}

// dropTransfer forgets a transfer and, with discard, its partial.
func (fs *fileSession) dropTransfer(t *transfer, discard bool) {
	r := fs.rx
	r.mu.Lock()
	if r.inflight[t.meta.Path] == t {
		delete(r.inflight, t.meta.Path)
	}
	shared := false
	for _, o := range r.inflight {
		if o.partial == t.partial {
			shared = true
		}
	}
	r.mu.Unlock()
	if t.f != nil {
		_ = t.f.Close()
		t.f = nil
	}
	if discard && !shared {
		_ = os.Remove(t.partial)
	}
}

func (fs *fileSession) failIntegrity(t *transfer) {
	r := fs.rx
	fs.dropTransfer(t, true)
	key := toldKey(t.meta.Path, t.meta.Hash)
	r.mu.Lock()
	r.attempts[key]++
	n := r.attempts[key]
	r.mu.Unlock()
	if n >= fileIntegrityRetries {
		fs.skip(t.meta, causeIntegrity)
		fs.startNext()
		return
	}
	// Retried with backoff (§14.8.4).
	time.AfterFunc(integrityBackoff(n), func() {
		select {
		case <-fs.s.done:
			return
		default:
		}
		fs.offer(t.meta, true)
	})
	fs.startNext()
}

// finalize verifies a complete partial off the read loop.
func (fs *fileSession) finalize(t *transfer) {
	r := fs.rx
	r.mu.Lock()
	t.finalizing = true
	r.mu.Unlock()
	if t.f != nil {
		_ = t.f.Close()
		t.f = nil
	}
	go fs.verifyAndLand(t)
}

// verifyAndLand runs the last-byte checks of §14.8.4 in order, then lands.
func (fs *fileSession) verifyAndLand(t *transfer) {
	m := t.meta
	f, err := os.Open(t.partial)
	if err != nil {
		fs.failIntegrity(t)
		return
	}
	fi, err := f.Stat()
	if err != nil || uint64(fi.Size()) != m.Size {
		_ = f.Close()
		fs.failIntegrity(t)
		return
	}
	head := make([]byte, files.SniffLen)
	hn, _ := io.ReadFull(f, head)
	head = head[:hn]
	h := sha256.New()
	h.Write(head)
	if _, err := io.Copy(h, f); err != nil {
		_ = f.Close()
		fs.failIntegrity(t)
		return
	}
	_ = f.Close()
	var sum Hash
	copy(sum[:], h.Sum(nil))
	if sum != m.Hash {
		fs.failIntegrity(t)
		return
	}
	if !files.Allowed(m.Path) || !files.SniffMatches(m.Path, head) {
		fs.dropTransfer(t, true)
		fs.skip(m, causeType)
		fs.startNext()
		return
	}
	if fs.d.Scan != nil {
		switch fs.scan(t.partial) {
		case ScanRejected:
			fs.dropTransfer(t, true)
			fs.skip(m, causeScan)
			fs.startNext()
			return
		case ScanError:
			// Fail closed: the file stays out and is retried with backoff
			// while the partial lives (24 h).
			fs.dropTransfer(t, false)
			fs.retryScan(t)
			fs.startNext()
			return
		}
	}
	fs.land(t)
}

// scan runs the hook, at most 2 at a time per server.
func (fs *fileSession) scan(partial string) ScanResult {
	g := fs.s.links.fileState()
	g.scanOnce.Do(func() { g.scanSem = make(chan struct{}, 2) })
	select {
	case g.scanSem <- struct{}{}:
	case <-fs.s.done:
		return ScanError
	}
	defer func() { <-g.scanSem }()
	return fs.d.Scan(fs.s.ctx, partial)
}

func (fs *fileSession) retryScan(t *transfer) {
	r := fs.rx
	key := toldKey(t.meta.Path, t.meta.Hash)
	r.mu.Lock()
	r.attempts[key+"|scan"]++
	n := r.attempts[key+"|scan"]
	r.mu.Unlock()
	if fs.d.now().Sub(t.created) >= partialLifetimeHours*time.Hour {
		_ = os.Remove(t.partial)
		return
	}
	time.AfterFunc(scanBackoff(n), func() {
		select {
		case <-fs.s.done:
			return // the next opening resumes from the partial
		default:
		}
		fs.offer(t.meta, true)
	})
}

// land moves verified bytes into the book. Home's file wins the path: a
// file this link did not land there (a replica-own file, or one changed
// on the replica) with another hash is kept as "<stem> (conflito
// offline).<ext>" first (§14.8.4). The suffix is file content: never
// translated.
func (fs *fileSession) land(t *transfer) {
	s := fs.s
	r := fs.rx
	m := t.meta
	ctx := context.WithoutCancel(s.ctx)
	r.landMu.Lock()
	defer r.landMu.Unlock()
	r.mu.Lock()
	row := r.rows[m.Path]
	var landed *Hash
	if row != nil && row.State == fileStatePresent {
		h := row.Hash
		landed = &h
	}
	local, ok := r.localFor(m.Path)
	r.mu.Unlock()
	if !ok {
		fs.dropTransfer(t, true)
		fs.skip(m, causePath)
		fs.startNext()
		return
	}
	if s.mode != ModeMirror {
		if cur, info, err := fs.d.Book.Open(ctx, s.vaultID, local); err == nil {
			disk, _ := parseHash(info.SHA256)
			if disk != m.Hash && (landed == nil || *landed != disk) {
				if err := fs.conflictCopy(ctx, local, cur); err != nil {
					_ = cur.Close()
					s.deps.Log.Warn().Err(err).Str("peer", s.peerURL).Msg("federation: conflict copy failed; file kept, transfer retried later")
					fs.dropTransfer(t, false)
					fs.startNext()
					return
				}
			}
			_ = cur.Close()
		}
	}
	src, err := os.Open(t.partial)
	if err != nil {
		fs.failIntegrity(t)
		return
	}
	info, err := fs.d.Book.Land(ctx, s.vaultID, local, src)
	_ = src.Close()
	if err != nil {
		fs.dropTransfer(t, true)
		switch {
		case errors.Is(err, files.ErrUnsupportedType):
			fs.skip(m, causeType)
		case errors.Is(err, files.ErrTooLarge):
			fs.skip(m, causeTooLarge)
		case errors.Is(err, domain.ErrPathEscape), errors.Is(err, domain.ErrValidation):
			fs.skip(m, causePath)
			s.health.deny(DenyFile)
			fs.auditDenied()
		default:
			s.deps.Log.Warn().Err(err).Str("peer", s.peerURL).Msg("federation: received file not landed")
		}
		fs.startNext()
		return
	}
	got, _ := parseHash(info.SHA256)
	fs.dropTransfer(t, true)
	if got != m.Hash {
		fs.failIntegrity(t) // changed between the check and the landing
		return
	}
	nr := FileLink{FederationID: s.fedID, Direction: fileDirIn, Path: m.Path, Hash: m.Hash, Size: int64(m.Size),
		State: fileStatePresent, UpdatedAt: fs.d.now().UTC()}
	if local != m.Path {
		nr.Local = local
	}
	r.mu.Lock()
	r.rows[m.Path] = &nr
	delete(r.skipped, toldKey(m.Path, m.Hash))
	r.mu.Unlock()
	if err := fs.d.Store.UpsertFileLinks(ctx, []FileLink{nr}); err != nil {
		s.deps.Log.Warn().Err(err).Str("peer", s.peerURL).Msg("federation: received file row not stored")
	}
	s.health.fileDone("in")
	fs.ack(m.Path, m.Hash, ackPresent, 0)
	fs.startNext()
}

// localFor (r.mu) is where a received path lands. Home's paths are
// distinct byte strings, but a file system may take two of them as one
// name (case on macOS and Windows, NFC vs NFD): landing the second would
// overwrite the first, and the pair would swap bytes at every opening.
// Paths are keyed by their fold (folders.Fold); a path whose key another
// received file already holds lands at "<stem> (<8 hex of sha256(path)>)
// <ext>" instead, a name that depends only on the path, and the row keeps
// it. A path keeps the place it landed at before. ok=false: no free name.
func (r *receiver) localFor(p string) (string, bool) {
	if row := r.rows[p]; row != nil && row.Local != "" {
		return row.Local, true
	}
	taken := func(name string) bool {
		key := folders.Fold(name)
		for q, x := range r.rows {
			if q != p && x.State == fileStatePresent && folders.Fold(x.localPath()) == key {
				return true
			}
		}
		return false
	}
	if !taken(p) {
		return p, true
	}
	ext := path.Ext(p)
	sum := sha256.Sum256([]byte(p))
	alias := fmt.Sprintf("%s (%x)%s", strings.TrimSuffix(p, ext), sum[:4], ext)
	if files.ValidatePath(alias) != nil || taken(alias) {
		return "", false
	}
	return alias, true
}

// conflictCopy keeps the replica's own file next to the path home takes.
func (fs *fileSession) conflictCopy(ctx context.Context, rel string, cur *os.File) error {
	ext := path.Ext(rel)
	stem := strings.TrimSuffix(rel, ext)
	for i := 1; i < 100; i++ {
		name := stem + " (conflito offline)" + ext
		if i > 1 {
			name = fmt.Sprintf("%s (conflito offline %d)%s", stem, i, ext)
		}
		if files.ValidatePath(name) != nil {
			return fmt.Errorf("%w: conflict name", domain.ErrValidation)
		}
		if f, _, err := fs.d.Book.Open(ctx, fs.s.vaultID, name); err == nil {
			_ = f.Close()
			continue
		}
		if _, err := cur.Seek(0, io.SeekStart); err != nil {
			return err
		}
		if _, err := fs.d.Book.Land(ctx, fs.s.vaultID, name, cur); err != nil {
			return err
		}
		// Logged as a put and a delete; home's file takes the path next.
		return fs.d.Book.Remove(ctx, fs.s.vaultID, rel)
	}
	return errors.New("federation: no free conflict name")
}

// dedupe satisfies an announce from bytes this link already landed at
// another path (a rename at home costs no transfer, §14.8.4).
func (fs *fileSession) dedupe(t *transfer, in *os.File) {
	ok := func() bool {
		defer in.Close()
		if err := os.MkdirAll(fs.partialDir(), 0o700); err != nil {
			return false
		}
		tmp := t.partial + ".dedupe"
		out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			return false
		}
		_, err = io.Copy(out, in)
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			_ = os.Remove(tmp)
			return false
		}
		t.partial = tmp
		return true
	}()
	if !ok {
		fs.dropTransfer(t, false)
		r := fs.rx
		r.mu.Lock()
		r.queue = append(r.queue, t.meta)
		r.queued[t.meta.Path] = true
		r.mu.Unlock()
		fs.startNext()
		return
	}
	fs.verifyAndLand(t)
}

// rxRemoveLocal removes what this link put at path: the file (only when
// it landed from this link), the partial and the row; vault_files gets the
// delete so clients drop cached bytes (§14.8.6). It returns the hash to
// acknowledge.
func (fs *fileSession) rxRemoveLocal(p string) (Hash, error) {
	s := fs.s
	r := fs.rx
	r.mu.Lock()
	row := r.rows[p]
	t := r.inflight[p]
	delete(r.heldWait, p)
	if r.queued[p] {
		r.dropQueued(p)
	}
	// Listed on a page before this: home names it no more.
	delete(r.pages, p)
	delete(r.listed, p)
	r.mu.Unlock()
	var h Hash
	if t != nil {
		h = t.meta.Hash
		fs.dropTransfer(t, true)
	}
	if row == nil {
		return h, nil
	}
	h = row.Hash
	if row.State == fileStatePresent {
		if err := fs.d.Book.Remove(context.WithoutCancel(s.ctx), s.vaultID, row.localPath()); err != nil && !errors.Is(err, domain.ErrNotFound) {
			return h, err
		}
	}
	if err := fs.d.Store.DeleteFileLink(s.ctx, s.fedID, fileDirIn, p); err != nil {
		return h, err
	}
	r.mu.Lock()
	delete(r.rows, p)
	r.mu.Unlock()
	return h, nil
}

// purgeHeld (follower, before held folders are released) removes every
// file this link holds under them that the session's complete manifest
// did not list; with no complete manifest (home sent none, it came too
// late, or the switch is off) it removes them all: a listed file is
// fetched again later, an unlisted one would open to every member once
// the folder stops being enforced (§14.5, §14.8.1). It reports whether
// every such file is gone; on false the folders stay held.
func (fs *fileSession) purgeHeld(held []*folders.Rule) bool {
	if fs == nil || fs.rx == nil || len(held) == 0 {
		return true
	}
	r := fs.rx
	r.mu.Lock()
	if err := r.load(); err != nil {
		r.mu.Unlock()
		fs.s.deps.Log.Warn().Err(err).Str("peer", fs.s.peerURL).Msg("federation: held files not checked; folders stay held")
		return false
	}
	listed := r.listed
	var gone []string
	for p, row := range r.rows {
		if row.State != fileStatePresent || !folders.UnderAny(held, p) {
			continue
		}
		if _, ok := listed[p]; ok {
			continue // home names it on this link: entitled
		}
		gone = append(gone, p)
	}
	r.mu.Unlock()
	ok := true
	for _, p := range gone {
		h, err := fs.rxRemoveLocal(p)
		if err != nil {
			ok = false
			fs.s.deps.Log.Warn().Err(err).Str("peer", fs.s.peerURL).Msg("federation: held file not removed; folder stays held")
			continue
		}
		if fs.rxLink() {
			fs.ack(p, h, ackRemoved, 0)
		}
	}
	return ok
}

// retryHeld offers again the files that waited for a held folder.
func (fs *fileSession) retryHeld() {
	if fs.rx == nil {
		return
	}
	r := fs.rx
	r.mu.Lock()
	wait := r.heldWait
	r.heldWait = map[string]FileMeta{}
	r.mu.Unlock()
	for _, m := range sortedMetas(wait) {
		fs.offer(m, false)
	}
}

// gcPartials deletes partials of this link that left the manifest or
// outlived 24 h.
func (fs *fileSession) gcPartials(listed map[string]FileMeta) {
	keep := map[string]bool{}
	for _, m := range listed {
		keep[m.Hash.String()+".part"] = true
	}
	fs.rx.mu.Lock()
	for _, t := range fs.rx.inflight {
		keep[filepath.Base(t.partial)] = true
	}
	fs.rx.mu.Unlock()
	ents, err := os.ReadDir(fs.partialDir())
	if err != nil {
		return
	}
	now := fs.d.now()
	for _, e := range ents {
		fi, err := e.Info()
		if err != nil {
			continue
		}
		old := now.Sub(fi.ModTime()) >= partialLifetimeHours*time.Hour
		if (listed != nil && !keep[e.Name()]) || old {
			_ = os.Remove(filepath.Join(fs.partialDir(), e.Name()))
		}
	}
}

// rxGC is the receiver's share of the hourly tick.
func (fs *fileSession) rxGC() {
	if fs.rx == nil {
		return
	}
	fs.gcPartials(nil)
}

// fileIntegrity (mirror, integrity pass): every received file must still
// hash to home's manifest; the ones that differ (or vanished) are fetched
// again (§14.8.5). Counts only.
func (fs *fileSession) fileIntegrity() (checked, refetched int) {
	if fs.rx == nil || !fs.rxActive() {
		return 0, 0
	}
	s := fs.s
	r := fs.rx
	r.mu.Lock()
	type check struct {
		m     FileMeta
		local string
	}
	var todo []check
	for p, row := range r.rows {
		if m, ok := r.listed[p]; ok && row.State == fileStatePresent && row.Hash == m.Hash {
			todo = append(todo, check{m, row.localPath()})
		}
	}
	r.mu.Unlock()
	for _, c := range todo {
		m := c.m
		checked++
		f, info, err := fs.d.Book.Open(context.WithoutCancel(s.ctx), s.vaultID, c.local)
		if err == nil {
			_ = f.Close()
			if h, _ := parseHash(info.SHA256); h == m.Hash {
				continue
			}
		}
		refetched++
		fs.offer(m, true)
	}
	return checked, refetched
}
