package federation

import (
	"context"
	"errors"
	"io"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/files"
)

// Attachments in federation, wave E10a (docs/SPEC-ENTERPRISE.md §14.8):
// home → follower on replica and mirror links, over relay protocol 4.
// files_home.go is the sender, files_recv.go the receiver; this file
// holds the dependencies, the per-server limits and the Links hooks the
// notes and files services call.

// Directions and states of federation_file_links (§14.8.10).
const (
	fileDirIn  = "in"
	fileDirOut = "out"

	fileStatePending  = "pending"
	fileStatePresent  = "present"
	fileStateSkipped  = "skipped"
	fileStateRemoving = "removing"
)

// Limits of §14.8.8.
const (
	// fileWantsPerLink / fileWantsPerServer: wants a sender answers at
	// once; over them it answers busy.
	fileWantsPerLink   = 4
	fileWantsPerServer = 16
	// filePathsInFlight: paths a receiver fetches at once per link.
	filePathsInFlight = 2
	// fileBusyRetry is the retry_after_ms of a busy nack.
	fileBusyRetry = 500
	// DefaultFileMBps is the sender's rate per server
	// (LUMI_FEDERATION_FILE_MBPS); one link gets at most a quarter.
	DefaultFileMBps = 32
	// DefaultFileQuotaMB is the receiver's quota per link
	// (LUMI_FEDERATION_FILE_QUOTA_MB).
	DefaultFileQuotaMB = 10 << 10
	// fileIntegrityRetries: an integrity failure is retried this many
	// times, then the file stays skipped until its hash changes.
	fileIntegrityRetries = 3
	// fileReconcileEvery is the reconciliation tick (lazy removals).
	fileReconcileEvery = time.Hour
	// fileRecomputeDelay coalesces bursts of puts and note writes.
	fileRecomputeDelay = 300 * time.Millisecond
	// fileRecomputeMaxDefer bounds how long a recomputation gives way to
	// pending reference flushes: steady note writes never hold back a
	// delete or an access loss.
	fileRecomputeMaxDefer = 4 * fileRecomputeDelay
	// unannouncedAuditEvery bounds peer_denied cause file per link.
	unannouncedAuditEvery = time.Minute
	// fileQuotaAuditEvery bounds federation.file_quota per link.
	fileQuotaAuditEvery = 24 * time.Hour
)

// FileLink is one row of federation_file_links.
type FileLink struct {
	FederationID uuid.UUID
	Direction    string
	Path         string
	Hash         Hash
	Size         int64
	State        string
	Cause        string
	// Local ('in' only): where the follower keeps the file when Path
	// folds to the key of another received path; "" means Path.
	Local     string
	UpdatedAt time.Time
}

// localPath is where the row's file sits in the book.
func (r FileLink) localPath() string {
	if r.Local != "" {
		return r.Local
	}
	return r.Path
}

// FileLinkStat aggregates a link's rows for health (§14.8.9).
type FileLinkStat struct {
	FederationID   uuid.UUID
	VaultID        uuid.UUID
	PeerURL        string
	Removing       int64
	OldestRemoving *time.Time
	PendingIn      int64
	QuotaUsed      int64
	SkippedOut     map[string]int64
}

// FileLinkStore persists the file state of links (pg.FederationFileStore).
type FileLinkStore interface {
	FileLinks(ctx context.Context, fedID uuid.UUID, dir string) ([]FileLink, error)
	UpsertFileLinks(ctx context.Context, rows []FileLink) error
	DeleteFileLink(ctx context.Context, fedID uuid.UUID, dir, path string) error
	DeleteFileLinksFor(ctx context.Context, fedID uuid.UUID, dir string) error
	// MarkFileRemoving flips every out row of the vault's links that holds
	// path (any state but removing) to removing and returns their links.
	MarkFileRemoving(ctx context.Context, vaultID uuid.UUID, path string, at time.Time) ([]uuid.UUID, error)
	NoteRefs(ctx context.Context, vaultID uuid.UUID) ([]NoteRef, error)
	ReplaceNoteRefs(ctx context.Context, vaultID uuid.UUID, noteID string, refs []NoteRef) error
	ReplaceVaultRefs(ctx context.Context, vaultID uuid.UUID, refs []NoteRef) error
	FileLinkStats(ctx context.Context) ([]FileLinkStat, error)
}

// BookFiles is the book side of files.Service the relay needs.
type BookFiles interface {
	WalkAll(ctx context.Context, vaultID uuid.UUID, max int) ([]files.Info, error)
	Open(ctx context.Context, vaultID uuid.UUID, rel string) (*os.File, files.Info, error)
	Land(ctx context.Context, vaultID uuid.UUID, rel string, src io.Reader) (files.Info, error)
	Remove(ctx context.Context, vaultID uuid.UUID, rel string) error
}

// ScanResult is the verdict of the operator scan hook (§14.8.7).
type ScanResult int

const (
	ScanClean ScanResult = iota
	ScanRejected
	ScanError
)

// ScanFunc runs the scan hook on a partial.
type ScanFunc func(ctx context.Context, partialPath string) ScanResult

// FileDeps wires attachments in federation. A nil RelayDeps.Files keeps
// both sides on the note frames only (relay protocol 4 without files).
type FileDeps struct {
	Store FileLinkStore
	Book  BookFiles
	// ReadNote returns a note's body and frontmatter (the reference index
	// is rebuilt from them, §14.8.10).
	ReadNote func(ctx context.Context, vaultID uuid.UUID, noteID string) (string, map[string]any, error)
	// Locate maps a note file written to disk (book slug, path) to its
	// note, for the reference refresh.
	Locate func(ctx context.Context, slug, rel string) (uuid.UUID, string, error)
	// PartialDir is <data dir>/fed-partial: outside every book.
	PartialDir string
	// MaxFileBytes is the receiver's LUMI_MAX_FILE_MB.
	MaxFileBytes int64
	// QuotaBytes is the receiver's quota for a link with peerURL: the
	// trust's file_quota_mb or the server default; 0 = no files.
	QuotaBytes func(ctx context.Context, peerURL string) int64
	// Scan is the operator hook (LUMI_FILE_SCAN_CMD); nil: nothing scanned.
	Scan ScanFunc
	// Sealed reports a sealed book (§14.8.1 rule 5); nil: none is.
	Sealed func(ctx context.Context, vaultID uuid.UUID) bool
	// BytesPerSecond is the sender's server-wide rate (32 MiB/s default).
	BytesPerSecond int64
	// Now is the clock (tests).
	Now func() time.Time
}

func (d *FileDeps) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

// fileGlobal is the per-server sender state: wants in flight and the
// server-wide token bucket.
type fileGlobal struct {
	wants  atomic.Int32
	bucket *tokenBucket

	// refs: books whose reference index was rebuilt in this process
	// (§14.8.10: lazily, on the first link opening).
	refMu    sync.Mutex
	refBuilt map[uuid.UUID]bool
	refDirty map[uuid.UUID]map[string]bool
	refTimer map[uuid.UUID]*time.Timer

	recMu    sync.Mutex
	recTimer map[uuid.UUID]*time.Timer
	// recDefer: when a recomputation first gave way to a pending
	// reference flush (bounded by fileRecomputeMaxDefer).
	recDefer map[uuid.UUID]time.Time

	// scanSem runs the scan hook at most 2 at a time (§14.8.7).
	scanOnce sync.Once
	scanSem  chan struct{}

	// quotaAudit: federation.file_quota at most once per link per day.
	quotaMu    sync.Mutex
	quotaAudit map[uuid.UUID]time.Time
}

func (l *Links) quotaAuditDue(fedID uuid.UUID, now time.Time) bool {
	g := l.fileState()
	g.quotaMu.Lock()
	defer g.quotaMu.Unlock()
	if g.quotaAudit == nil {
		g.quotaAudit = map[uuid.UUID]time.Time{}
	}
	if last, ok := g.quotaAudit[fedID]; ok && now.Sub(last) < fileQuotaAuditEvery {
		return false
	}
	g.quotaAudit[fedID] = now
	return true
}

func (l *Links) files() *FileDeps { return l.deps.Files }

func (l *Links) fileState() *fileGlobal {
	l.fileOnce.Do(func() {
		rate := int64(DefaultFileMBps) << 20
		if d := l.deps.Files; d != nil && d.BytesPerSecond > 0 {
			rate = d.BytesPerSecond
		}
		l.fileG = &fileGlobal{
			bucket:   newTokenBucket(rate),
			refBuilt: map[uuid.UUID]bool{},
			refDirty: map[uuid.UUID]map[string]bool{},
			refTimer: map[uuid.UUID]*time.Timer{},
			recTimer: map[uuid.UUID]*time.Timer{},
			recDefer: map[uuid.UUID]time.Time{},
		}
	})
	return l.fileG
}

// ---- token bucket -----------------------------------------------------------------

// tokenBucket is a reserve-style byte bucket: take returns how long the
// caller waits before the bytes may go. Note frames are never charged.
type tokenBucket struct {
	mu     sync.Mutex
	rate   float64 // bytes per second
	burst  float64
	tokens float64
	last   time.Time
	now    func() time.Time
}

func newTokenBucket(bytesPerSecond int64) *tokenBucket {
	if bytesPerSecond <= 0 {
		bytesPerSecond = int64(DefaultFileMBps) << 20
	}
	r := float64(bytesPerSecond)
	burst := float64(fileChunkBytes) * 4
	if burst > r {
		burst = r
	}
	return &tokenBucket{rate: r, burst: burst, tokens: burst, now: time.Now}
}

func (b *tokenBucket) take(n int) time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	if !b.last.IsZero() {
		b.tokens += now.Sub(b.last).Seconds() * b.rate
		if b.tokens > b.burst {
			b.tokens = b.burst
		}
	}
	b.last = now
	b.tokens -= float64(n)
	if b.tokens >= 0 {
		return 0
	}
	return time.Duration(-b.tokens / b.rate * float64(time.Second))
}

// ---- Links hooks: files service, notes, reference index ---------------------------

// FilePut is the files.Service notifier: an attachment landed or changed
// at path. Every home link whose E(L) gains it or sees a new hash
// announces it (§14.8.5), after a short coalescing delay.
func (l *Links) FilePut(vaultID uuid.UUID, path string) {
	if l.files() == nil {
		return
	}
	l.scheduleFileRecompute(vaultID)
}

// FileDeleted is the files.Service notifier for a removal at home. Every
// link that held the path (out rows, offline ones too) is marked removing
// at once (the erasure trail, §14.8.6); live links get fileRemove deleted
// with the next recomputation, after the coalescing delay, so a rename (a
// put at the new path and a delete of the old one) announces the new path
// before the old one goes and the peer dedupes it (§14.8.4, §14.8.5). A
// link that never held the path never learns it.
func (l *Links) FileDeleted(vaultID uuid.UUID, path string) {
	d := l.files()
	if d == nil || d.Store == nil {
		return
	}
	ctx, cancel := context.WithTimeout(l.rootCtx, 10*time.Second)
	defer cancel()
	if _, err := d.Store.MarkFileRemoving(ctx, vaultID, path, d.now().UTC()); err != nil {
		l.deps.Log.Error().Err(err).Str("vault", vaultID.String()).
			Msg("federation: file delete not recorded for peers; the next opening reconciles it")
	}
	// Live links see the erasure trail now too: a put at the same path
	// before the recomputation must not hide the delete (§14.8.6).
	for _, s := range l.sessionsFor(vaultID) {
		if s.fs != nil && s.role == "home" {
			s.fs.markRemoving(path, d.now().UTC())
		}
	}
	l.scheduleFileRecompute(vaultID)
}

// NoteFileWritten is the fs hook: a note file was written to disk (the
// hub's debounced mirror, REST, ops). The note's references are refreshed
// on the same debounce (§14.8.1) for books whose index this process built.
func (l *Links) NoteFileWritten(slug, rel string) {
	d := l.files()
	if d == nil || d.Locate == nil || !isNoteFile(rel) {
		return
	}
	g := l.fileState()
	go func() {
		ctx, cancel := context.WithTimeout(l.rootCtx, 5*time.Second)
		defer cancel()
		vaultID, noteID, err := d.Locate(ctx, slug, rel)
		if err != nil {
			return
		}
		g.refMu.Lock()
		defer g.refMu.Unlock()
		if !g.refBuilt[vaultID] {
			return // rebuilt in full at the first opening
		}
		if g.refDirty[vaultID] == nil {
			g.refDirty[vaultID] = map[string]bool{}
		}
		g.refDirty[vaultID][noteID] = true
		if g.refTimer[vaultID] == nil {
			g.refTimer[vaultID] = time.AfterFunc(fileRecomputeDelay, func() { l.flushRefs(vaultID) })
		}
	}()
}

// flushRefs stores the refreshed references of the dirty notes, then lets
// the live links announce what they gained.
func (l *Links) flushRefs(vaultID uuid.UUID) {
	g := l.fileState()
	g.refMu.Lock()
	dirty := g.refDirty[vaultID]
	delete(g.refDirty, vaultID)
	delete(g.refTimer, vaultID)
	g.refMu.Unlock()
	d := l.files()
	if d == nil {
		return
	}
	if len(dirty) == 0 {
		l.scheduleFileRecompute(vaultID)
		return
	}
	ctx, cancel := context.WithTimeout(l.rootCtx, 30*time.Second)
	defer cancel()
	failed := false
	for id := range dirty {
		if err := l.refreshNoteRefs(ctx, vaultID, id); err != nil && !errors.Is(err, domain.ErrNotFound) {
			failed = true
		}
	}
	if failed {
		// Unknown state: rebuild in full at the next computation.
		g.refMu.Lock()
		delete(g.refBuilt, vaultID)
		g.refMu.Unlock()
	}
	l.scheduleFileRecompute(vaultID)
}

func (l *Links) refreshNoteRefs(ctx context.Context, vaultID uuid.UUID, noteID string) error {
	d := l.files()
	n, err := l.deps.Notes.Get(ctx, vaultID, noteID)
	if err != nil {
		return err
	}
	body, front, err := d.ReadNote(ctx, vaultID, noteID)
	if err != nil {
		return err
	}
	return d.Store.ReplaceNoteRefs(ctx, vaultID, noteID, noteRefs(n, body, front))
}

func noteRefs(n domain.Note, body string, front map[string]any) []NoteRef {
	raws := extractRefs(body, front)
	base := ""
	if i := lastSlash(n.Path); i >= 0 {
		base = n.Path[:i]
	}
	out := make([]NoteRef, 0, len(raws))
	for _, r := range raws {
		out = append(out, NoteRef{NoteID: n.ID, Target: r.Target, Kind: r.Kind, BaseFolder: base})
	}
	return out
}

func isNoteFile(p string) bool {
	return strings.HasSuffix(p, domain.NoteExtMarkdown) || strings.HasSuffix(p, domain.NoteExtCanvas)
}

func lastSlash(p string) int {
	for i := len(p) - 1; i >= 0; i-- {
		if p[i] == '/' {
			return i
		}
	}
	return -1
}

// ensureRefs rebuilds a book's reference index once per process: the
// first link opening after a restart (or the upgrade) reads every note.
func (l *Links) ensureRefs(ctx context.Context, vaultID uuid.UUID) error {
	g := l.fileState()
	g.refMu.Lock()
	built := g.refBuilt[vaultID]
	g.refMu.Unlock()
	if built {
		return nil
	}
	d := l.files()
	var refs []NoteRef
	const page = 500
	for offset := 0; ; offset += page {
		batch, err := l.deps.Notes.ListForVault(ctx, vaultID, page, offset)
		if err != nil {
			return err
		}
		for _, n := range batch {
			body, front, err := d.ReadNote(ctx, vaultID, n.ID)
			if err != nil {
				if errors.Is(err, domain.ErrNotFound) {
					continue // no file yet: no references
				}
				return err
			}
			refs = append(refs, noteRefs(n, body, front)...)
		}
		if len(batch) < page {
			break
		}
	}
	if err := d.Store.ReplaceVaultRefs(ctx, vaultID, refs); err != nil {
		return err
	}
	g.refMu.Lock()
	g.refBuilt[vaultID] = true
	g.refMu.Unlock()
	return nil
}

// scheduleFileRecompute coalesces changes of a book into one E(L)
// recomputation per live home link.
func (l *Links) scheduleFileRecompute(vaultID uuid.UUID) {
	g := l.fileState()
	g.recMu.Lock()
	defer g.recMu.Unlock()
	if g.recTimer[vaultID] != nil {
		return
	}
	g.recTimer[vaultID] = time.AfterFunc(fileRecomputeDelay, func() { l.fireFileRecompute(vaultID) })
}

// fireFileRecompute runs a scheduled recomputation. A note write still
// being indexed makes it give way (the flush's references and a rename's
// delete then go in one diff, the new path first, §14.8.4), for at most
// fileRecomputeMaxDefer: steady writes elsewhere in the book never hold
// a delete or an access loss back.
func (l *Links) fireFileRecompute(vaultID uuid.UUID) {
	g := l.fileState()
	g.refMu.Lock()
	pending := g.refTimer[vaultID] != nil
	g.refMu.Unlock()
	g.recMu.Lock()
	if pending {
		first, ok := g.recDefer[vaultID]
		if !ok {
			first = time.Now()
			g.recDefer[vaultID] = first
		}
		if time.Since(first) < fileRecomputeMaxDefer {
			// Re-armed here, not left to the flush: a flush that ran in
			// between found this timer set and scheduled nothing.
			g.recTimer[vaultID] = time.AfterFunc(fileRecomputeDelay, func() { l.fireFileRecompute(vaultID) })
			g.recMu.Unlock()
			return
		}
	}
	delete(g.recTimer, vaultID)
	delete(g.recDefer, vaultID)
	g.recMu.Unlock()
	l.recomputeFiles(vaultID)
}

// recomputeFiles recomputes E(L) on every live home link of a book now.
func (l *Links) recomputeFiles(vaultID uuid.UUID) {
	for _, s := range l.sessionsFor(vaultID) {
		if s.fs != nil && s.role == "home" {
			s.fs.homeRecompute(true)
		}
	}
}

// RunFileReconcile is the hourly tick (§14.8.5): every live home link
// recomputes E(L) and removes what lost its last reference; receivers
// drop expired partials.
func (l *Links) RunFileReconcile(ctx context.Context, interval time.Duration) {
	if l.files() == nil {
		return
	}
	if interval <= 0 {
		interval = fileReconcileEvery
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		l.ReconcileFilesNow()
	}
}

// ReconcileFilesNow runs one reconciliation pass on every live link.
func (l *Links) ReconcileFilesNow() {
	l.mu.RLock()
	var all []*Session
	for _, ss := range l.byVault {
		all = append(all, ss...)
	}
	l.mu.RUnlock()
	for _, s := range all {
		if s.fs == nil {
			continue
		}
		if s.role == "home" {
			s.fs.homeRecompute(false)
		} else {
			s.fs.rxGC()
		}
	}
}

// sortedMetas returns the entries of m sorted by path (code point order).
func sortedMetas(m map[string]FileMeta) []FileMeta {
	out := make([]FileMeta, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

var _ BookFiles = (*files.Service)(nil)
