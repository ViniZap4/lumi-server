package federation

import (
	"context"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
)

// Sender side of relay protocol 4 (home → follower, E10a). The session
// keeps `announced`, E(L) as last told to the peer; every change (a put,
// a delete, a note write, a control push, the hourly tick) recomputes
// E(L) and sends the difference. Losses caused by access go at once and,
// on a control push, before the new document; a path that only lost its
// last reference leaves lazily, at the next opening or tick (§14.8.5).

// fileSession is the per-link attachment state, on either side.
type fileSession struct {
	s *Session
	d *FileDeps

	// calcMu serialises E(L) computations and their diffs (home).
	calcMu sync.Mutex

	mu sync.Mutex
	// announced (home): path → entry the peer was last told about.
	announced map[string]announcedFile
	// told (home): every (path, hash) announced on this link, this
	// session or in an earlier one (out rows): a want for anything else
	// is a probe (§14.8.3, unannounced wants).
	told map[string]bool
	// out (home): the link's out rows, loaded at the opening.
	out map[string]*FileLink
	// wants (home): wants being answered on this link.
	wants int
	// lastProbeAudit (home): unannounced-want audits, one per minute.
	lastProbeAudit time.Time
	// opened (home): the link's set is computed, its manifest queued or on
	// its way; started: it was asked for (after the note opening).
	opened  bool
	started bool
	// erasing (home): the book is being deleted (eraseAll). Nothing is
	// offered on this link any more: it would follow the fileRemove and the
	// peer would fetch the file back.
	erasing bool

	rx *receiver // follower side
}

type announcedFile struct {
	meta     FileMeta
	refNotes []string
}

func toldKey(p string, h Hash) string { return p + "\x00" + h.String() }

// filesFor builds the session's attachment state when the link can carry
// files at all (deps wired, not a publish link, a link row known).
func (s *Session) initFiles() {
	d := s.deps.Files
	if d == nil || d.Store == nil || d.Book == nil || s.publish != nil || s.fedID == [16]byte{} {
		return
	}
	s.fs = &fileSession{s: s, d: d, announced: map[string]announcedFile{}, told: map[string]bool{}, out: map[string]*FileLink{}}
	if s.role == "follower" {
		s.fs.rx = newReceiver(s.fs)
	}
}

// homeFilesActive is rule 1 of §14.8.1 for this link: a v4 peer on a
// replica or mirror link of a book that is not sealed. The per-link
// switch narrows further (homeSwitchOn).
func (fs *fileSession) homeFilesActive() bool {
	s := fs.s
	if s.role != "home" {
		return false
	}
	mode := s.mode
	if s.publish != nil {
		mode = "publish"
	}
	sealed := fs.d.Sealed != nil && fs.d.Sealed(s.ctx, s.vaultID)
	// The switch is applied by the callers (clampOff): off still sends
	// erasures and access losses.
	return linkReason(int(s.peerProto.Load()), mode, true, sealed) == ""
}

// carriesWith is carries(p) under a folder snapshot (§14.3, §14.5).
func (s *Session) carriesWith(st folderState, local []*folders.Rule, p string) bool {
	if !folders.UnderAny(local, p) {
		return true
	}
	return s.levelWith(local, st.sent, st.caps, p) >= folders.Read
}

// computeE computes E(L) for this link with carries; the switch-off clamp
// and the link-wide rules are applied by the caller.
func (fs *fileSession) computeE(ctx context.Context, carries func(string) bool) (eligResult, error) {
	s := fs.s
	if err := s.links.ensureRefs(ctx, s.vaultID); err != nil {
		return eligResult{}, err
	}
	infos, err := fs.d.Book.WalkAll(ctx, s.vaultID, fileMaxManifest)
	if err != nil {
		return eligResult{}, err
	}
	w := eligWorld{Carries: carries, Refs: map[string][]RawRef{}}
	for _, in := range infos {
		h, ok := parseHash(in.SHA256)
		if !ok || in.Size < 0 {
			continue
		}
		w.Files = append(w.Files, FileMeta{Path: in.Path, Hash: h, Size: uint64(in.Size)})
	}
	notes, err := s.deps.Notes.ListForVault(ctx, s.vaultID, 0, 0) // whole: see listNotes
	if err != nil {
		return eligResult{}, err
	}
	for _, n := range notes {
		w.Notes = append(w.Notes, eligNote{ID: n.ID, Path: n.Path})
	}
	refs, err := fs.d.Store.NoteRefs(ctx, s.vaultID)
	if err != nil {
		return eligResult{}, err
	}
	for _, r := range refs {
		w.Refs[r.NoteID] = append(w.Refs[r.NoteID], RawRef{Target: r.Target, Kind: r.Kind})
	}
	res := classifyFiles(w)
	if len(res.Eligible) > fileMaxManifest {
		return eligResult{}, errors.New("federation: eligible set over the manifest cap")
	}
	return res, nil
}

// clampOff applies the switch-off rule: with the link's `files` switch
// off, no new content flows (no announce, no transfer) and nothing the
// peer already holds is taken away (§14.8.9). An eligible path the peer
// holds (an out row not being removed) stays in E(L) at the hash of its
// out row, so the opening lists it as held and sends no remove; a path
// it does not hold is excluded as disabled. Access losses and deletes
// still go (erasure and folder rules are never switched off). Wants are
// refused while the switch is off (homeWant), so listing a hash the book
// no longer has serves nothing.
func (fs *fileSession) clampOff(res *eligResult) {
	for p, m := range res.Eligible {
		o := fs.out[p]
		if o == nil {
			delete(res.Eligible, p)
			res.Excluded[p] = reasonDisabled
			continue
		}
		if o.State == fileStateRemoving {
			// Deleted at home (and maybe put again since): the bytes the
			// peer holds were erased, so they go whatever the switch
			// says; nothing new is announced in their place.
			delete(res.Eligible, p)
			delete(res.Excluded, p) // no exclusion reason: a delete
			continue
		}
		if o.Hash != m.Hash {
			res.Eligible[p] = FileMeta{Path: p, Hash: o.Hash, Size: uint64(max(o.Size, 0))}
		}
	}
}

// markRemoving (home) records a delete at home on the live link's out
// row, as MarkFileRemoving did in the store.
func (fs *fileSession) markRemoving(p string, at time.Time) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if o := fs.out[p]; o != nil && o.State != fileStateRemoving {
		o.State, o.UpdatedAt = fileStateRemoving, at
	}
}

// homeOpening sends fileManifest pages (E(L) at the opening), then a
// fileRemove for every out row the manifest no longer names. It waits for a
// slow peer without calcMu: a push that takes something back waits for that.
func (fs *fileSession) homeOpening() {
	if !fs.homeFilesActive() {
		return
	}
	erase, metas, removes, ok := fs.openingSet()
	if !ok {
		return
	}
	remove := func(p string, reason uint64) []byte {
		return mustFileFrame(FileFrame{Type: frameFileRemove, Path: p, Reason: reason})
	}
	for _, p := range erase {
		if !fs.queueOpening(func() []byte { return remove(p, removeDeleted) }) {
			return
		}
	}
	if !fs.queueFileManifest(metas) {
		return
	}
	for _, r := range removes {
		if !fs.queueOpening(func() []byte {
			if _, again := fs.announced[r.path]; again {
				return nil // given to the peer meanwhile
			}
			return remove(r.path, r.reason)
		}) {
			return
		}
	}
}

// queueFileManifest queues the pages of the manifest. Each page says what the
// peer may have when it is queued: what it lost since the set was computed is
// left out, and what it gained is added at the end, since the peer deletes
// what the manifest does not name. The pages already queued are put right
// after the last one.
func (fs *fileSession) queueFileManifest(metas []FileMeta) bool {
	listed := make(map[string]Hash, len(metas))
	for next, corrections := 0, 0; ; {
		var page, more []FileMeta
		at := next
		if !fs.queueOpening(func() []byte {
			page, more, at = nil, nil, next
			for ; at < len(metas) && len(page) < fileMaxManifestPage; at++ {
				if a, ok := fs.announced[metas[at].Path]; ok {
					page = append(page, a.meta)
				}
			}
			if at == len(metas) && corrections < fileMaxCorrections {
				in := make(map[string]bool, len(page))
				for _, m := range page {
					in[m.Path] = true
				}
				for p, a := range fs.announced {
					if h, ok := listed[p]; !in[p] && (!ok || h != a.meta.Hash) {
						more = append(more, a.meta)
					}
				}
			}
			return mustFileFrame(FileFrame{Type: frameFileManifest, Entries: page, More: at < len(metas) || len(more) > 0})
		}) {
			return false
		}
		for _, m := range page {
			listed[m.Path] = m.Hash
		}
		if next = at; next < len(metas) {
			continue
		}
		if len(more) == 0 {
			return fs.settleManifest(listed, corrections == fileMaxCorrections)
		}
		metas = append(metas, more...)
		corrections++
	}
}

// fileMaxCorrections bounds the pages added for a book that keeps changing;
// what comes later is announced after the manifest.
const fileMaxCorrections = 4

// settleManifest follows the last page: a file listed on an earlier one and
// lost since was removed at the peer before the manifest was whole, which
// names it again. With late, what the manifest does not have is announced.
func (fs *fileSession) settleManifest(listed map[string]Hash, late bool) bool {
	var lost, gained []string
	fs.mu.Lock()
	for p := range listed {
		if _, ok := fs.announced[p]; !ok {
			lost = append(lost, p)
		}
	}
	if late {
		for p, a := range fs.announced {
			if h, ok := listed[p]; !ok || h != a.meta.Hash {
				gained = append(gained, p)
			}
		}
	}
	fs.mu.Unlock()
	for _, p := range lost {
		if !fs.queueOpening(func() []byte {
			if _, again := fs.announced[p]; again {
				return nil
			}
			return mustFileFrame(FileFrame{Type: frameFileRemove, Path: p, Reason: removeHidden})
		}) {
			return false
		}
	}
	for _, p := range gained {
		if !fs.queueOpening(func() []byte {
			a, ok := fs.announced[p]
			if !ok {
				return nil
			}
			return mustFileFrame(FileFrame{Type: frameFileAnnounce, Path: p, Hash: a.meta.Hash, Size: a.meta.Size})
		}) {
			return false
		}
	}
	return true
}

type fileRemoval struct {
	path   string
	reason uint64
}

// queueOpening queues the frame build returns, waiting for room without any
// lock. build runs under calcMu and mu, again when the queue filled up
// meanwhile; nil means there is nothing to queue. False when the link ended
// or the book is being erased.
func (fs *fileSession) queueOpening(build func() []byte) bool {
	s := fs.s
	try := func() (sent, ok bool) {
		fs.calcMu.Lock()
		defer fs.calcMu.Unlock()
		fs.mu.Lock()
		defer fs.mu.Unlock()
		if fs.erasing {
			return false, false
		}
		if len(s.sendCh) >= cap(s.sendCh)/2 {
			return false, true
		}
		b := build()
		return b == nil || s.tryQueue(b), true
	}
	for s.waitRoom() {
		if sent, ok := try(); sent || !ok {
			return ok
		}
	}
	return false
}

// openingSet computes E(L) for the opening and records it as what the link
// holds: from here on a recompute or a push sends the difference to it. erase
// goes before the manifest, removes after it.
func (fs *fileSession) openingSet() (erase []string, metas []FileMeta, removes []fileRemoval, ok bool) {
	s := fs.s
	fs.calcMu.Lock()
	defer fs.calcMu.Unlock()
	fs.mu.Lock()
	done := fs.opened
	fs.mu.Unlock()
	if done {
		return
	}
	ctx := s.ctx
	rows, err := fs.d.Store.FileLinks(ctx, s.fedID, fileDirOut)
	if err != nil {
		s.deps.Log.Warn().Err(err).Str("peer", s.peerURL).Msg("federation: file opening: out rows; closing link")
		s.close()
		return
	}
	fs.mu.Lock()
	for i := range rows {
		r := rows[i]
		fs.out[r.Path] = &r
		fs.told[toldKey(r.Path, r.Hash)] = true
	}
	fs.mu.Unlock()
	res, err := fs.computeE(ctx, s.carries)
	if err != nil {
		// Without E(L) nothing is offered; the receiver keeps what it has
		// and the next opening tries again.
		s.deps.Log.Warn().Err(err).Str("peer", s.peerURL).Msg("federation: file opening: eligible set")
		return
	}
	fs.mu.Lock()
	if fs.erasing {
		fs.mu.Unlock()
		return
	}
	if !s.filesOn.Load() {
		fs.clampOff(&res)
	}
	metas = sortedMetas(res.Eligible)
	var upserts []FileLink
	now := fs.d.now().UTC()
	for _, m := range metas {
		fs.announced[m.Path] = announcedFile{meta: m, refNotes: res.RefNotes[m.Path]}
		fs.told[toldKey(m.Path, m.Hash)] = true
		if o := fs.out[m.Path]; o != nil && o.State == fileStateRemoving {
			// Deleted and put again: the erased bytes go first, so a new
			// version the peer then skips cannot leave them behind.
			erase = append(erase, m.Path)
		}
		if o := fs.out[m.Path]; o == nil || o.Hash != m.Hash || o.State == fileStateRemoving {
			r := FileLink{FederationID: s.fedID, Direction: fileDirOut, Path: m.Path, Hash: m.Hash, Size: int64(m.Size), State: fileStatePending, UpdatedAt: now}
			fs.out[m.Path] = &r
			upserts = append(upserts, r)
		}
	}
	for p, o := range fs.out {
		if _, ok := res.Eligible[p]; ok {
			continue
		}
		reason := uint64(removeHidden)
		if _, exists := res.Excluded[p]; !exists {
			reason = removeDeleted // gone from the book
		}
		removes = append(removes, fileRemoval{p, reason})
		if o.State != fileStateRemoving {
			o.State, o.UpdatedAt = fileStateRemoving, now
			upserts = append(upserts, *o)
		}
	}
	fs.mu.Unlock()
	if len(upserts) > 0 {
		if err := fs.d.Store.UpsertFileLinks(ctx, upserts); err != nil {
			// The rows are the erasure trail: never offer what is not
			// recorded as held.
			s.deps.Log.Warn().Err(err).Str("peer", s.peerURL).Msg("federation: file opening: rows not stored; closing link")
			s.close()
			return
		}
	}
	fs.mu.Lock()
	fs.opened = true
	fs.mu.Unlock()
	return erase, metas, removes, true
}

// homeRecompute recomputes E(L) and sends the difference. lazy keeps a
// path that only lost its last reference (it leaves at the next opening
// or the hourly tick); access losses never wait.
func (fs *fileSession) homeRecompute(lazy bool) {
	if !fs.homeFilesActive() {
		return
	}
	s := fs.s
	fs.mu.Lock()
	opened, started := fs.opened, fs.started
	fs.mu.Unlock()
	if !opened {
		if started {
			fs.homeOpening() // a failed opening is retried (tick, change)
		}
		return
	}
	fs.calcMu.Lock()
	defer fs.calcMu.Unlock()
	res, err := fs.computeE(s.ctx, s.carries)
	if err != nil {
		s.deps.Log.Warn().Err(err).Str("peer", s.peerURL).Msg("federation: file recompute")
		return
	}
	fs.applyDiff(res, lazy, nil)
}

// applyDiff sends removes for what left E(L) (all of them, or only the
// access losses when lazy) and announces what it gained. With sendGains
// non-nil the gains are handed back instead (sent after a control
// document). Runs under calcMu.
func (fs *fileSession) applyDiff(res eligResult, lazy bool, gains *[]FileMeta) {
	s := fs.s
	now := fs.d.now().UTC()
	fs.mu.Lock()
	if fs.erasing {
		fs.mu.Unlock()
		return
	}
	if !s.filesOn.Load() {
		fs.clampOff(&res)
	}
	var frames [][]byte
	var upserts []FileLink
	for p := range fs.announced {
		if _, ok := res.Eligible[p]; ok {
			continue
		}
		why, exists := res.Excluded[p]
		reason := uint64(removeHidden)
		switch {
		case !exists:
			reason = removeDeleted
		case why == reasonUnref && lazy:
			continue
		case why == reasonDisabled:
			continue // switch off: nothing new, nothing taken away
		}
		delete(fs.announced, p)
		frames = append(frames, mustFileFrame(FileFrame{Type: frameFileRemove, Path: p, Reason: reason}))
		if o := fs.out[p]; o != nil && o.State != fileStateRemoving {
			o.State, o.UpdatedAt = fileStateRemoving, now
			upserts = append(upserts, *o)
		}
	}
	var gained []FileMeta
	var erase [][]byte
	for _, m := range sortedMetas(res.Eligible) {
		a, ok := fs.announced[m.Path]
		fs.announced[m.Path] = announcedFile{meta: m, refNotes: res.RefNotes[m.Path]}
		o := fs.out[m.Path]
		if o != nil && o.State == fileStateRemoving {
			// Deleted and put again: the erased bytes go before the new
			// version is announced (a skipped version keeps none).
			erase = append(erase, mustFileFrame(FileFrame{Type: frameFileRemove, Path: m.Path, Reason: removeDeleted}))
		} else if ok && a.meta.Hash == m.Hash {
			continue
		}
		fs.told[toldKey(m.Path, m.Hash)] = true
		gained = append(gained, m)
		r := FileLink{FederationID: s.fedID, Direction: fileDirOut, Path: m.Path, Hash: m.Hash, Size: int64(m.Size), State: fileStatePending, UpdatedAt: now}
		if o := fs.out[m.Path]; o != nil && o.Hash == m.Hash && o.State != fileStateRemoving {
			r.State = o.State // unchanged bytes the peer already acknowledged
		}
		fs.out[m.Path] = &r
		upserts = append(upserts, r)
	}
	fs.mu.Unlock()
	if len(upserts) > 0 {
		if err := fs.d.Store.UpsertFileLinks(s.ctx, upserts); err != nil {
			s.deps.Log.Warn().Err(err).Str("peer", s.peerURL).Msg("federation: file rows not stored; closing link")
			s.close()
			return
		}
	}
	if gains != nil {
		// A control push: what the link loses goes before the document,
		// what it gains after it (the caller announces).
		for _, f := range append(frames, erase...) {
			if f != nil {
				s.send(f)
			}
		}
		*gains = gained
		return
	}
	for _, f := range erase {
		if f != nil {
			s.send(f)
		}
	}
	// Gains first: a renamed file is announced while the old path still
	// exists on the peer, which copies it instead of fetching (§14.8.4).
	fs.announce(gained)
	for _, f := range frames {
		if f != nil {
			s.send(f)
		}
	}
}

func (fs *fileSession) announce(ms []FileMeta) {
	for _, m := range ms {
		if b := mustFileFrame(FileFrame{Type: frameFileAnnounce, Path: m.Path, Hash: m.Hash, Size: m.Size}); b != nil && !fs.enlist(b) {
			return
		}
	}
}

// enlist queues a frame that names files the peer may fetch; false once the
// book is being erased. Under mu, so that each is queued before the first
// fileRemove of eraseAll or not at all (send does not block).
func (fs *fileSession) enlist(frame []byte) bool {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if fs.erasing {
		return false
	}
	fs.s.send(frame)
	return true
}

// controlFiles (home, pushControl) removes, before the new control
// document, every path the link loses with it, and returns the paths it
// gains (announced after the document). ok=false: E(L) could not be
// computed, the caller closes the link (§14.8.5). The caller runs
// release after it stored the new folder snapshot: no E(L) computation
// (an opening, a recompute) runs between the two, so none can use the
// old snapshot after the peer was told about the new one.
func (fs *fileSession) controlFiles(next folderState) (gains []FileMeta, ok bool, release func()) {
	if !fs.homeFilesActive() {
		return nil, true, func() {}
	}
	s := fs.s
	fs.calcMu.Lock()
	release = fs.calcMu.Unlock
	fs.mu.Lock()
	opened := fs.opened
	fs.mu.Unlock()
	if !opened {
		return nil, true, release // the opening runs after, with the new snapshot
	}
	carries := func(p string) bool { return s.carriesWith(next, next.local, p) }
	res, err := fs.computeE(s.ctx, carries)
	if err != nil {
		return nil, false, release
	}
	fs.applyDiff(res, true, &gains)
	return gains, true, release
}

// ---- wants -------------------------------------------------------------------------

func (fs *fileSession) nack(path string, h Hash, code uint64) {
	f := FileFrame{Type: frameBlobNack, Path: path, Hash: h, Code: code}
	if code == nackBusy {
		f.Retry, f.HasRetr = fileBusyRetry, true
	}
	if b := mustFileFrame(f); b != nil {
		fs.s.send(b)
	}
}

// stillEligible re-checks a want against the session's current folder
// snapshot (§14.8.2): the path is carried and so is one of the notes
// that reference it.
func (fs *fileSession) stillEligible(path string, refNotes []string) bool {
	s := fs.s
	if !s.carries(path) {
		return false
	}
	for _, id := range refNotes {
		n, err := s.deps.Notes.Get(s.ctx, s.vaultID, id)
		if err == nil && s.carries(n.Path) {
			return true
		}
	}
	return false
}

// homeWant answers a blobWant. Every case but busy gets the same
// `unavailable` (no oracle): an unknown path, a path not carried, a
// hidden path, a changed or deleted file. A want for a (path, hash) this
// link was never told is also a probe (peer_denied cause file).
func (fs *fileSession) homeWant(f *FileFrame) {
	s := fs.s
	if !fs.homeFilesActive() {
		fs.nack(f.Path, f.Hash, nackUnavailable)
		return
	}
	fs.mu.Lock()
	a, ok := fs.announced[f.Path]
	told := fs.told[toldKey(f.Path, f.Hash)]
	probeAudit := false
	if !told && fs.d.now().Sub(fs.lastProbeAudit) >= unannouncedAuditEvery {
		fs.lastProbeAudit = fs.d.now()
		probeAudit = true
	}
	fs.mu.Unlock()
	if !told {
		s.health.deny(DenyFile)
		if probeAudit && s.deps.Audit != nil {
			s.deps.Audit(s.ctx, s.vaultID, domain.ActionFederationPeerDenied, map[string]any{
				"peer_url": s.peerURL, "frame": "blobWant", "reason": "file",
			})
		}
	}
	if !ok || a.meta.Hash != f.Hash || !fs.stillEligible(f.Path, a.refNotes) {
		fs.nack(f.Path, f.Hash, nackUnavailable)
		return
	}
	if !s.filesOn.Load() {
		fs.nack(f.Path, f.Hash, nackUnavailable) // switch off: no new frames
		return
	}
	g := s.links.fileState()
	fs.mu.Lock()
	if fs.wants >= fileWantsPerLink {
		fs.mu.Unlock()
		fs.nack(f.Path, f.Hash, nackBusy)
		return
	}
	if g.wants.Add(1) > fileWantsPerServer {
		g.wants.Add(-1)
		fs.mu.Unlock()
		fs.nack(f.Path, f.Hash, nackBusy)
		return
	}
	fs.wants++
	fs.mu.Unlock()
	release := func() {
		g.wants.Add(-1)
		fs.mu.Lock()
		fs.wants--
		fs.mu.Unlock()
	}
	file, info, err := fs.d.Book.Open(s.ctx, s.vaultID, f.Path)
	if err != nil {
		release()
		fs.nack(f.Path, f.Hash, nackUnavailable)
		return
	}
	if h, ok := parseHash(info.SHA256); !ok || h != f.Hash || f.Offset >= uint64(info.Size) {
		_ = file.Close()
		release()
		fs.nack(f.Path, f.Hash, nackUnavailable)
		return
	}
	end := min(f.Offset+f.Length, uint64(info.Size))
	go fs.pump(file, f.Path, f.Hash, f.Offset, end, release)
}

// linkBucket is the per-link share of the server rate (a quarter).
func (fs *fileSession) linkBucket() *tokenBucket {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if fs.s.fileBucket == nil {
		rate := int64(DefaultFileMBps) << 20
		if fs.d.BytesPerSecond > 0 {
			rate = fs.d.BytesPerSecond
		}
		fs.s.fileBucket = newTokenBucket(max(rate/4, 1))
	}
	return fs.s.fileBucket
}

// pumpRecheckEvery bounds how long a stream keeps going after the last
// note that referenced its file left the link.
const pumpRecheckEvery = 250 * time.Millisecond

// pump answers one want in 64 KiB chunks on the bulk lane: the writer
// sends every pending note, control, hide and delete frame before the
// next chunk, so a keystroke waits behind at most one chunk (§14.8.2).
func (fs *fileSession) pump(file io.ReadSeekCloser, path string, h Hash, off, end uint64, release func()) {
	defer release()
	defer func() { _ = file.Close() }()
	s := fs.s
	ra, _ := file.(io.ReaderAt)
	link := fs.linkBucket()
	server := s.links.fileState().bucket
	buf := make([]byte, fileChunkBytes)
	checked := time.Now() // homeWant just checked
	for off < end {
		n := min(uint64(fileChunkBytes), end-off)
		// The path may have left E(L) or changed since the want: stop.
		fs.mu.Lock()
		a, ok := fs.announced[path]
		fs.mu.Unlock()
		if !ok || a.meta.Hash != h || !s.filesOn.Load() {
			return
		}
		// An access loss (a folder rule or grant, a referencing note
		// moved away) stops the stream before the recomputation removes
		// the path: the folder check on every chunk, the referencing
		// notes at most every pumpRecheckEvery (§14.8.2).
		if !s.carries(path) {
			fs.nack(path, h, nackUnavailable)
			return
		}
		if now := time.Now(); now.Sub(checked) >= pumpRecheckEvery {
			if !fs.stillEligible(path, a.refNotes) {
				fs.nack(path, h, nackUnavailable)
				return
			}
			checked = now
		}
		if wait := max(link.take(int(n)), server.take(int(n))); wait > 0 {
			select {
			case <-time.After(wait):
			case <-s.done:
				return
			}
		}
		var got int
		var err error
		if ra != nil {
			got, err = ra.ReadAt(buf[:n], int64(off))
		} else {
			if _, err = file.Seek(int64(off), io.SeekStart); err == nil {
				got, err = io.ReadFull(file, buf[:n])
			}
		}
		if got != int(n) || (err != nil && !errors.Is(err, io.EOF)) {
			fs.nack(path, h, nackUnavailable)
			return
		}
		frame := mustFileFrame(FileFrame{Type: frameBlobChunk, Path: path, Hash: h, Offset: off, Data: buf[:n]})
		if frame == nil {
			return
		}
		select {
		case s.bulkCh <- frame:
		case <-s.done:
			return
		}
		s.health.fileBytes("out", int64(n))
		off += n
	}
}

// homeAck records the peer's fileAck on the link's out row.
func (fs *fileSession) homeAck(f *FileFrame) {
	s := fs.s
	fs.mu.Lock()
	o := fs.out[f.Path]
	if o == nil {
		fs.mu.Unlock()
		return
	}
	var write *FileLink
	del := false
	switch f.State {
	case ackPresent, ackSkipped:
		state, cause := fileStatePresent, ""
		if f.State == ackSkipped {
			state, cause = fileStateSkipped, skipCauseNames[f.Cause]
		}
		if o.Hash != f.Hash || o.State == fileStateRemoving || (o.State == state && o.Cause == cause) {
			break
		}
		if f.State == ackPresent && o.State == fileStatePending {
			s.health.fileDone("out")
		}
		if f.State == ackSkipped {
			s.health.skip(cause)
		}
		o.State, o.Cause, o.UpdatedAt = state, cause, fs.d.now().UTC()
		c := *o
		write = &c
	case ackRemoved:
		// Only a removal this link asked for clears the erasure trail; a
		// path announced again since keeps its row.
		if o.State == fileStateRemoving {
			delete(fs.out, f.Path)
			del = true
		}
	}
	fs.mu.Unlock()
	switch {
	case write != nil:
		if err := fs.d.Store.UpsertFileLinks(s.ctx, []FileLink{*write}); err != nil {
			s.deps.Log.Warn().Err(err).Str("peer", s.peerURL).Msg("federation: file ack not stored")
		}
	case del:
		if err := fs.d.Store.DeleteFileLink(s.ctx, s.fedID, fileDirOut, f.Path); err != nil {
			s.deps.Log.Warn().Err(err).Str("peer", s.peerURL).Msg("federation: file removal ack not stored")
		}
	}
}

// handleFileFrame routes frames 13–19. Home takes wants and acks; the
// follower everything else. A frame from the wrong side is refused
// (counted as file denials), never a reason to act.
func (s *Session) handleFileFrame(f Frame) error {
	ff := f.File
	if ff == nil {
		return nil
	}
	if s.fs == nil {
		return nil // files not wired here: ignored like an unknown frame
	}
	if s.role == "home" {
		if !s.fs.homeFilesActive() {
			// A link that carries no files (an older peer, a sealed book,
			// a publish link) never answers a file frame: it is refused.
			s.health.deny(DenyFile)
			return nil
		}
		switch ff.Type {
		case frameBlobWant:
			s.fs.homeWant(ff)
		case frameFileAck:
			s.fs.homeAck(ff)
		default:
			s.health.deny(DenyFile)
		}
		return nil
	}
	return s.fs.rxFrame(ff)
}

// ---- files over the opening ------------------------------------------------------------

// startFileOpening runs the file opening after the note opening was
// queued (it walks and may hash the book: never ahead of the notes).
func (s *Session) startFileOpening() {
	if s.fs == nil || s.role != "home" {
		return
	}
	s.fs.mu.Lock()
	s.fs.started = true
	s.fs.mu.Unlock()
	go s.fs.homeOpening()
}
