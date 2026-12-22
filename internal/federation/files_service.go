package federation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
)

// Service-level parts of attachments in federation (§14.8.5, §14.8.6,
// §14.8.9): the sever purge, the erasure SLA for files, the per-link
// switch, the book deletion and the operator scan hook.

// fileDeps returns the relay's file dependencies (nil when not wired).
func (s *Service) fileDeps() *FileDeps {
	if s.links == nil {
		return nil
	}
	return s.links.deps.Files
}

// purgeSeveredFiles runs when a follower link of the vault ended (unlink,
// home's revoke notice, a trust revoke, a CLI promote): every file
// received on the link under a folder of home's last signed document
// (held folders included) is deleted, with every partial of the link.
// Files outside those folders stay as the replica's own: their rows are
// dropped so no later sweep touches them. Nothing is parked for files.
func (s *Service) purgeSeveredFiles(ctx context.Context, vaultID uuid.UUID) (purged, failed int) {
	d := s.fileDeps()
	if d == nil || d.Store == nil || d.Book == nil {
		return 0, 0
	}
	rows, err := s.federations.ListForVault(ctx, vaultID)
	if err != nil {
		return 0, 1
	}
	var ended []domain.Federation
	for _, r := range rows {
		if r.Role == "follower" && r.Status != "active" && r.SeverHiddenAt == nil && !s.swept.has(r.ID) {
			ended = append(ended, r)
		}
	}
	if len(ended) == 0 {
		return 0, 0
	}
	var rules []*folders.Rule
	if s.control != nil {
		_, stateJSON, err := s.control.Replicated.Get(ctx, vaultID)
		switch {
		case errors.Is(err, domain.ErrNotFound):
		case err != nil:
			return 0, 1 // unknown folders: purge nothing yet, retried
		default:
			var doc ControlState
			if json.Unmarshal(stateJSON, &doc) == nil {
				rules = append(compileFolders(vaultID, &doc), s.heldRules(ctx, vaultID, &doc)...)
			}
		}
	}
	for _, f := range ended {
		in, err := d.Store.FileLinks(ctx, f.ID, fileDirIn)
		if err != nil {
			failed++
			continue
		}
		bad := 0
		for _, r := range in {
			if r.State != fileStatePresent || (!folders.UnderAny(rules, r.Path) && !folders.UnderAny(rules, r.localPath())) {
				continue
			}
			if err := d.Book.Remove(ctx, vaultID, r.localPath()); err != nil && !errors.Is(err, domain.ErrNotFound) {
				bad++
				continue
			}
			purged++
		}
		if bad > 0 {
			failed += bad
			continue
		}
		if err := d.Store.DeleteFileLinksFor(ctx, f.ID, fileDirIn); err != nil {
			failed++
			continue
		}
		if d.PartialDir != "" {
			if err := os.RemoveAll(filepath.Join(d.PartialDir, f.ID.String())); err != nil {
				failed++
			}
		}
	}
	if purged > 0 && s.links != nil {
		s.links.deps.Log.Info().Str("vault", vaultID.String()).Int("files", purged).
			Msg("federation: severed replica: restricted attachments purged")
	}
	return purged, failed
}

// checkFileErasure audits federation.erasure_lagging with
// pending_file_deletes for every active link (any mode) whose oldest
// unacknowledged file removal is older than the SLA, at most once per
// link per day (§14.8.6). handled are links already audited this pass.
func (s *Service) checkFileErasure(ctx context.Context, active map[uuid.UUID]domain.Federation, handled map[uuid.UUID]bool) []domain.Federation {
	d := s.fileDeps()
	if d == nil || d.Store == nil {
		return nil
	}
	stats, err := d.Store.FileLinkStats(ctx)
	if err != nil {
		return nil
	}
	now := s.now()
	var lagging []domain.Federation
	for _, st := range stats {
		f, ok := active[st.FederationID]
		if !ok || st.Removing == 0 || st.OldestRemoving == nil || now.Sub(*st.OldestRemoving) < s.ErasureSLA() {
			continue
		}
		lagging = append(lagging, f)
		if handled[f.ID] {
			continue
		}
		s.erasureMu.Lock()
		last, seen := s.erasureAlert[f.ID]
		due := !seen || now.Sub(last) >= erasureAlertEvery
		if due {
			s.erasureAlert[f.ID] = now
		}
		s.erasureMu.Unlock()
		if !due {
			continue
		}
		s.recordAudit(ctx, nil, f.VaultID, domain.ActionFederationErasureLagging, "", "", map[string]any{
			"peer_url":                      f.PeerURL,
			"pending_file_deletes":          st.Removing,
			"oldest_pending_file_delete_at": st.OldestRemoving.UTC().Format(time.RFC3339),
			"sla_seconds":                   int64(s.ErasureSLA() / time.Second),
		})
	}
	return lagging
}

// pendingFileDeletes returns a link's removing count (0 without files).
func (s *Service) pendingFileDeletes(ctx context.Context, fedID uuid.UUID) int64 {
	d := s.fileDeps()
	if d == nil || d.Store == nil {
		return 0
	}
	stats, err := d.Store.FileLinkStats(ctx)
	if err != nil {
		return 0
	}
	for _, st := range stats {
		if st.FederationID == fedID {
			return st.Removing
		}
	}
	return 0
}

// filesSwitchStore is the optional store surface of the per-link switch.
type filesSwitchStore interface {
	SetFiles(ctx context.Context, id uuid.UUID, on bool) error
}

// SetLinkFiles turns a link's `files` switch on or off (§14.8.9). Off
// removes nothing already received; it only stops new frames. The live
// session is bounced so both sides reopen with the new switch.
func (s *Service) SetLinkFiles(ctx context.Context, vaultID, fedID uuid.UUID, on bool, actor uuid.UUID, ip, ua string) (domain.Federation, error) {
	f, err := s.federations.Get(ctx, fedID)
	if err != nil {
		return domain.Federation{}, err
	}
	if f.VaultID != vaultID {
		return domain.Federation{}, domain.ErrNotFound
	}
	st, ok := s.federations.(filesSwitchStore)
	if !ok {
		return domain.Federation{}, fmt.Errorf("federation: files switch not supported by the store")
	}
	if f.Files != on {
		if err := st.SetFiles(ctx, fedID, on); err != nil {
			return domain.Federation{}, err
		}
		f.Files = on
		if s.links != nil {
			s.links.ClosePeer(vaultID, f.PeerURL)
		}
	}
	s.recordAudit(ctx, &actor, vaultID, domain.ActionFederationFilesSet, ip, ua, map[string]any{
		"federation_id": fedID, "files": on,
	})
	return f, nil
}

// BeforeVaultDelete (home) runs before a book is deleted: every live link
// gets fileRemove deleted for every path it held. The func it returns
// runs after the delete. deleted: the links stop and each follower gets
// the signed revoke notice (sever), so it purges the restricted files and
// keeps the open ones, like notes (§14.8.6). Not deleted: the links that
// were told to erase close, and their next opening lists the files again.
func (s *Service) BeforeVaultDelete(ctx context.Context, vaultID uuid.UUID) (after func(deleted bool)) {
	rows, err := s.federations.ListForVault(ctx, vaultID)
	if err != nil {
		return nil
	}
	var erased []*Session
	if s.links != nil {
		var wg sync.WaitGroup // side by side: one slow peer does not use up the time of the others
		for _, sess := range s.links.sessionsFor(vaultID) {
			if sess.role != "home" || sess.fs == nil || sess.peerProto.Load() < filesMinProto {
				continue
			}
			erased = append(erased, sess)
			wg.Go(sess.fs.eraseAll)
		}
		wg.Wait()
	}
	return func(deleted bool) {
		if !deleted {
			for _, sess := range erased {
				sess.close()
			}
			return
		}
		now := s.now().UTC().Truncate(time.Microsecond)
		for _, f := range rows {
			if f.Role != "home" || f.Status != "active" {
				continue
			}
			if s.relay != nil {
				s.relay.StopLink(vaultID, f.PeerURL)
			} else if s.links != nil {
				s.links.ClosePeer(vaultID, f.PeerURL)
			}
			if s.baseURL != "" {
				s.notifyRevokedAsync(s.signRevokeNotice(vaultID, f.PeerURL, now))
			}
		}
	}
}

// How long eraseAll waits for one peer; variables for the tests.
var (
	eraseStall = 10 * time.Second // while nothing is written
	eraseMost  = 30 * time.Second // in all: a request waits for it
)

// eraseAll (home) sends fileRemove deleted for every path the link holds
// and waits until they are written: the link closes after the delete, and
// what is still queued then is never sent. Nothing is offered from here on.
func (fs *fileSession) eraseAll() {
	fs.mu.Lock()
	fs.erasing = true
	paths := map[string]bool{}
	for p := range fs.announced {
		paths[p] = true
	}
	for p := range fs.out {
		paths[p] = true
	}
	fs.announced = map[string]announcedFile{}
	fs.mu.Unlock()
	var frames [][]byte
	for p := range paths {
		if b := mustFileFrame(FileFrame{Type: frameFileRemove, Path: p, Reason: removeDeleted}); b != nil {
			frames = append(frames, b)
		}
	}
	if len(frames) == 0 {
		return
	}
	if left := fs.s.flush(frames, eraseStall, eraseMost); left > 0 {
		fs.s.deps.Log.Error().Str("peer", fs.s.peerURL).Str("vault", fs.s.vaultID.String()).
			Int("files", len(frames)).Int("left", left).
			Msg("federation: the peer was not told about every erased file of a deleted book")
	}
}

// QuotaFor is the receiver's quota for a link with peerURL (§14.8.8):
// the trust's file_quota_mb when set, else def.
func (s *Service) QuotaFor(def int64) func(ctx context.Context, peerURL string) int64 {
	return func(ctx context.Context, peerURL string) int64 {
		if t, err := s.trustFor(ctx, peerURL); err == nil && t != nil && t.FileQuotaMB != nil {
			return int64(*t.FileQuotaMB) << 20
		}
		return def
	}
}

// ---- scan hook -------------------------------------------------------------------

// scanTimeout bounds one run of the scan hook (§14.8.7).
const scanTimeout = 60 * time.Second

// CheckScanCmd validates LUMI_FILE_SCAN_CMD at boot: an absolute path to
// an executable regular file.
func CheckScanCmd(cmd string) error {
	if cmd == "" {
		return nil
	}
	if !filepath.IsAbs(cmd) {
		return fmt.Errorf("%w: LUMI_FILE_SCAN_CMD must be an absolute path", domain.ErrValidation)
	}
	fi, err := os.Stat(cmd)
	if err != nil {
		return fmt.Errorf("%w: LUMI_FILE_SCAN_CMD: %v", domain.ErrValidation, err)
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("%w: LUMI_FILE_SCAN_CMD is not an executable file", domain.ErrValidation)
	}
	return nil
}

// NewScanHook runs cmd on a partial: no shell, an empty environment, the
// partial's path as the only argument, a 60 s timeout. Exit 0 is clean,
// exit 1 rejected, anything else (an error, a timeout) fails closed.
func NewScanHook(cmd string) ScanFunc {
	if cmd == "" {
		return nil
	}
	return func(ctx context.Context, partial string) ScanResult {
		ctx, cancel := context.WithTimeout(ctx, scanTimeout)
		defer cancel()
		c := exec.CommandContext(ctx, cmd, partial) // #nosec G204 — operator-configured absolute path, checked at boot
		c.Env = []string{}
		c.Dir = filepath.Dir(partial)
		err := c.Run()
		if err == nil {
			return ScanClean
		}
		var ee *exec.ExitError
		if ctx.Err() == nil && errors.As(err, &ee) && ee.ExitCode() == 1 {
			return ScanRejected
		}
		return ScanError
	}
}
