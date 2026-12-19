package federation

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
)

// Per-link health (docs/SPEC-ENTERPRISE.md §14.6): frames in and out,
// the last frame time and refused frames by cause, kept in memory since
// the process started (the audit log holds the durable record).

// Denial causes shown in the panel.
const (
	DenyCeiling = "ceiling"
	DenyFolder  = "folder"
	DenyTrust   = "trust"
	// DenyFile: a file frame refused (unannounced want, refused path,
	// a frame from the wrong side; §14.8.3, §14.8.7).
	DenyFile  = "file"
	DenyOther = "other"
)

type linkHealth struct {
	in, out atomic.Int64
	last    atomic.Int64 // unix nanoseconds of the last frame either way
	mu      sync.Mutex
	denied  map[string]int64

	// Attachments (§14.8.9): files and bytes in and out, skips by cause.
	filesIn, filesOut atomic.Int64
	bytesIn, bytesOut atomic.Int64
	skipped           map[string]int64
}

// FileHealth is a link's attachment counters (§14.8.9): in-process
// counters since start plus the link rows (removing, pending fetches,
// quota used).
type FileHealth struct {
	FilesIn        int64            `json:"files_in"`
	FilesOut       int64            `json:"files_out"`
	BytesIn        int64            `json:"bytes_in"`
	BytesOut       int64            `json:"bytes_out"`
	PendingFetches int64            `json:"pending_fetches"`
	Removing       int64            `json:"removing"`
	Skipped        map[string]int64 `json:"skipped"`
	QuotaUsed      int64            `json:"quota_used"`
}

// LinkHealth is one link's counters as the admin API shows them.
type LinkHealth struct {
	VaultID     uuid.UUID        `json:"vault_id"`
	PeerURL     string           `json:"peer_url"`
	FramesIn    int64            `json:"frames_in"`
	FramesOut   int64            `json:"frames_out"`
	LastFrameAt *time.Time       `json:"last_frame_at"`
	Denied      map[string]int64 `json:"denied"`
	Connected   bool             `json:"connected"`
	Files       *FileHealth      `json:"files,omitempty"`
}

func healthKey(vaultID uuid.UUID, peerURL string) string {
	return vaultID.String() + "|" + normalizeServerURL(peerURL)
}

func (l *Links) healthFor(vaultID uuid.UUID, peerURL string) *linkHealth {
	key := healthKey(vaultID, peerURL)
	if h, ok := l.health.Load(key); ok {
		return h.(*linkHealth)
	}
	h, _ := l.health.LoadOrStore(key, &linkHealth{denied: map[string]int64{}, skipped: map[string]int64{}})
	return h.(*linkHealth)
}

func (h *linkHealth) fileBytes(dir string, n int64) {
	if h == nil {
		return
	}
	if dir == "in" {
		h.bytesIn.Add(n)
	} else {
		h.bytesOut.Add(n)
	}
}

func (h *linkHealth) fileDone(dir string) {
	if h == nil {
		return
	}
	if dir == "in" {
		h.filesIn.Add(1)
	} else {
		h.filesOut.Add(1)
	}
}

func (h *linkHealth) skip(cause string) {
	if h == nil || cause == "" {
		return
	}
	h.mu.Lock()
	h.skipped[cause]++
	h.mu.Unlock()
}

func (h *linkHealth) frame(dir string) {
	if h == nil {
		return
	}
	if dir == "in" {
		h.in.Add(1)
	} else {
		h.out.Add(1)
	}
	h.last.Store(time.Now().UnixNano())
}

func (h *linkHealth) deny(cause string) {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.denied[cause]++
	h.mu.Unlock()
}

// denyCause buckets a relay denial reason.
func denyCause(reason string) string {
	switch {
	case reason == "folder":
		return DenyFolder
	case strings.HasPrefix(reason, "capability_missing"):
		return DenyCeiling
	case reason == "trust":
		return DenyTrust
	case reason == "file":
		return DenyFile
	default:
		return DenyOther
	}
}

// RecordDenied counts a refusal that happened before a session existed
// (a handshake refused because the peer's trust expired).
func (l *Links) RecordDenied(vaultID uuid.UUID, peerURL, cause string) {
	l.healthFor(vaultID, peerURL).deny(cause)
}

// Health returns the counters of every link seen since start.
func (l *Links) Health() []LinkHealth {
	connected := map[string]bool{}
	l.mu.RLock()
	for v, ss := range l.byVault {
		for _, s := range ss {
			connected[healthKey(v, s.peerURL)] = true
		}
	}
	l.mu.RUnlock()
	var out []LinkHealth
	l.health.Range(func(k, v any) bool {
		key := k.(string)
		h := v.(*linkHealth)
		vault, peer, _ := strings.Cut(key, "|")
		id, err := uuid.Parse(vault)
		if err != nil {
			return true
		}
		row := LinkHealth{VaultID: id, PeerURL: peer, FramesIn: h.in.Load(), FramesOut: h.out.Load(),
			Denied: map[string]int64{}, Connected: connected[key]}
		if ns := h.last.Load(); ns > 0 {
			at := time.Unix(0, ns).UTC()
			row.LastFrameAt = &at
		}
		h.mu.Lock()
		for c, n := range h.denied {
			row.Denied[c] = n
		}
		if l.deps.Files != nil {
			fh := &FileHealth{FilesIn: h.filesIn.Load(), FilesOut: h.filesOut.Load(), BytesIn: h.bytesIn.Load(),
				BytesOut: h.bytesOut.Load(), Skipped: map[string]int64{}}
			for c, n := range h.skipped {
				fh.Skipped[c] = n
			}
			row.Files = fh
		}
		h.mu.Unlock()
		out = append(out, row)
		return true
	})
	return out
}

// trustRefused is TrustPaused for a handshake, counted on the link.
func (s *Service) trustRefused(ctx context.Context, vaultID uuid.UUID, peerURL string) bool {
	if !s.TrustPaused(ctx, peerURL) {
		return false
	}
	if s.links != nil {
		s.links.RecordDenied(vaultID, peerURL, DenyTrust)
	}
	return true
}

// LinkHealth returns every link's counters (nil before the relay is
// wired), with the attachment rows of each link (§14.8.9).
func (s *Service) LinkHealth() []LinkHealth {
	if s.links == nil {
		return nil
	}
	rows := s.links.Health()
	d := s.links.deps.Files
	if d == nil || d.Store == nil {
		return rows
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stats, err := d.Store.FileLinkStats(ctx)
	if err != nil {
		return rows
	}
	by := map[string]FileLinkStat{}
	for _, st := range stats {
		by[healthKey(st.VaultID, st.PeerURL)] = st
	}
	for i := range rows {
		st, ok := by[healthKey(rows[i].VaultID, rows[i].PeerURL)]
		if !ok || rows[i].Files == nil {
			continue
		}
		rows[i].Files.Removing = st.Removing
		rows[i].Files.PendingFetches = st.PendingIn
		rows[i].Files.QuotaUsed = st.QuotaUsed
		for c, n := range st.SkippedOut {
			if rows[i].Files.Skipped[c] < n {
				rows[i].Files.Skipped[c] = n
			}
		}
	}
	return rows
}
