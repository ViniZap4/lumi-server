package federation

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// The known-peer index answers, in memory, "does this server know this
// peer at all" (a trust row or a link row in any state). The anonymous
// rotation endpoint asks it before any per-peer database lookup, so a
// notice naming an unknown URL costs no query and leaves no cache entry
// (§14.4).
const (
	// peerIndexTTL reloads the index in the background of normal use.
	peerIndexTTL = 30 * time.Second
	// peerIndexMissGap: a miss reloads at most this often, so a link
	// made by another process is seen quickly while a flood of unknown
	// URLs costs one listing per gap, not one per request.
	peerIndexMissGap = 5 * time.Second
	// maxTrustCache bounds the trust cache (it only holds known peers).
	maxTrustCache = 1024
)

type peerIndex struct {
	mu     sync.Mutex
	peers  map[string]bool // canonical URL → known
	loaded time.Time       // last load attempt
	dirty  bool
}

// errRotateClosed: this server has no trust and no link, so nobody can
// rotate here; the route answers like a missing one.
var errRotateClosed = &domain.CodedError{Status: 404, Code: "not_found"}

// errUnknownPeer: the notice names a URL this server neither trusts nor
// links with. Refused without a lookup and without charging a budget
// (budgets keyed by URL would otherwise grow with junk).
var errUnknownPeer = errors.New("federation: rotation from an unknown peer")

// markPeersDirty makes the next lookup reload the index (a trust or a
// link was written by this process).
func (s *Service) markPeersDirty() {
	s.peerIdx.mu.Lock()
	s.peerIdx.dirty = true
	s.peerIdx.mu.Unlock()
}

// peerKnown reports whether url (canonical) is a trusted or linked peer,
// and whether this server knows any peer at all. ok is false when the
// index cannot be built from this store (no full listing): callers then
// fall back to the per-peer lookup.
func (s *Service) peerKnown(ctx context.Context, url string) (known, any, ok bool, err error) {
	lister, canList := s.federations.(allLinkLister)
	if !canList {
		return true, true, false, nil
	}
	ix := &s.peerIdx
	ix.mu.Lock()
	defer ix.mu.Unlock()
	now := s.now()
	stale := ix.peers == nil || ix.dirty || now.Sub(ix.loaded) >= peerIndexTTL
	if !stale && !ix.peers[url] && now.Sub(ix.loaded) >= peerIndexMissGap {
		stale = true
	}
	if stale {
		ix.loaded, ix.dirty = now, false
		peers := map[string]bool{}
		rows, lerr := lister.ListAll(ctx)
		if lerr != nil {
			ix.peers = nil
			return false, false, true, lerr
		}
		for _, r := range rows {
			peers[canonPeer(r.PeerURL)] = true
		}
		if s.trust != nil {
			trusts, terr := s.trust.store.ListTrusted(ctx)
			if terr != nil {
				ix.peers = nil
				return false, false, true, terr
			}
			for _, t := range trusts {
				if t.RevokedAt == nil {
					peers[canonPeer(t.URL)] = true
				}
			}
		}
		ix.peers = peers
	}
	return ix.peers[url], len(ix.peers) > 0, true, nil
}

// peerCached reports, without loading, whether the index holds url.
func (s *Service) peerCached(url string) bool {
	s.peerIdx.mu.Lock()
	defer s.peerIdx.mu.Unlock()
	return s.peerIdx.peers[url]
}

// putTrustCache stores a lookup result, bounded: expired entries go
// first, then everything (the cache is only a 5 s shortcut).
func (t *trustState) putTrustCache(url string, e trustCacheEntry, now time.Time) {
	if len(t.cache) >= maxTrustCache {
		for k, v := range t.cache {
			if !now.Before(v.exp) {
				delete(t.cache, k)
			}
		}
		if len(t.cache) >= maxTrustCache {
			t.cache = map[string]trustCacheEntry{}
		}
	}
	t.cache[url] = e
}
