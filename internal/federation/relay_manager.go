package federation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/rs/zerolog"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// Reconnect policy for follower dial loops: exponential backoff with ±20%
// jitter, capped. Mirrors the Apple client's reconnect curve.
const (
	reconnectBase = 2 * time.Second
	reconnectMax  = 64 * time.Second
)

// nonceTTL bounds the window between challenge issuance and WS upgrade.
const nonceTTL = 60 * time.Second

// Dialer opens the relay WebSocket to a peer. Default wraps
// fasthttp/websocket; tests substitute an in-memory pipe.
type Dialer func(ctx context.Context, wsURL string) (wsConn, error)

// Manager runs the follower side of every active federation link: one
// reconnecting dial loop per (vault, home) row. The home side is passive —
// its sessions are born in the WS handler.
type Manager struct {
	svc    *Service
	links  *Links
	dialer Dialer
	log    zerolog.Logger

	mu    sync.Mutex
	loops map[string]context.CancelFunc // key vaultID|peerURL
}

func NewManager(svc *Service, links *Links, dialer Dialer, log zerolog.Logger) *Manager {
	if dialer == nil {
		dialer = svc.net.WSDialer()
	}
	return &Manager{svc: svc, links: links, dialer: dialer, log: log, loops: map[string]context.CancelFunc{}}
}

func loopKey(vaultID uuid.UUID, peerURL string) string { return vaultID.String() + "|" + peerURL }

// Start launches dial loops for every active follower row. Call once at
// boot after migrations.
func (m *Manager) Start(ctx context.Context) error {
	rows, err := m.svc.federations.ListActiveByRole(ctx, "follower")
	if err != nil {
		return err
	}
	for _, row := range rows {
		if row.PausedAt != nil {
			continue
		}
		m.StartLink(ctx, row.VaultID, row.PeerURL)
	}
	if lister, ok := m.svc.federations.(allLinkLister); ok {
		go m.reconcileLoop(ctx, lister)
	}
	return nil
}

// allLinkLister lists every link (pg.FederationStore.ListAll).
type allLinkLister interface {
	ListAll(ctx context.Context) ([]domain.Federation, error)
}

// reconcileInterval is how often the manager converges on link rows
// changed by another process (the CLI's pause/resume/resync/promote).
const reconcileInterval = 15 * time.Second

// reconcileLoop applies operator changes made outside this process: a
// paused link stops (follower loop or home session), a resumed follower
// link restarts, a newer resync request bounces the link, a promoted or
// inactive mirror stops.
func (m *Manager) reconcileLoop(ctx context.Context, lister allLinkLister) {
	t := time.NewTicker(reconcileInterval)
	defer t.Stop()
	seenResync := map[uuid.UUID]time.Time{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		sessions := m.links.all() // before the rows: each one's row was there already
		rows, err := lister.ListAll(ctx)
		if err != nil {
			continue
		}
		m.reconcile(ctx, rows, sessions, seenResync)
	}
}

// reconcile is one round over every link row. sessions are the ones that were
// open before the rows were read: any on a row that may not run, or that is
// gone, closes.
func (m *Manager) reconcile(ctx context.Context, rows []domain.Federation, sessions []*Session, seenResync map[uuid.UUID]time.Time) {
	running := func(r domain.Federation) bool {
		return r.Status == "active" && r.PausedAt == nil && (r.PromotedAt == nil || r.Role == "home")
	}
	live := map[uuid.UUID]bool{}
	for _, r := range rows {
		live[r.ID] = running(r)
	}
	for _, s := range sessions {
		if s.fedID != uuid.Nil && !live[s.fedID] {
			s.close()
		}
	}
	for _, r := range rows {
		if r.ResyncRequestedAt != nil {
			prev, seen := seenResync[r.ID]
			seenResync[r.ID] = *r.ResyncRequestedAt
			if seen && r.ResyncRequestedAt.After(prev) && r.Role == "follower" && r.Status == "active" && r.PausedAt == nil {
				m.StopLink(r.VaultID, r.PeerURL)
				m.StartLink(ctx, r.VaultID, r.PeerURL)
				continue
			}
		}
		switch {
		case r.Role != "follower":
		case running(r):
			m.StartLink(ctx, r.VaultID, r.PeerURL) // idempotent
		default:
			m.StopLink(r.VaultID, r.PeerURL)
		}
	}
}

// StartLink launches (or restarts) the dial loop for one follower link.
// Idempotent per (vault, peer).
func (m *Manager) StartLink(ctx context.Context, vaultID uuid.UUID, homeURL string) {
	key := loopKey(vaultID, homeURL)
	m.mu.Lock()
	if _, running := m.loops[key]; running {
		m.mu.Unlock()
		return
	}
	loopCtx, cancel := context.WithCancel(ctx)
	m.loops[key] = cancel
	m.mu.Unlock()

	go func() {
		defer func() {
			m.mu.Lock()
			delete(m.loops, key)
			m.mu.Unlock()
		}()
		m.runLoop(loopCtx, vaultID, homeURL)
	}()
}

// StopLink cancels the dial loop and closes any live session for the link.
// Called on federation revoke/sever.
func (m *Manager) StopLink(vaultID uuid.UUID, peerURL string) {
	m.mu.Lock()
	cancel := m.loops[loopKey(vaultID, peerURL)]
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	m.links.ClosePeer(vaultID, peerURL)
}

func (m *Manager) runLoop(ctx context.Context, vaultID uuid.UUID, homeURL string) {
	attempt := 0
	for {
		if ctx.Err() != nil {
			return
		}
		start := time.Now()
		err := m.connectOnce(ctx, vaultID, homeURL)
		if ctx.Err() != nil {
			return
		}
		if errors.Is(err, errLinkInactive) {
			m.log.Info().Err(err).Str("home", homeURL).Str("vault", vaultID.String()).
				Msg("federation: relay link stopped")
			return
		}
		// A connection that survived a while earns a fresh backoff.
		if time.Since(start) > 30*time.Second {
			attempt = 0
		}
		attempt++
		delay := backoff(attempt)
		m.log.Warn().Err(err).Str("home", homeURL).Dur("retry_in", delay).
			Msg("federation: relay link down")
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}

// errLinkChanged ends a session whose link was revoked, paused or changed
// between its handshake and its first frame. A follower dials again and finds
// out which.
var errLinkChanged = errors.New("federation: the link changed while it opened")

// admitTimeout bounds SessionOptions.Admit; no answer is a no.
const admitTimeout = 10 * time.Second

// sameLink: b is the row a session was opened on, and says the same.
func sameLink(a, b *domain.Federation) bool {
	return a.ID == b.ID && a.Mode == b.Mode && a.Files == b.Files && bytes.Equal(a.Publish, b.Publish)
}

// followerLink is the link to home that may run now, or errLinkInactive.
func (m *Manager) followerLink(ctx context.Context, vaultID uuid.UUID, homeURL string) (*domain.Federation, error) {
	rows, err := m.svc.federations.ListForVault(ctx, vaultID)
	if err != nil {
		return nil, err
	}
	for i := range rows {
		r := &rows[i]
		if r.Role == "follower" && r.PeerURL == homeURL && r.Status == "active" && r.PausedAt == nil && r.PromotedAt == nil {
			if m.svc.TrustPaused(ctx, homeURL) {
				// The org trust in home expired: the link pauses until
				// renewed (§14.2); the reconcile loop restarts it.
				return nil, fmt.Errorf("%w: trust expired", errLinkInactive)
			}
			return r, nil
		}
	}
	return nil, errLinkInactive
}

func (m *Manager) connectOnce(ctx context.Context, vaultID uuid.UUID, homeURL string) error {
	// The link may have been revoked from our side while we slept.
	link, err := m.followerLink(ctx, vaultID, homeURL)
	if err != nil {
		return err
	}

	ts := m.svc.now().Unix()
	proof := ed25519.Sign(m.svc.priv, StatusProofMessage(vaultID, m.svc.baseURL, ts))
	nonce, err := m.svc.client.SyncChallenge(ctx, homeURL, ChallengeRequest{
		VaultID: vaultID, PeerURL: m.svc.baseURL, TS: ts, Sig: hex.EncodeToString(proof),
	})
	var revoked *RevokedError
	if errors.As(err, &revoked) {
		// Home revoked the link while we were away (or the push notice
		// was lost): verify and sever locally.
		if aerr := m.svc.ApplyRevokeNotice(ctx, revoked.Notice); aerr != nil {
			return fmt.Errorf("sync challenge: revoke notice rejected: %w", aerr)
		}
		return fmt.Errorf("%w: revoked by home", errLinkInactive)
	}
	if err != nil {
		return fmt.Errorf("sync challenge: %w", err)
	}
	sig := ed25519.Sign(m.svc.priv, SyncAuthMessage(nonce, vaultID.String(), m.svc.baseURL))
	wsURL, err := relayWSURL(homeURL, vaultID, m.svc.baseURL, nonce, hex.EncodeToString(sig))
	if err != nil {
		return err
	}
	mirror := link.Mode == ModeMirror
	if mirror {
		// Tell home our first frame is frameResumeFrom (§A7.2).
		wsURL += "&resume=1"
	}
	conn, err := m.dialer(ctx, wsURL)
	if err != nil {
		return fmt.Errorf("dial: %w", err)
	}
	m.log.Info().Str("home", homeURL).Str("vault", vaultID.String()).Msg("federation: relay link up")
	opts := SessionOptions{Mode: link.Mode, SendResume: mirror, ResumeFrom: link.HomeSeq,
		// Attachments (§14.8): a publish mirror carries none (E10c).
		FederationID: link.ID, FilesOff: !link.Files || len(link.Publish) > 0,
		Admit: func() bool {
			ctx, cancel := context.WithTimeout(ctx, admitTimeout)
			defer cancel()
			now, err := m.followerLink(ctx, vaultID, homeURL)
			return err == nil && sameLink(link, now)
		}}
	if link.LastIntegrityAt != nil {
		opts.LastIntegrity = *link.LastIntegrityAt
	}
	sess := m.links.NewSessionWith(ctx, conn, vaultID, homeURL, "follower", opts)
	return sess.Run()
}

func backoff(attempt int) time.Duration {
	d := reconnectBase << (attempt - 1)
	if attempt > 6 || d > reconnectMax {
		d = reconnectMax
	}
	jitter := time.Duration(rand.Int63n(int64(d) / 5)) // #nosec G404 — jitter only
	return d - d/10 + jitter
}

func relayWSURL(homeURL string, vaultID uuid.UUID, peerURL, nonce, sigHex string) (string, error) {
	u, err := url.Parse(homeURL)
	if err != nil {
		return "", err
	}
	switch u.Scheme {
	case "https":
		u.Scheme = "wss"
	case "http":
		u.Scheme = "ws"
	default:
		return "", fmt.Errorf("federation: unsupported scheme %q", u.Scheme)
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/api/federation/vaults/" + vaultID.String() + "/sync"
	q := u.Query()
	q.Set("peer_url", peerURL)
	q.Set("nonce", nonce)
	q.Set("sig", sigHex)
	q.Set("proto", strconv.Itoa(RelayProtoVersion))
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// ---- nonce store (home side) ------------------------------------------------------

type nonceEntry struct {
	vaultID uuid.UUID
	peerURL string
	expires time.Time
}

// nonceStore is the home-side single-use challenge registry.
type nonceStore struct {
	mu    sync.Mutex
	byVal map[string]nonceEntry
	now   func() time.Time
}

func newNonceStore() *nonceStore {
	return &nonceStore{byVal: map[string]nonceEntry{}, now: time.Now}
}

func (n *nonceStore) mint(vaultID uuid.UUID, peerURL string) string {
	nonce := newToken()
	n.mu.Lock()
	defer n.mu.Unlock()
	// Opportunistic sweep keeps the map bounded without a janitor.
	for k, e := range n.byVal {
		if e.expires.Before(n.now()) {
			delete(n.byVal, k)
		}
	}
	n.byVal[nonce] = nonceEntry{vaultID: vaultID, peerURL: peerURL, expires: n.now().Add(nonceTTL)}
	return nonce
}

// consume validates and burns a nonce. Constant-time on the token compare
// is unnecessary (map lookup by full value), but expiry and binding are
// strict: wrong vault or peer burns the nonce too.
func (n *nonceStore) consume(nonce string, vaultID uuid.UUID, peerURL string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	e, ok := n.byVal[nonce]
	if !ok {
		return false
	}
	delete(n.byVal, nonce)
	if e.expires.Before(n.now()) {
		return false
	}
	vaultOK := e.vaultID == vaultID
	peerOK := subtle.ConstantTimeCompare([]byte(e.peerURL), []byte(peerURL)) == 1
	return vaultOK && peerOK
}
