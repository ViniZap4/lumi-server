package access

import (
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

// FeedHooks re-resolve account feeds (*feed.Broker). Must not block.
type FeedHooks interface {
	AccessChanged(vaultID uuid.UUID, userIDs ...uuid.UUID)
	VaultAccessChanged(vaultID uuid.UUID)
	AccessRecheckAll()
}

// SocketHooks re-authorise live WS sockets (*wsync.Handler). Must not
// block.
type SocketHooks interface {
	RevalidateUser(userID uuid.UUID)
	RevalidateVault(vaultID uuid.UUID)
	RevalidateAll()
}

// DefaultDebounce coalesces bursts of notifications (a group delete
// cascades into many rows) well inside the 5 s budget of §6.7.
const DefaultDebounce = 150 * time.Millisecond

// Propagator turns access-change notifications ('m:<vault>:<user>',
// 'v:<vault>', 'o'; migration 0020's lumi_access channel) into cache
// invalidation, socket re-authorisation and feed events (§6.7). The cache
// is invalidated at once; sockets and feeds after a short debounce.
type Propagator struct {
	r        *Resolver
	feed     FeedHooks
	sockets  SocketHooks
	debounce time.Duration

	mu      sync.Mutex
	all     bool
	vaults  map[uuid.UUID]bool
	members map[[2]uuid.UUID]bool
	timer   *time.Timer
}

// NewPropagator wires a propagator; feed and sockets may be nil.
func NewPropagator(r *Resolver, feed FeedHooks, sockets SocketHooks) *Propagator {
	return &Propagator{r: r, feed: feed, sockets: sockets, debounce: DefaultDebounce,
		vaults: map[uuid.UUID]bool{}, members: map[[2]uuid.UUID]bool{}}
}

// SetHooks replaces the feed and socket hooks (wired after both exist).
func (p *Propagator) SetHooks(feed FeedHooks, sockets SocketHooks) {
	p.mu.Lock()
	p.feed, p.sockets = feed, sockets
	p.mu.Unlock()
}

// Notify handles one notification payload. Unknown payloads flush
// everything (fail safe).
func (p *Propagator) Notify(payload string) {
	switch {
	case payload == "o":
		p.r.InvalidateAll()
		p.queue(func() { p.all = true })
	case strings.HasPrefix(payload, "v:"):
		id, err := uuid.Parse(payload[2:])
		if err != nil {
			p.Notify("o")
			return
		}
		p.r.InvalidateVault(id)
		p.queue(func() { p.vaults[id] = true })
	case strings.HasPrefix(payload, "m:"):
		parts := strings.Split(payload[2:], ":")
		if len(parts) != 2 {
			p.Notify("o")
			return
		}
		v, err1 := uuid.Parse(parts[0])
		u, err2 := uuid.Parse(parts[1])
		if err1 != nil || err2 != nil {
			p.Notify("o")
			return
		}
		p.r.InvalidateMember(v, u)
		p.queue(func() { p.members[[2]uuid.UUID{v, u}] = true })
	default:
		p.Notify("o")
	}
}

// Resync is called when the notifier (re)connects: anything may have
// changed while it was away.
func (p *Propagator) Resync() {
	p.r.InvalidateAll()
	p.queue(func() { p.all = true })
}

func (p *Propagator) queue(mark func()) {
	p.mu.Lock()
	mark()
	if p.timer == nil {
		p.timer = time.AfterFunc(p.debounce, p.flush)
	}
	p.mu.Unlock()
}

func (p *Propagator) flush() {
	p.mu.Lock()
	all, vaults, members := p.all, p.vaults, p.members
	feed, sockets := p.feed, p.sockets
	p.all, p.vaults, p.members, p.timer = false, map[uuid.UUID]bool{}, map[[2]uuid.UUID]bool{}, nil
	p.mu.Unlock()
	if all {
		if sockets != nil {
			sockets.RevalidateAll()
		}
		if feed != nil {
			feed.AccessRecheckAll()
		}
		return
	}
	for v := range vaults {
		if sockets != nil {
			sockets.RevalidateVault(v)
		}
		if feed != nil {
			feed.VaultAccessChanged(v)
		}
	}
	for k := range members {
		if vaults[k[0]] {
			continue
		}
		if sockets != nil {
			sockets.RevalidateUser(k[1])
		}
		if feed != nil {
			feed.AccessChanged(k[0], k[1])
		}
	}
}

// Connected is the change listener (re)attaching: the cache turns on and
// every socket and feed is re-checked once (changes may have been missed).
func (p *Propagator) Connected() {
	p.r.SetHealthy(true)
	p.Resync()
}

// Notified handles one change notification.
func (p *Propagator) Notified(payload string) { p.Notify(payload) }

// Disconnected turns the cache off: without notifications every check
// reads the database.
func (p *Propagator) Disconnected() { p.r.SetHealthy(false) }
