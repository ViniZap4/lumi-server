package favicons

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/rs/zerolog"
)

// Upstream limits. Cache hits (positive or negative) are free; only a
// request that has to go upstream spends from the user's budget.
const (
	PerUserFetchesPerMinute = 120
	MaxConcurrentFetches    = 16
	// fetchBudget bounds the whole lookup (favicon.ico, homepage, up to
	// three linked icons), each request having its own 3 s timeout.
	fetchBudget = 10 * time.Second
)

// ErrRateLimited is returned when a user exceeded the upstream budget.
var ErrRateLimited = errors.New("favicons: rate limited")

// ErrNotFound: no icon for the host (or the host may not be fetched).
var ErrNotFound = errors.New("favicons: not found")

// Service answers favicon lookups from the disk cache, fetching at
// most once per host at a time.
type Service struct {
	fetcher *Fetcher
	cache   *diskCache
	limiter *limiter
	sem     chan struct{}
	log     zerolog.Logger
	now     func() time.Time

	mu       sync.Mutex
	inflight map[string]*call
}

type call struct {
	done chan struct{}
	e    entry
}

// NewService builds the service with its cache under dir.
func NewService(dir string, log zerolog.Logger) (*Service, error) {
	return newService(dir, NewFetcher(), log)
}

func newService(dir string, f *Fetcher, log zerolog.Logger) (*Service, error) {
	c, err := newDiskCache(dir)
	if err != nil {
		return nil, err
	}
	return &Service{
		fetcher:  f,
		cache:    c,
		limiter:  newLimiter(PerUserFetchesPerMinute, time.Minute),
		sem:      make(chan struct{}, MaxConcurrentFetches),
		log:      log,
		now:      time.Now,
		inflight: map[string]*call{},
	}, nil
}

// Get returns host's icon. host must already be normalized
// (NormalizeHost). Errors: ErrNotFound, ErrRateLimited (with the wait).
func (s *Service) Get(ctx context.Context, user uuid.UUID, host string) (Icon, time.Duration, error) {
	if e, ok := s.cache.get(host, s.now()); ok {
		return iconOf(e)
	}
	s.mu.Lock()
	if c, ok := s.inflight[host]; ok {
		s.mu.Unlock()
		select {
		case <-c.done:
			return iconOf(c.e)
		case <-ctx.Done():
			return Icon{}, 0, ctx.Err()
		}
	}
	if ok, wait := s.limiter.allow(user.String(), s.now()); !ok {
		s.mu.Unlock()
		return Icon{}, wait, ErrRateLimited
	}
	c := &call{done: make(chan struct{})}
	s.inflight[host] = c
	s.mu.Unlock()

	// Detached from the caller: a client that goes away must not leave
	// a cancelled fetch cached as "no icon" for everyone.
	go s.fill(host, c)
	select {
	case <-c.done:
		return iconOf(c.e)
	case <-ctx.Done():
		return Icon{}, 0, ctx.Err()
	}
}

func (s *Service) fill(host string, c *call) {
	defer func() {
		s.mu.Lock()
		delete(s.inflight, host)
		s.mu.Unlock()
		close(c.done)
	}()
	s.sem <- struct{}{}
	defer func() { <-s.sem }()
	ctx, cancel := context.WithTimeout(context.Background(), fetchBudget)
	defer cancel()
	start := s.now()
	ic, err := s.fetcher.Fetch(ctx, host)
	now := s.now()
	if err != nil {
		c.e = entry{Expires: now.Add(NegativeTTL)}
		// Host only: never the URL, path or query that was tried.
		s.log.Debug().Str("host", host).Dur("took", now.Sub(start)).Msg("favicons: no icon")
	} else {
		c.e = entry{Type: ic.Type, Data: ic.Data, Expires: now.Add(PositiveTTL)}
		s.log.Debug().Str("host", host).Str("type", ic.Type).Int("bytes", len(ic.Data)).Dur("took", now.Sub(start)).Msg("favicons: fetched")
	}
	if err := s.cache.put(host, c.e); err != nil {
		s.log.Warn().Err(err).Str("host", host).Msg("favicons: cache write failed")
	}
}

func iconOf(e entry) (Icon, time.Duration, error) {
	if e.Type == "" {
		return Icon{}, 0, ErrNotFound
	}
	return Icon{Type: e.Type, Data: e.Data}, 0, nil
}

// Prune removes expired cache files.
func (s *Service) Prune() int { return s.cache.prune(s.now()) }

// RunJanitor prunes the cache every interval until ctx ends.
func (s *Service) RunJanitor(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.Prune()
		}
	}
}

// limiter is a fixed-window counter per key.
type limiter struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	m      map[string]*bucket
}

type bucket struct {
	start time.Time
	n     int
}

func newLimiter(limit int, window time.Duration) *limiter {
	return &limiter{limit: limit, window: window, m: map[string]*bucket{}}
}

func (l *limiter) allow(key string, now time.Time) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.m) > 10_000 {
		for k, b := range l.m {
			if now.Sub(b.start) >= l.window {
				delete(l.m, k)
			}
		}
	}
	if l.limit < 1 {
		return false, l.window
	}
	b := l.m[key]
	if b == nil || now.Sub(b.start) >= l.window {
		l.m[key] = &bucket{start: now, n: 1}
		return true, 0
	}
	if b.n >= l.limit {
		return false, b.start.Add(l.window).Sub(now)
	}
	b.n++
	return true, 0
}
