package sso

// Token exchange for trusted backends (docs/SPEC-ENTERPRISE.md §9.12,
// RFC 8693, wave E9). A registered backend trades a provider access
// token audienced to this server for a short, non-sliding, never-fresh,
// route-limited session that acts as the person. Off unless the host
// operator sets LUMI_TOKEN_EXCHANGE=on (EnableExchange) and a server
// admin created an enabled exchange client.

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/auth"
	"github.com/ViniZap4/lumi-server/internal/domain"
)

// Audit actions (§9.12.10).
const (
	ActionExchangeSuccess       = "auth.exchange.success"
	ActionExchangeFailed        = "auth.exchange.failed"
	ActionExchangeThrottled     = "auth.exchange.client_throttled"
	ActionExchangeSessionsEnded = "auth.exchange.sessions_ended"
	ActionExClientCreate        = "exchange_client.create"
	ActionExClientUpdate        = "exchange_client.update"
	ActionExClientDelete        = "exchange_client.delete"
	ActionExClientEnable        = "exchange_client.enable"
	ActionExClientDisable       = "exchange_client.disable"
	ActionExClientKeyAdd        = "exchange_client.key_add"
	ActionExClientKeyRemove     = "exchange_client.key_remove"
)

// Limits (§9.12.5, §9.12.8).
const (
	MaxExchangeSessionsPerUser = 20
	exchangePerPerson          = 30
	exchangeFailThreshold      = 50
	exchangeFailWindow         = 5 * time.Minute
	exchangeThrottle           = 5 * time.Minute
	exchangeUnauthPerIP        = 20
	exchangeUnauthGlobal       = 600
	replaySlack                = 60 * time.Second
)

// ExchangeClientRow is one exchange_clients row.
type ExchangeClientRow struct {
	ID                 uuid.UUID
	Slug               string
	ProviderID         uuid.UUID
	DisplayName        string
	AllowedAZP         []string
	RequiredScope      string
	JWKS               []byte
	SessionTTLSeconds  int
	MaxTokenAgeSeconds int
	MFAAcrValues       []string
	RatePerMinute      int
	Enabled            bool
	CreatedBy          *uuid.UUID
	CreatedAt          time.Time
	UpdatedAt          time.Time
}

func (c ExchangeClientRow) rules() ExchangeClient {
	return ExchangeClient{Slug: c.Slug, AllowedAZP: c.AllowedAZP, RequiredScope: c.RequiredScope,
		SessionTTLSeconds: int64(c.SessionTTLSeconds), MaxTokenAgeSeconds: int64(c.MaxTokenAgeSeconds),
		MFAAcrValues: c.MFAAcrValues, Enabled: c.Enabled}
}

// EndedSession is a session the store deleted: its user and stored
// token hash (the feed's SessionKey).
type EndedSession struct {
	UserID uuid.UUID
	Key    string
}

// ExchangeSessionFilter selects exchange sessions; nil fields match all.
type ExchangeSessionFilter struct {
	Client, Provider, User *uuid.UUID
}

// ExchangeUse is one exchange client that used an account (§16.3).
type ExchangeUse struct {
	Slug        string    `json:"slug"`
	DisplayName string    `json:"display_name"`
	LastUsedAt  time.Time `json:"last_used_at"`
}

// ExchangeStore is the persistence of the exchange (*pg.SSOStore).
type ExchangeStore interface {
	ListExchangeClients(ctx context.Context, provider uuid.UUID) ([]ExchangeClientRow, error)
	GetExchangeClient(ctx context.Context, id uuid.UUID) (ExchangeClientRow, error)
	GetExchangeClientBySlug(ctx context.Context, slug string) (ExchangeClientRow, error)
	CountEnabledExchangeClients(ctx context.Context) (int, error)
	CreateExchangeClient(ctx context.Context, r ExchangeClientRow) (ExchangeClientRow, error)
	UpdateExchangeClient(ctx context.Context, r ExchangeClientRow) error
	DeleteExchangeClient(ctx context.Context, id uuid.UUID) ([]EndedSession, error)
	AZPInUse(ctx context.Context, provider, except uuid.UUID, azp []string) (bool, error)
	InsertReplay(ctx context.Context, keyHash []byte, kind string, client *uuid.UUID, expires time.Time) (bool, error)
	SweepReplay(ctx context.Context) (int64, error)
	FindIdentityByStableSubject(ctx context.Context, provider uuid.UUID, stable string) (IdentityRow, error)
	SetStableSubject(ctx context.Context, id uuid.UUID, stable string) error
	EndExchangeSessions(ctx context.Context, f ExchangeSessionFilter) ([]EndedSession, error)
	TrimExchangeSessions(ctx context.Context, client, user uuid.UUID, keep int) ([]EndedSession, error)
	// DeleteProviderEndingExchange deletes a provider and, in the same
	// transaction, the exchange sessions of its clients, returning them.
	DeleteProviderEndingExchange(ctx context.Context, id uuid.UUID) ([]EndedSession, error)
	ExchangeUsage(ctx context.Context, user uuid.UUID) ([]ExchangeUse, error)
}

// ExchangeListener closes live streams of ended sessions: the account
// feed (session.ended) and the note sockets (re-checked at once, so
// they close within the 5 s budget of §9.12.9).
type ExchangeListener interface {
	SessionKeyEnded(key, reason string)
	RevalidateUser(user uuid.UUID)
}

// counter is a fixed-window counter per key.
type counter struct {
	mu sync.Mutex
	m  map[string]*window
}

type window struct {
	start time.Time
	n     int
}

func (c *counter) count(key string, per time.Duration, now time.Time) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	w := c.m[key]
	if w == nil || now.Sub(w.start) >= per {
		return 0
	}
	return w.n
}

func (c *counter) add(key string, per time.Duration, now time.Time) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]*window{}
	}
	if len(c.m) > 100000 {
		for k, w := range c.m {
			if now.Sub(w.start) >= per {
				delete(c.m, k)
			}
		}
	}
	w := c.m[key]
	if w == nil || now.Sub(w.start) >= per {
		w = &window{start: now}
		c.m[key] = w
	}
	w.n++
	return w.n
}

type exchangeState struct {
	store    ExchangeStore
	listener ExchangeListener

	unauth    counter // pre-authentication failures per IP, and per recognised client
	perClient counter // exchanges per client per minute
	perPerson counter // exchanges per (client, user) per minute
	failures  counter // failures after client authentication

	mu        sync.Mutex
	throttled map[uuid.UUID]time.Time
}

// EnableExchange turns the exchange on (LUMI_TOKEN_EXCHANGE=on). Without
// it the route is never registered and no exchange column is read.
func (s *Service) EnableExchange(store ExchangeStore, l ExchangeListener) {
	s.ex = &exchangeState{store: store, listener: l, throttled: map[uuid.UUID]time.Time{}}
}

// ExchangeEnabled reports the host operator's opt-in.
func (s *Service) ExchangeEnabled() bool { return s.ex != nil }

// ExchangeLive reports whether POST /api/auth/exchange exists: the
// operator's opt-in and at least one enabled client of an enabled
// provider (§9.12.1: both keys).
func (s *Service) ExchangeLive(ctx context.Context) bool {
	if s.ex == nil {
		return false
	}
	n, err := s.ex.store.CountEnabledExchangeClients(ctx)
	return err == nil && n > 0
}

// SweepExchangeReplay deletes expired replay rows (every 5 minutes).
func (s *Service) SweepExchangeReplay(ctx context.Context) {
	if s.ex == nil {
		return
	}
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	for {
		if _, err := s.ex.store.SweepReplay(ctx); err != nil && ctx.Err() == nil {
			s.opts.Logger.Warn().Err(err).Msg("sso: sweep exchange replay")
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// ExchangeError is an RFC 6749 §5.2 refusal; Reason is sent only after
// the client authenticated, Audit always stays server-side.
type ExchangeError struct {
	Status     int
	Code       string
	Reason     string
	Audit      string
	RetryAfter int
}

func (e *ExchangeError) Error() string { return "exchange: " + e.Code }

// ExchangeInput is one POST /api/auth/exchange.
type ExchangeInput struct {
	Form ExchangeForm
	IP   string
}

// ExchangeOutput is the issued session.
type ExchangeOutput struct {
	Token     string
	ExpiresIn int64
	UserID    uuid.UUID
	Username  string
}

func replayHash(parts ...string) []byte {
	h := sha256.New()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return h.Sum(nil)
}

// endExchange ends exchange sessions and closes their live streams.
func (s *Service) endExchange(ctx context.Context, f ExchangeSessionFilter, cause string, payload map[string]any) int {
	if s.ex == nil {
		return 0
	}
	ended, err := s.ex.store.EndExchangeSessions(ctx, f)
	if err != nil {
		s.opts.Logger.Warn().Err(err).Msg("sso: end exchange sessions")
		return 0
	}
	s.closeEnded(ended)
	if len(ended) > 0 {
		if payload == nil {
			payload = map[string]any{}
		}
		payload["count"], payload["cause"] = len(ended), cause
		s.record(ctx, nil, ActionExchangeSessionsEnded, payload, "")
	}
	return len(ended)
}

func (s *Service) closeEnded(ended []EndedSession) {
	if s.ex == nil || s.ex.listener == nil {
		return
	}
	users := map[uuid.UUID]bool{}
	for _, e := range ended {
		s.ex.listener.SessionKeyEnded(e.Key, "revoked")
		users[e.UserID] = true
	}
	for u := range users {
		s.ex.listener.RevalidateUser(u)
	}
}

// Exchange runs §9.12.3 steps 1 to 15 (the feature gate is the
// handler's).
func (s *Service) Exchange(ctx context.Context, in ExchangeInput) (ExchangeOutput, *ExchangeError) {
	ex := s.ex
	now := s.now().UTC()
	unix := now.Unix()
	ipKey := "ip:" + in.IP
	if in.IP != "" && ex.unauth.count(ipKey, time.Minute, now) >= exchangeUnauthPerIP {
		return ExchangeOutput{}, &ExchangeError{Status: http.StatusTooManyRequests, Code: "rate_limited", RetryAfter: 60, Audit: "rate_limited"}
	}
	// The 600/min budget of failed client authentications is kept per
	// enabled client and fed only by assertions whose signature verified
	// with one of its keys: garbage naming a client (its id is no
	// secret) counts per IP only and cannot lock that backend out (T36).
	clientKey := ""
	preAuth := func(status int, code, sent, audit string) (ExchangeOutput, *ExchangeError) {
		if in.IP != "" {
			ex.unauth.add(ipKey, time.Minute, now)
		}
		if clientKey != "" {
			ex.unauth.add(clientKey, time.Minute, now)
		}
		s.record(ctx, nil, ActionExchangeFailed, map[string]any{"reason": audit, "ip": in.IP}, in.IP)
		return ExchangeOutput{}, &ExchangeError{Status: status, Code: code, Reason: sent, Audit: audit}
	}

	// 1. Body shape.
	if res := CheckExchangeForm(in.Form, s.opts.PublicBaseURL); res != "" {
		code, reason, _ := strings.Cut(res, "/")
		return preAuth(http.StatusBadRequest, code, reason, nz(reason, code))
	}

	// 2. Client authentication.
	invalidClient := func(audit string) (ExchangeOutput, *ExchangeError) {
		return preAuth(http.StatusUnauthorized, "invalid_client", "", audit)
	}
	cl, err := ex.store.GetExchangeClientBySlug(ctx, in.Form.ClientID)
	if err != nil || !cl.Enabled {
		return invalidClient("unknown_client")
	}
	p, err := s.store.GetProvider(ctx, cl.ProviderID)
	if err != nil || p.Kind != "oidc" || s.view(p).Status != "ok" {
		return invalidClient("provider_unusable")
	}
	if len(in.Form.ClientAssertion) > MaxClientAssertion {
		return invalidClient("assertion_too_long")
	}
	at, err := parseExchangeJWS(in.Form.ClientAssertion)
	if err != nil {
		return invalidClient("assertion_malformed")
	}
	a := Assertion{Alg: at.Alg, Claims: at.Claims}
	if keys, err := parseJWKS(cl.JWKS); err == nil && at.Kid != "" {
		if k, ok := keys[at.Kid]; ok && keyFits(k, at.Alg) {
			a.KeyFound = true
			a.SigValid = verifySig(at.jws, k)
		}
	}
	if a.SigValid {
		clientKey = "client:" + cl.ID.String()
		if ex.unauth.count(clientKey, time.Minute, now) >= exchangeUnauthGlobal {
			return ExchangeOutput{}, &ExchangeError{Status: http.StatusTooManyRequests, Code: "rate_limited", RetryAfter: 60, Audit: "client_auth_rate"}
		}
	}
	if reason := AssertionReason(a, cl.Slug, s.opts.PublicBaseURL, unix); reason != "" {
		return invalidClient(reason)
	}
	aexp, _ := num(a.Claims["exp"])
	fresh, err := ex.store.InsertReplay(ctx, replayHash(cl.ID.String(), AssertionReplayKey(a.Claims)), "assertion", &cl.ID,
		time.Unix(int64(aexp), 0).Add(replaySlack))
	if err != nil {
		return ExchangeOutput{}, &ExchangeError{Status: http.StatusServiceUnavailable, Code: "temporarily_unavailable", Audit: "store"}
	}
	if !fresh {
		return invalidClient("assertion_replayed")
	}

	// The client is authenticated: from here reasons are sent.
	audit := map[string]any{"client": cl.Slug, "provider": p.Slug}
	ex.mu.Lock()
	until := ex.throttled[cl.ID]
	ex.mu.Unlock()
	if now.Before(until) {
		return ExchangeOutput{}, &ExchangeError{Status: http.StatusTooManyRequests, Code: "rate_limited", RetryAfter: int(until.Sub(now).Seconds()) + 1, Audit: "client_throttled"}
	}
	rate := cl.RatePerMinute
	if rate <= 0 {
		rate = DefaultExchangeRate
	}
	if ex.perClient.add(cl.ID.String(), time.Minute, now) > rate {
		return ExchangeOutput{}, &ExchangeError{Status: http.StatusTooManyRequests, Code: "rate_limited", RetryAfter: 60, Audit: "client_rate"}
	}
	grant := func(reason string) (ExchangeOutput, *ExchangeError) {
		if ex.failures.add(cl.ID.String(), exchangeFailWindow, now) == exchangeFailThreshold {
			ex.mu.Lock()
			ex.throttled[cl.ID] = now.Add(exchangeThrottle)
			ex.mu.Unlock()
			s.record(ctx, nil, ActionExchangeThrottled, map[string]any{"client": cl.Slug}, in.IP)
		}
		audit["reason"], audit["ip"] = reason, in.IP
		s.record(ctx, nil, ActionExchangeFailed, audit, in.IP)
		return ExchangeOutput{}, &ExchangeError{Status: http.StatusBadRequest, Code: "invalid_grant", Reason: reason, Audit: reason}
	}

	// 3–11. The subject token.
	tok := SubjectToken{Raw: in.Form.SubjectToken, Key: "unknown"}
	var st exJWS
	if len(in.Form.SubjectToken) > MaxSubjectToken {
		tok.Malformed = true
	} else if st, err = parseExchangeJWS(in.Form.SubjectToken); err != nil {
		tok.Malformed = true
	} else {
		tok.Alg, tok.Typ, tok.Kid, tok.Claims = st.Alg, st.Typ, st.Kid, st.Claims
	}
	pr := p.exchangeRules()
	if !tok.Malformed && (tok.Alg == "RS256" || tok.Alg == "ES256") && tok.Kid != "" && typOK(tok.Typ) {
		d, err := s.oidc.discover(ctx, p)
		if err != nil {
			s.opts.Logger.Warn().Str("provider", p.Slug).Err(err).Msg("sso: exchange discovery failed")
			return ExchangeOutput{}, &ExchangeError{Status: http.StatusServiceUnavailable, Code: "temporarily_unavailable", Audit: "provider_unavailable"}
		}
		ks, _, err := s.oidc.keys(ctx, p, d, false)
		if err == nil {
			k, ok := ks[tok.Kid]
			if !ok || !keyFits(k, tok.Alg) {
				// An unknown kid refreshes at most once per minute per
				// provider (§9.12.8, T36).
				ks, _, err = s.oidc.keys(ctx, p, d, true)
				if err == nil {
					k, ok = ks[tok.Kid]
				}
				if ok && keyFits(k, tok.Alg) {
					tok.Key = "after_refresh"
				}
			} else {
				tok.Key = "known"
			}
			if tok.Key != "unknown" {
				tok.SignatureValid = verifySig(st.jws, k)
			}
		}
	}
	if reason := SubjectTokenReason(pr, cl.rules(), tok, unix); reason != "ok" {
		return grant(reason)
	}

	// 12. Replay: each subject token is exchangeable once.
	exp, _ := num(tok.Claims["exp"])
	fresh, err = ex.store.InsertReplay(ctx, replayHash(SubjectReplayKey(tok)), "subject", &cl.ID, time.Unix(int64(exp), 0).Add(replaySlack))
	if err != nil {
		return ExchangeOutput{}, &ExchangeError{Status: http.StatusServiceUnavailable, Code: "temporarily_unavailable", Audit: "store"}
	}
	if !fresh {
		return grant("replayed")
	}

	// 13. Resolve the person: never email, never JIT, never a link.
	var row IdentityRow
	if pr.StableMode() == StableSubjectEntraID {
		row, err = ex.store.FindIdentityByStableSubject(ctx, p.ID, EntraStableSubject(tok.Claims))
	} else {
		row, err = s.store.FindIdentity(ctx, str(tok.Claims["iss"]), str(tok.Claims["sub"]))
	}
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		return ExchangeOutput{}, &ExchangeError{Status: http.StatusServiceUnavailable, Code: "temporarily_unavailable", Audit: "store"}
	}
	if err != nil || row.ProviderID != p.ID || row.ConfirmedAt == nil {
		return grant("not_linked")
	}
	u, err := s.store.UserInfo(ctx, row.UserID)
	if err != nil || u.Disabled {
		return grant("not_linked")
	}
	if u.ServerAdmin {
		return grant("subject_not_allowed")
	}
	audit["user"], audit["subject"] = u.ID.String(), last4(nz(row.StableSubject, row.Subject))
	if ex.perPerson.add(cl.ID.String()+"/"+u.ID.String(), time.Minute, now) > exchangePerPerson {
		return ExchangeOutput{}, &ExchangeError{Status: http.StatusTooManyRequests, Code: "rate_limited", RetryAfter: 60, Audit: "person_rate"}
	}

	// 14. MFA (§9.12.6): a lumi factor or a requiring policy needs
	// proven IdP MFA; an enrolment-only session is never issued.
	mfaMode := "none"
	if IdPMFAProven(pr, cl.rules(), tok.Claims) {
		mfaMode = "idp"
	} else {
		challenged, enrol, err := s.auth.SSOMFAState(ctx, u.ID)
		if err != nil {
			return ExchangeOutput{}, &ExchangeError{Status: http.StatusServiceUnavailable, Code: "temporarily_unavailable", Audit: "mfa_state"}
		}
		if challenged || enrol {
			return grant("mfa_required")
		}
	}

	// 15. Issue: non-sliding, never fresh, capped by the token.
	expAt, ok := ExchangeExpiry(unix, cl.rules().TTL(), int64(exp), int64(s.SSOSessionTTL(ctx)/time.Second))
	if !ok {
		return grant("expired")
	}
	rootExp := time.Unix(expAt, 0).UTC()
	cid := cl.ID
	sess, err := s.auth.IssueSessionWithLineage(ctx, u.ID, domain.ClientExchange, auth.Lineage{
		AuthMethod: "exchange:" + cl.Slug, RootExpiresAt: &rootExp, ExchangeClientID: &cid, ExchangeKid: at.Kid,
	})
	if errors.Is(err, domain.ErrExchangeRevoked) {
		// The client was disabled, the key removed or the provider
		// disabled while this request was in flight (§9.12.9): the
		// insert re-checks all three under a row lock.
		audit["reason"], audit["ip"] = "client_revoked", in.IP
		s.record(ctx, nil, ActionExchangeFailed, audit, in.IP)
		return ExchangeOutput{}, &ExchangeError{Status: http.StatusUnauthorized, Code: "invalid_client", Audit: "client_revoked"}
	}
	if err != nil {
		return ExchangeOutput{}, &ExchangeError{Status: http.StatusServiceUnavailable, Code: "temporarily_unavailable", Audit: "issue"}
	}
	if ended, err := ex.store.TrimExchangeSessions(ctx, cl.ID, u.ID, MaxExchangeSessionsPerUser); err == nil {
		s.closeEnded(ended)
	}
	audit["mfa"], audit["expires_at"] = mfaMode, rootExp.Format(time.RFC3339)
	delete(audit, "user")
	uid := u.ID
	s.record(ctx, &uid, ActionExchangeSuccess, audit, in.IP)
	return ExchangeOutput{Token: sess.Token, ExpiresIn: expAt - unix, UserID: u.ID, Username: u.Username}, nil
}

func typOK(t string) bool {
	switch t {
	case "", "JWT", "at+jwt", "application/at+jwt":
		return true
	}
	return false
}

// exJWS is a parsed compact JWS with its typ header.
type exJWS struct {
	jws
	Typ string
}

func parseExchangeJWS(raw string) (exJWS, error) {
	t, err := parseJWS(raw)
	if err != nil {
		return exJWS{}, err
	}
	parts := strings.SplitN(raw, ".", 2)
	hb, _ := b64(parts[0])
	var hdr struct {
		Typ string `json:"typ"`
	}
	if err := json.Unmarshal(hb, &hdr); err != nil {
		return exJWS{}, errMalformed
	}
	return exJWS{jws: t, Typ: hdr.Typ}, nil
}

// ---- stable subject at interactive SSO login (§9.12.4) ---------------------------

// checkStableSubject records or checks the stable subject of a
// confirmed identity after an interactive login of p. A mismatch fails
// the login and ends that user's exchange sessions of p's clients. It
// runs only while the exchange is on.
func (s *Service) checkStableSubject(ctx context.Context, p ProviderRow, row IdentityRow, id identity) *Error {
	if s.ex == nil || p.Kind != "oidc" || p.exchangeRules().StableMode() != StableSubjectEntraID {
		return nil
	}
	st := EntraStableSubject(map[string]any{"tid": id.TID, "oid": id.OID})
	if st == "" {
		return nil // stays NULL: the exchange answers not_linked
	}
	if row.StableSubject != "" {
		if row.StableSubject != st {
			pid, uid := p.ID, row.UserID
			s.endExchange(ctx, ExchangeSessionFilter{Provider: &pid, User: &uid}, "stable_subject_mismatch", map[string]any{"provider": p.Slug})
			return &Error{Status: http.StatusForbidden, Code: "sso_not_provisioned", Reason: "stable_subject_mismatch"}
		}
		return nil
	}
	if err := s.ex.store.SetStableSubject(ctx, row.ID, st); err != nil {
		if errors.Is(err, domain.ErrConflict) {
			return &Error{Status: http.StatusConflict, Code: "identity_in_use", Reason: "identity_in_use"}
		}
		s.opts.Logger.Warn().Err(err).Msg("sso: record stable subject")
	}
	return nil
}

// endIdentityExchange ends the user's exchange sessions of the clients
// of the provider an identity belongs to (unlink, §9.12.9).
func (s *Service) endIdentityExchange(ctx context.Context, user uuid.UUID, provider uuid.UUID) {
	if s.ex == nil {
		return
	}
	s.endExchange(ctx, ExchangeSessionFilter{Provider: &provider, User: &user}, "identity_unlinked", nil)
}

// ExchangeUsageOf lists the exchange clients that used the account
// (data-subject export, §16.3); nil while the exchange is off.
func (s *Service) ExchangeUsageOf(ctx context.Context, user uuid.UUID) ([]ExchangeUse, error) {
	if s.ex == nil {
		return nil, nil
	}
	return s.ex.store.ExchangeUsage(ctx, user)
}
