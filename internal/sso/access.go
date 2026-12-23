package sso

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// Who gets an account through single sign-on (docs/SPEC-ENTERPRISE.md
// §10.7): the domain rules of a provider, and the requests of people who
// signed in and got no account.

// Audit actions of the decisions on a request.
const (
	ActionRequestApprove = "sso.request.approve"
	ActionRequestLink    = "sso.request.link"
	ActionRequestBlock   = "sso.request.block"
	ActionRequestUnblock = "sso.request.unblock"
	ActionRequestDelete  = "sso.request.delete"
)

const (
	// MaxPendingRequests is the queue of one provider.
	MaxPendingRequests = 500
	// PendingRequestTTL counts from the last try or decision.
	PendingRequestTTL = 30 * 24 * time.Hour
	// BlockedRequestTTL is when a blocked request forgets who the person
	// is; the block itself stays.
	BlockedRequestTTL = 365 * 24 * time.Hour
	// RequestLinkTTL is how long a link waits for its user (§7.4).
	RequestLinkTTL = 7 * 24 * time.Hour

	maxGroupsPerRule   = 20
	requestSweepPeriod = time.Hour
	maxRequestEmail    = 320
	maxRequestName     = 80
)

// States of a request as the admin API shows them. A request is linking
// while the user it was linked to has not confirmed.
const (
	RequestPending = "pending"
	RequestLinking = "linking"
	RequestBlocked = "blocked"
)

// Refusals of a decision.
var (
	ErrRequestNotPending = fail(http.StatusConflict, "request_not_pending")
	ErrProviderDisabled  = fail(http.StatusConflict, "provider_disabled")
	ErrIdentityInUse     = fail(http.StatusConflict, "identity_in_use")
	ErrUsernameTaken     = fail(http.StatusConflict, "username_taken")
	ErrServerAdminTarget = fail(http.StatusConflict, "server_admin_links_itself")
	ErrUserHasIdentity   = fail(http.StatusConflict, "user_has_identity")
	ErrUserDisabled      = fail(http.StatusConflict, "user_disabled")
	ErrUnknownUser       = fail(http.StatusUnprocessableEntity, "unknown_user")
	// ErrProviderChanged refuses an account decided by settings that are
	// no longer in force; signing in again decides anew.
	ErrProviderChanged = &Error{Status: http.StatusConflict, Code: "sso_provider_unavailable", Reason: "provider_changed"}
	// ErrRequestBlocked refuses an account to a blocked identity; the
	// person sees the ordinary refusal.
	ErrRequestBlocked = &Error{Status: http.StatusForbidden, Code: "sso_not_provisioned", Reason: "request_blocked"}
)

// ---- rules ---------------------------------------------------------------------

// DomainRule is one rule of a provider; Domain is in ASCII form.
type DomainRule struct {
	ID       uuid.UUID   `json:"id"`
	Domain   string      `json:"domain"`
	Action   string      `json:"action"` // create | ask | block
	GroupIDs []uuid.UUID `json:"group_ids"`
}

// RulesView is Provider.rules in the admin API.
type RulesView struct {
	Unmatched string       `json:"unmatched"`
	Items     []DomainRule `json:"items"`
}

// RulesInput replaces the rules of a provider.
type RulesInput struct {
	Unmatched string             `json:"unmatched"`
	Items     *[]DomainRuleInput `json:"items"`
}

// DomainRuleInput is one rule as sent; an id of this provider is kept.
type DomainRuleInput struct {
	ID       *uuid.UUID  `json:"id"`
	Domain   string      `json:"domain"`
	Action   string      `json:"action"`
	GroupIDs []uuid.UUID `json:"group_ids"`
}

// icon is the brand of the sign-in button.
func (p ProviderRow) icon() string {
	switch {
	case p.Kind == "github":
		return "github"
	case p.Config.Vendor == "entra":
		return "microsoft"
	case p.Config.Vendor == "google":
		return "google"
	}
	return "generic"
}

func (p ProviderRow) rulesView() RulesView {
	v := RulesView{Unmatched: nz(p.RulesUnmatched, "ask"), Items: []DomainRule{}}
	for _, r := range p.Rules {
		if r.GroupIDs == nil {
			r.GroupIDs = []uuid.UUID{}
		}
		v.Items = append(v.Items, r)
	}
	return v
}

// ruleSet is the rules as the reference reads them.
func (p ProviderRow) ruleSet() Rules {
	rs := Rules{Unmatched: p.RulesUnmatched}
	for _, r := range p.Rules {
		x := Rule{Domain: r.Domain, Action: r.Action}
		for _, g := range r.GroupIDs {
			x.Groups = append(x.Groups, g.String())
		}
		rs.Items = append(rs.Items, x)
	}
	return rs
}

// setRules replaces p's rules with the ones sent, checked (nil keeps
// them). The refusal codes are ValidateRules's.
func (p *ProviderRow) setRules(in *RulesInput) error {
	if in == nil {
		return nil
	}
	if in.Items == nil {
		return bad("rules.items")
	}
	refuse := func(code, detail string) error {
		return &Error{Status: http.StatusUnprocessableEntity, Code: code, Reason: detail}
	}
	if len(*in.Items) > MaxRules {
		return refuse("too_many_rules", "rules.items")
	}
	known := map[uuid.UUID]bool{}
	for _, r := range p.Rules {
		known[r.ID] = true
	}
	next := ProviderRow{RulesUnmatched: nz(in.Unmatched, "ask")}
	if code := ValidateRules(next.ruleSet()); code != "" {
		return refuse(code, "rules.unmatched")
	}
	domains := map[string]bool{}
	for i, r := range *in.Items {
		at := func(field string) string { return fmt.Sprintf("rules.items[%d].%s", i, field) }
		row := DomainRule{ID: uuid.New(), Domain: asciiDomain(strings.TrimSpace(r.Domain)), Action: r.Action, GroupIDs: uniqueIDs(r.GroupIDs)}
		if r.ID != nil && known[*r.ID] {
			row.ID = *r.ID
			delete(known, row.ID)
		}
		switch code := ValidateRules(ProviderRow{Rules: []DomainRule{row}}.ruleSet()); code {
		case "":
		case "rule_action_invalid":
			return refuse(code, at("action"))
		case "rule_groups_need_create":
			return refuse(code, at("group_ids"))
		default:
			return refuse(code, at("domain"))
		}
		if domains[row.Domain] {
			return refuse("rule_domain_duplicate", at("domain"))
		}
		if len(row.GroupIDs) > maxGroupsPerRule {
			return bad(at("group_ids"))
		}
		domains[row.Domain] = true
		next.Rules = append(next.Rules, row)
	}
	p.RulesUnmatched, p.Rules = next.RulesUnmatched, next.Rules
	return nil
}

func uniqueIDs(ids []uuid.UUID) []uuid.UUID {
	out, seen := []uuid.UUID{}, map[uuid.UUID]bool{}
	for _, id := range ids {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

// auditRules adds to an idp.* entry what changed about who gets in.
func auditRules(entry map[string]any, old, now ProviderRow) {
	if old.AccessRequests != now.AccessRequests {
		entry["access_requests"] = now.AccessRequests
	}
	if old.RulesUnmatched != now.RulesUnmatched {
		entry["rules_unmatched"] = now.RulesUnmatched
	}
	lines := func(p ProviderRow) []string {
		var out []string
		for _, r := range p.Rules {
			out = append(out, fmt.Sprintf("%s:%s %v", r.Domain, r.Action, r.GroupIDs))
		}
		return out
	}
	a, b := lines(old), lines(now)
	diff := func(from, to []string) []string {
		out := []string{}
		for _, x := range from {
			if !contains(to, x) {
				out = append(out, x)
			}
		}
		return out
	}
	if strings.Join(a, "\n") != strings.Join(b, "\n") {
		entry["rules"], entry["rules_added"], entry["rules_removed"] = len(b), diff(b, a), diff(a, b)
	}
}

// ---- requests ------------------------------------------------------------------

// AccessRequest is one sso_access_requests row.
type AccessRequest struct {
	ID                uuid.UUID
	ProviderID        uuid.UUID
	Issuer            string
	Subject           string
	StableSubject     string
	Email             string
	EmailVerified     bool
	Domain            string // proven (PersonDomain), "" for none
	Name              string
	SuggestedUsername string
	Attempts          int
	FirstSeenAt       time.Time
	LastSeenAt        time.Time
	State             string // pending | linking | blocked
	// Read by ListRequests only.
	Link       *RequestLink
	Candidates []UserRef
}

// UserRef names an account.
type UserRef struct {
	ID          uuid.UUID `json:"id"`
	Username    string    `json:"username"`
	DisplayName string    `json:"display_name"`
}

// UserName is the account a decision made or named.
type UserName struct {
	ID       uuid.UUID `json:"id"`
	Username string    `json:"username"`
}

// RequestLink is a link waiting for its user.
type RequestLink struct {
	User      UserName  `json:"user"`
	ExpiresAt time.Time `json:"expires_at"`
}

// RequestFilter selects a page of requests, newest try first.
type RequestFilter struct {
	State      string
	ProviderID *uuid.UUID
	Query      string
	Before     *time.Time // with BeforeID: the last row of the page before
	BeforeID   uuid.UUID
	Limit      int
}

// RequestOutcome is what became of a try.
type RequestOutcome int

const (
	RequestRecorded RequestOutcome = iota
	RequestIsBlocked
	RequestQueueFull
)

// RequestDecision is a decision about request ID. Audit builds its entry
// from the row as it was; the entry commits with the decision.
type RequestDecision struct {
	ID    uuid.UUID
	Actor *uuid.UUID
	// StableSubject records the request's stable subject on the identity.
	StableSubject bool
	Audit         func(r AccessRequest, user *UserInfo) domain.AuditEntry
}

// RequestStore is the persistence of access requests. Every write that
// touches an identity or its request is serialised per identity.
type RequestStore interface {
	// RecordRequest inserts or updates the request of an identity nobody
	// has; at most maxPending wait per provider.
	RecordRequest(ctx context.Context, r AccessRequest, maxPending int) (RequestOutcome, error)
	GetRequest(ctx context.Context, id uuid.UUID) (AccessRequest, error)
	// ListRequests also answers whether more follow and how many are
	// pending whatever the filter.
	ListRequests(ctx context.Context, f RequestFilter) (rows []AccessRequest, more bool, pending int, err error)
	// TakenUsernames is the subset of names that exist.
	TakenUsernames(ctx context.Context, names []string) ([]string, error)
	// ApproveRequest creates u with the identity linked and confirmed.
	ApproveRequest(ctx context.Context, d RequestDecision, u NewUser) (UserInfo, error)
	// LinkRequest links the identity to user, unconfirmed, and ends the
	// user's sessions.
	LinkRequest(ctx context.Context, d RequestDecision, user uuid.UUID) (RequestLink, error)
	// SetRequestBlocked blocks or unblocks; blocking drops a link that
	// waits for its user.
	SetRequestBlocked(ctx context.Context, d RequestDecision, blocked bool) error
	DeleteRequest(ctx context.Context, d RequestDecision) error
	// ExpireRequestLinks drops links older than RequestLinkTTL; their
	// requests are pending again.
	ExpireRequestLinks(ctx context.Context) error
	// SweepRequests applies the retention.
	SweepRequests(ctx context.Context) error
}

// requestAccess records that an identity nobody has asked to come in. The
// answer never says whether an account with that email exists.
func (s *Service) requestAccess(ctx context.Context, p ProviderRow, id identity, verified, proven string, refuse func(code, reason string) (string, error)) (string, error) {
	r := AccessRequest{ProviderID: p.ID, Issuer: id.Issuer, Subject: id.Subject, Domain: proven, Name: PersonName(cleanText(id.Name, maxRequestName))}
	email := id.Email
	if email == "" && proven != "" {
		email = str(id.Claims["preferred_username"]) // Entra: where the domain came from
	}
	r.Email = cleanText(email, maxRequestEmail)
	r.EmailVerified = verified != "" && r.Email == verified
	if p.Kind == "oidc" && p.exchangeRules().StableMode() == StableSubjectEntraID {
		r.StableSubject = EntraStableSubject(map[string]any{"tid": id.TID, "oid": id.OID})
	}
	r.SuggestedUsername, _ = DeriveUsername(Claims{UsernameClaim: id.UsernameClaim, Email: id.Email, Name: id.Name}, nil)
	out, err := s.store.RecordRequest(ctx, r, MaxPendingRequests)
	if err != nil {
		return "", err
	}
	switch out {
	case RequestIsBlocked:
		return refuse("sso_not_provisioned", "request_blocked")
	case RequestQueueFull:
		return refuse("sso_not_provisioned", "requests_full")
	}
	return refuse("sso_request_pending", "access_request")
}

// cleanText is a text of the identity provider as it is stored and shown:
// valid UTF-8, no control, format (bidi, zero width) or line-separator
// characters, at most limit characters.
func cleanText(s string, limit int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > limit {
		s = strings.TrimSpace(string(r[:limit]))
	}
	return s
}

// SweepAccessRequests expires links and applies the retention, at start
// and then hourly, until ctx ends. It does not depend on LUMI_AUDIT_PRUNE.
func (s *Service) SweepAccessRequests(ctx context.Context) {
	t := time.NewTicker(requestSweepPeriod)
	defer t.Stop()
	for {
		err := s.store.ExpireRequestLinks(ctx)
		if err == nil {
			err = s.store.SweepRequests(ctx)
		}
		if err != nil && ctx.Err() == nil {
			s.opts.Logger.Warn().Err(err).Msg("sso: sweep access requests")
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// ---- admin ---------------------------------------------------------------------

// RequestView is a request as the admin API shows it.
type RequestView struct {
	ID                uuid.UUID       `json:"id"`
	Provider          RequestProvider `json:"provider"`
	Email             string          `json:"email"`
	EmailVerified     bool            `json:"email_verified"`
	Domain            string          `json:"domain"`
	Name              string          `json:"name"`
	SuggestedUsername string          `json:"suggested_username"`
	SubjectHint       string          `json:"subject_hint"`
	Attempts          int             `json:"attempts"`
	FirstSeenAt       time.Time       `json:"first_seen_at"`
	LastSeenAt        time.Time       `json:"last_seen_at"`
	State             string          `json:"state"`
	Link              *RequestLink    `json:"link"`
	Candidates        []UserRef       `json:"candidates"`
}

// RequestProvider names the provider of a request.
type RequestProvider struct {
	ID          uuid.UUID `json:"id"`
	Slug        string    `json:"slug"`
	DisplayName string    `json:"display_name"`
	Icon        string    `json:"icon"`
}

// RequestPage is one page of requests.
type RequestPage struct {
	Items        []RequestView
	More         bool
	PendingTotal int
}

// ListAccessRequests is GET /admin/v1/sso/requests.
func (s *Service) ListAccessRequests(ctx context.Context, f RequestFilter) (RequestPage, error) {
	if err := s.store.ExpireRequestLinks(ctx); err != nil {
		return RequestPage{}, err
	}
	rows, more, pending, err := s.store.ListRequests(ctx, f)
	if err != nil {
		return RequestPage{}, err
	}
	out := RequestPage{Items: []RequestView{}, More: more, PendingTotal: pending}
	if len(rows) == 0 {
		return out, nil
	}
	ps, err := s.store.ListProviders(ctx)
	if err != nil {
		return RequestPage{}, err
	}
	provs := map[uuid.UUID]RequestProvider{}
	for _, p := range ps {
		provs[p.ID] = RequestProvider{ID: p.ID, Slug: p.Slug, DisplayName: p.DisplayName, Icon: p.icon()}
	}
	names, err := s.suggest(ctx, rows)
	if err != nil {
		return RequestPage{}, err
	}
	for i, r := range rows {
		v := RequestView{ID: r.ID, Provider: provs[r.ProviderID], Email: r.Email, EmailVerified: r.EmailVerified, Domain: r.Domain,
			Name: PersonName(r.Name), SuggestedUsername: names[i], SubjectHint: last4(r.Subject), Attempts: r.Attempts,
			FirstSeenAt: r.FirstSeenAt, LastSeenAt: r.LastSeenAt, State: r.State, Link: r.Link, Candidates: r.Candidates}
		if v.Candidates == nil {
			v.Candidates = []UserRef{}
		}
		out.Items = append(out.Items, v)
	}
	return out, nil
}

// PersonName is a provider's `name` as others may see it: some providers send
// the address there, and then only its local part is shown.
func PersonName(name string) string {
	name = strings.TrimSpace(name)
	if local := localName(name); local != strings.ToLower(name) {
		return strings.TrimSpace(local)
	}
	return name
}

// usernameClaims is what a request's username is derived from. An earlier
// server stored a suggestion made of the whole address: then the address is
// read again.
func (r AccessRequest) usernameClaims() Claims {
	if strings.Contains(r.Email, "@") && r.SuggestedUsername == NormalizeUsername(r.Email) {
		return Claims{Email: r.Email, Name: r.Name}
	}
	return Claims{UsernameClaim: r.SuggestedUsername}
}

// suggest is the username each request would get now, "" when none is
// free. At most two queries: the bases, then the suffixes of the ones
// taken.
func (s *Service) suggest(ctx context.Context, rows []AccessRequest) ([]string, error) {
	out := make([]string, len(rows))
	for i, r := range rows {
		if r.SuggestedUsername != "" { // "": forgotten (BlockedRequestTTL)
			out[i], _ = DeriveUsername(r.usernameClaims(), nil)
		}
	}
	taken, err := s.store.TakenUsernames(ctx, out)
	if err != nil || len(taken) == 0 {
		return out, err
	}
	var ask []string
	for _, base := range taken {
		tried := []string{base}
		for {
			u, code := DeriveUsername(Claims{UsernameClaim: base}, tried)
			if code != "" {
				break
			}
			tried = append(tried, u)
		}
		ask = append(ask, tried...)
	}
	if taken, err = s.store.TakenUsernames(ctx, ask); err != nil {
		return nil, err
	}
	for i, u := range out {
		if u != "" {
			out[i], _ = DeriveUsername(Claims{UsernameClaim: u}, taken)
		}
	}
	return out, nil
}

// decide loads request id and its provider and prepares a's decision.
func (s *Service) decide(ctx context.Context, a Actor, id uuid.UUID, action string, extra map[string]any) (AccessRequest, ProviderRow, RequestDecision, error) {
	r, err := s.store.GetRequest(ctx, id)
	if err != nil {
		return AccessRequest{}, ProviderRow{}, RequestDecision{}, err
	}
	p, err := s.store.GetProvider(ctx, r.ProviderID)
	if err != nil {
		return AccessRequest{}, ProviderRow{}, RequestDecision{}, err
	}
	return r, p, RequestDecision{ID: id, Actor: a.UserID, StableSubject: s.ex != nil,
		Audit: func(r AccessRequest, u *UserInfo) domain.AuditEntry {
			entry := map[string]any{"request": id.String(), "provider": p.Slug, "subject": last4(r.Subject), "admin_token": a.AdminTokenID.String()}
			if u != nil {
				entry["user"], entry["username"] = u.ID.String(), u.Username
			}
			for k, v := range extra {
				entry[k] = v
			}
			return auditEntry(a.UserID, action, entry, a.IP)
		}}, nil
}

// ApproveAccessRequest creates the account of a pending request (§10.3),
// never a server admin. username "" derives one. Joining groups needs a
// person, as adding a group member does (§15.1).
func (s *Service) ApproveAccessRequest(ctx context.Context, a Actor, id uuid.UUID, username string, groups []uuid.UUID) (UserName, error) {
	groups = uniqueIDs(groups)
	if len(groups) > 0 && (!a.IsSession || a.UserID == nil) {
		return UserName{}, domain.ErrSessionRequired
	}
	if len(groups) > maxGroupsPerRule {
		return UserName{}, bad("group_ids")
	}
	r, p, d, err := s.decide(ctx, a, id, ActionRequestApprove, map[string]any{"groups": groups})
	if err != nil {
		return UserName{}, err
	}
	username = strings.TrimSpace(username)
	switch {
	case username == "": // derived below
	case len(username) < 2 || NormalizeUsername(username) != username:
		return UserName{}, bad("username")
	case contains(Reserved, username):
		return UserName{}, fail(http.StatusConflict, "username_reserved")
	}
	pw, err := randomToken(32)
	if err != nil {
		return UserName{}, err
	}
	hash, err := s.auth.HashPassword(pw)
	if err != nil {
		return UserName{}, err
	}
	var u UserInfo
	create := func(username string) (err error) {
		u, err = s.store.ApproveRequest(ctx, d, NewUser{Username: username, PasswordHash: hash, OrgRole: p.Config.DefaultOrgRole, Groups: groups})
		return err
	}
	if username == "" {
		err = s.withFreeUsername(ctx, r.usernameClaims(), create)
	} else {
		err = create(username)
	}
	if err != nil {
		return UserName{}, err
	}
	return UserName{ID: u.ID, Username: u.Username}, nil
}

// LinkAccessRequest links the identity of a pending request to an active
// user who is not a server admin. Like a pre-link (§7.4) it signs nobody
// in until that user confirms it, and it ends the user's sessions.
func (s *Service) LinkAccessRequest(ctx context.Context, a Actor, id, user uuid.UUID) (RequestLink, error) {
	if !a.IsSession || a.UserID == nil {
		return RequestLink{}, domain.ErrSessionRequired
	}
	if user == uuid.Nil {
		return RequestLink{}, bad("user_id")
	}
	_, p, d, err := s.decide(ctx, a, id, ActionRequestLink, nil)
	if err != nil {
		return RequestLink{}, err
	}
	l, err := s.store.LinkRequest(ctx, d, user)
	if err != nil {
		return RequestLink{}, err
	}
	if n, ok := s.listener.(noticer); ok {
		n.UserNotice([]uuid.UUID{user}, "identity_prelink", map[string]any{"provider": p.Slug})
	}
	if s.listener != nil {
		s.listener.UserSessionsEnded(user, "revoked")
	}
	return l, nil
}

// BlockAccessRequest blocks (or unblocks) the identity of a request.
func (s *Service) BlockAccessRequest(ctx context.Context, a Actor, id uuid.UUID, blocked bool) error {
	action := ActionRequestUnblock
	if blocked {
		action = ActionRequestBlock
	}
	_, _, d, err := s.decide(ctx, a, id, action, nil)
	if err != nil {
		return err
	}
	return s.store.SetRequestBlocked(ctx, d, blocked)
}

// DeleteAccessRequest forgets a request; a new try records it again.
func (s *Service) DeleteAccessRequest(ctx context.Context, a Actor, id uuid.UUID) error {
	_, _, d, err := s.decide(ctx, a, id, ActionRequestDelete, nil)
	if err != nil {
		return err
	}
	return s.store.DeleteRequest(ctx, d)
}
