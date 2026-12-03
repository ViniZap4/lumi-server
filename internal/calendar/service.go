// Package calendar is the dates layer's server side (docs/SPEC-DATES.md,
// umbrella repo): book settings (timezone, daily notes), `lpc_` calendar
// tokens and the read-only ICS feed built from the agenda index.
package calendar

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/audit"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/notes"
	"github.com/ViniZap4/lumi-server/internal/specops/ops"
)

// Store persists tokens and book settings (pg.CalendarStore).
type Store interface {
	CreateCalendarToken(ctx context.Context, t domain.CalendarToken, max int) error
	CalendarTokenByHash(ctx context.Context, hash string) (domain.CalendarToken, error)
	ListCalendarTokens(ctx context.Context, userID uuid.UUID) ([]domain.CalendarToken, error)
	RevokeCalendarToken(ctx context.Context, userID, id uuid.UUID, now time.Time) error
	TouchCalendarToken(ctx context.Context, id uuid.UUID, now time.Time) error
	BookSettings(ctx context.Context, vaultID uuid.UUID) (domain.BookSettings, error)
	SetBookSettings(ctx context.Context, vaultID uuid.UUID, b domain.BookSettings) error
}

// Resolver gives a user's role in a book.
type Resolver interface {
	RoleForUser(ctx context.Context, vaultID, userID uuid.UUID) (domain.Role, error)
}

// AgendaSource is the agenda index (notes.Service).
type AgendaSource interface {
	Agenda(ctx context.Context, vaultID uuid.UUID, q ops.AgendaQuery, today string) ([]notes.AgendaEntry, bool, error)
}

// SettingsFeed announces a settings change on the account feed.
type SettingsFeed interface {
	VaultUpdated(vaultID uuid.UUID, fields ...string)
}

// Feed window (SPEC-DATES §6.2): 90 days back, 365 ahead.
const (
	feedPast   = 90
	feedFuture = 365
	// timedDuration is a timed item's length (tasks and cards have no end).
	timedDuration = time.Hour
	// defaultRemindTime is a date-only reminder's time (obsidian-reminder).
	defaultRemindTime = "09:00"
)

// Service is the calendar layer.
type Service struct {
	store    Store
	resolver Resolver
	agenda   AgendaSource
	audit    audit.Recorder
	feed     SettingsFeed
	// webBase is the web app's public URL (LUMI_PUBLIC_BASE_URL) for the
	// events' deep links; "" omits URL.
	webBase string
	now     func() time.Time
}

// NewService builds the service.
func NewService(store Store, resolver Resolver, agenda AgendaSource, rec audit.Recorder, feed SettingsFeed, webBase string) *Service {
	return &Service{store: store, resolver: resolver, agenda: agenda, audit: rec, feed: feed,
		webBase: strings.TrimRight(webBase, "/"), now: time.Now}
}

// SetClock replaces the clock (tests).
func (s *Service) SetClock(now func() time.Time) { s.now = now }

func (s *Service) record(ctx context.Context, userID uuid.UUID, vaultID *uuid.UUID, action string, payload map[string]any) {
	if s.audit == nil {
		return
	}
	body, _ := json.Marshal(payload)
	uid := userID
	_ = s.audit.Record(ctx, domain.AuditEntry{UserID: &uid, VaultID: vaultID, Action: action, Payload: body, CreatedAt: s.now()})
}

func canRead(r domain.Role) bool { return r.Capabilities.Has(domain.CapNoteRead) }

// ---- book settings -------------------------------------------------------------

// Settings is GET /api/vaults/:vault/settings.
func (s *Service) Settings(ctx context.Context, vaultID uuid.UUID) (SettingsView, error) {
	b, err := s.store.BookSettings(ctx, vaultID)
	if err != nil {
		return SettingsView{}, err
	}
	return viewOf(b), nil
}

// BookSettings serves notes.BookSettingsSource.
func (s *Service) BookSettings(ctx context.Context, vaultID uuid.UUID) (domain.BookSettings, error) {
	return s.store.BookSettings(ctx, vaultID)
}

// SettingsView is the settings with defaults applied.
type SettingsView struct {
	Timezone  string                   `json:"timezone"`
	Daily     domain.DailySettings     `json:"daily"`
	Templates domain.TemplatesSettings `json:"templates"`
	Rules     []domain.FolderRule      `json:"rules"`
	// TaskStatuses is the effective registry (the defaults when the book
	// never chose one); TaskStatusesCustom tells them apart.
	TaskStatuses       []domain.TaskStatus `json:"task_statuses"`
	TaskStatusesCustom bool                `json:"task_statuses_custom"`
}

func viewOf(b domain.BookSettings) SettingsView {
	rules := b.Rules
	if rules == nil {
		rules = []domain.FolderRule{}
	}
	v := SettingsView{Timezone: b.Zone(), Daily: b.EffectiveDaily(),
		Templates: domain.TemplatesSettings{Folder: b.TemplatesFolder()}, Rules: rules,
		TaskStatuses: b.TaskStatuses, TaskStatusesCustom: len(b.TaskStatuses) > 0}
	if len(b.TaskStatuses) == 0 {
		for _, t := range ops.DefaultTaskStatuses {
			v.TaskStatuses = append(v.TaskStatuses, domain.TaskStatus{Symbol: t.Symbol, Name: t.Name, Type: t.Type, Next: t.Next, Icon: t.Icon, Tone: t.Tone})
		}
	}
	return v
}

// SettingsPatch is PATCH /api/vaults/:vault/settings (absent = keep).
// `rules` replaces the whole list (SPEC-TEMPLATES §3).
type SettingsPatch struct {
	Timezone  *string                   `json:"timezone"`
	Daily     *domain.DailySettings     `json:"daily"`
	Templates *domain.TemplatesSettings `json:"templates"`
	Rules     *[]domain.FolderRule      `json:"rules"`
	// TaskStatuses replaces the registry; [] restores the defaults (null or
	// absent keeps it).
	TaskStatuses *[]domain.TaskStatus `json:"task_statuses"`
}

// normalizeTemplates validates templates.folder and rules with the shared
// spec code (paths inside the book, at most 50 rules, kinds, one promote
// target) and returns them normalised.
func normalizeTemplates(folder string, rules []domain.FolderRule) (string, []domain.FolderRule, error) {
	in := make([]ops.FolderRule, len(rules))
	for i, r := range rules {
		in[i] = ops.FolderRule(r)
	}
	f, out, err := ops.NormalizeTemplateSettings(folder, in)
	if err != nil {
		return "", nil, fmt.Errorf("%w: %s", domain.ErrValidation, err.Error())
	}
	res := make([]domain.FolderRule, len(out))
	for i, r := range out {
		res[i] = domain.FolderRule(r)
	}
	return f, res, nil
}

// validTaskStatuses checks a registry with the planners' rule
// (ops.ValidateTaskStatuses: 1–64 entries, unique one-character symbols,
// a TODO space and a DONE x, next naming an entry, short icon/tone tokens).
func validTaskStatuses(ts []domain.TaskStatus) error {
	list := make([]ops.TaskStatus, len(ts))
	for i, t := range ts {
		list[i] = ops.TaskStatus{Symbol: t.Symbol, Name: strings.TrimSpace(t.Name), Type: t.Type, Next: t.Next, Icon: t.Icon, Tone: t.Tone}
	}
	if msg := ops.ValidateTaskStatuses(list); msg != "" {
		return fmt.Errorf("%w: task_statuses: %s", domain.ErrValidation, msg)
	}
	return nil
}

func validFolder(p string) bool {
	p = strings.Trim(p, "/")
	if p == "" {
		return true
	}
	if len(p) > 256 || strings.ContainsAny(p, "\\\x00") {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." || strings.HasPrefix(seg, ".") {
			return false
		}
	}
	return true
}

// UpdateSettings validates and writes a patch.
func (s *Service) UpdateSettings(ctx context.Context, userID, vaultID uuid.UUID, p SettingsPatch) (SettingsView, error) {
	b, err := s.store.BookSettings(ctx, vaultID)
	if err != nil {
		return SettingsView{}, err
	}
	if p.Timezone != nil {
		tz := strings.TrimSpace(*p.Timezone)
		if tz != "" && !domain.ValidTimezone(tz) {
			return SettingsView{}, fmt.Errorf("%w: unknown timezone", domain.ErrValidation)
		}
		b.Timezone = tz
	}
	if p.Daily != nil {
		d := *p.Daily
		d.Folder = strings.Trim(strings.TrimSpace(d.Folder), "/")
		d.Format = strings.TrimSpace(d.Format)
		d.Template = strings.TrimSpace(d.Template)
		if !validFolder(d.Folder) {
			return SettingsView{}, fmt.Errorf("%w: invalid daily folder", domain.ErrValidation)
		}
		if d.Format == "" {
			d.Format = domain.DefaultDaily.Format
		}
		if len(d.Format) > 64 || ops.FormatDaily("2026-12-31", d.Format) == ops.FormatDaily("2026-01-01", d.Format) ||
			!validFolder(ops.FormatDaily("2026-12-31", d.Format)) {
			return SettingsView{}, fmt.Errorf("%w: the daily format must contain a date (YYYY, MM, DD)", domain.ErrValidation)
		}
		if p, ok := ops.DailyDate(ops.DailyPath("2026-03-09", ops.DailyConfig{Folder: d.Folder, Format: d.Format}), ops.DailyConfig{Folder: d.Folder, Format: d.Format}); !ok || p != "2026-03-09" {
			return SettingsView{}, fmt.Errorf("%w: the daily format must contain the year, month and day", domain.ErrValidation)
		}
		if d.Template != "" && !validFolder(d.Template) {
			return SettingsView{}, fmt.Errorf("%w: invalid template path", domain.ErrValidation)
		}
		b.Daily = &d
	}
	if p.Templates != nil || p.Rules != nil {
		folder := ""
		if b.Templates != nil {
			folder = b.Templates.Folder
		}
		if p.Templates != nil {
			folder = p.Templates.Folder
		}
		rules := b.Rules
		if p.Rules != nil {
			rules = *p.Rules
		}
		f, rs, err := normalizeTemplates(folder, rules)
		if err != nil {
			return SettingsView{}, err
		}
		b.Templates = nil
		if f != "" {
			b.Templates = &domain.TemplatesSettings{Folder: f}
		}
		b.Rules = rs
		if len(rs) == 0 {
			b.Rules = nil
		}
	}
	if p.TaskStatuses != nil {
		ts := *p.TaskStatuses
		if len(ts) == 0 {
			b.TaskStatuses = nil
		} else {
			if err := validTaskStatuses(ts); err != nil {
				return SettingsView{}, err
			}
			clean := make([]domain.TaskStatus, len(ts))
			for i, t := range ts {
				t.Name = strings.TrimSpace(t.Name)
				clean[i] = t
			}
			b.TaskStatuses = clean
		}
	}
	if err := s.store.SetBookSettings(ctx, vaultID, b); err != nil {
		return SettingsView{}, err
	}
	vid := vaultID
	s.record(ctx, userID, &vid, domain.ActionBookSettingsSet, map[string]any{"timezone": p.Timezone != nil, "daily": p.Daily != nil,
		"templates": p.Templates != nil, "rules": p.Rules != nil, "task_statuses": p.TaskStatuses != nil})
	if s.feed != nil {
		s.feed.VaultUpdated(vaultID, "settings")
	}
	return viewOf(b), nil
}

// ---- tokens --------------------------------------------------------------------

// TokenView is a token as listed (never the secret).
type TokenView struct {
	ID         uuid.UUID   `json:"id"`
	Name       string      `json:"name"`
	Prefix     string      `json:"prefix"`
	Books      []uuid.UUID `json:"books"`
	CreatedAt  time.Time   `json:"created_at"`
	LastUsedAt *time.Time  `json:"last_used_at,omitempty"`
	RevokedAt  *time.Time  `json:"revoked_at,omitempty"`
}

// ViewOf renders a token.
func ViewOf(t domain.CalendarToken) TokenView {
	return TokenView{ID: t.ID, Name: t.Name, Prefix: t.Prefix, Books: t.Books, CreatedAt: t.CreatedAt, LastUsedAt: t.LastUsedAt, RevokedAt: t.RevokedAt}
}

// HashToken is the stored form of a secret.
func HashToken(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// FeedPath is the feed's path for a secret (clients prefix their server URL).
func FeedPath(secret string) string { return "/api/calendars/" + secret + ".ics" }

// Create mints a token for the user over the chosen books (each must be
// readable by the user now). Returns the secret once.
func (s *Service) Create(ctx context.Context, userID uuid.UUID, name string, books []uuid.UUID) (string, domain.CalendarToken, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "lumi"
	}
	if utf8.RuneCountInString(name) > 80 {
		return "", domain.CalendarToken{}, fmt.Errorf("%w: name is at most 80 characters", domain.ErrValidation)
	}
	if len(books) == 0 || len(books) > domain.CalendarBooksPerToken {
		return "", domain.CalendarToken{}, fmt.Errorf("%w: choose 1 to %d books", domain.ErrValidation, domain.CalendarBooksPerToken)
	}
	seen := map[uuid.UUID]bool{}
	var scope []uuid.UUID
	for _, b := range books {
		if seen[b] {
			continue
		}
		seen[b] = true
		r, err := s.resolver.RoleForUser(ctx, b, userID)
		if err != nil || !canRead(r) {
			return "", domain.CalendarToken{}, fmt.Errorf("%w: book %s", domain.ErrNotFound, b)
		}
		scope = append(scope, b)
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", domain.CalendarToken{}, err
	}
	secret := domain.CalendarTokenPrefix + base64.RawURLEncoding.EncodeToString(raw[:])
	t := domain.CalendarToken{ID: uuid.New(), UserID: userID, TokenHash: HashToken(secret),
		Prefix: secret[:len(domain.CalendarTokenPrefix)+6], Name: name, Books: scope, CreatedAt: s.now().UTC()}
	if err := s.store.CreateCalendarToken(ctx, t, domain.CalendarTokensPerUser); err != nil {
		return "", domain.CalendarToken{}, err
	}
	s.record(ctx, userID, nil, domain.ActionCalendarTokenCreate, map[string]any{"token_id": t.ID, "books": t.Books})
	return secret, t, nil
}

// List returns the user's tokens.
func (s *Service) List(ctx context.Context, userID uuid.UUID) ([]domain.CalendarToken, error) {
	return s.store.ListCalendarTokens(ctx, userID)
}

// Revoke revokes one of the user's tokens.
func (s *Service) Revoke(ctx context.Context, userID, id uuid.UUID) error {
	if err := s.store.RevokeCalendarToken(ctx, userID, id, s.now().UTC()); err != nil {
		return err
	}
	s.record(ctx, userID, nil, domain.ActionCalendarTokenRevoke, map[string]any{"token_id": id})
	return nil
}

// ---- feed ----------------------------------------------------------------------

// ValidSecret checks the shape of a secret before any lookup.
func ValidSecret(secret string) bool {
	if !strings.HasPrefix(secret, domain.CalendarTokenPrefix) || len(secret) != len(domain.CalendarTokenPrefix)+43 {
		return false
	}
	_, err := base64.RawURLEncoding.DecodeString(secret[len(domain.CalendarTokenPrefix):])
	return err == nil
}

// Resolve returns the live token for a secret (revoked or unknown →
// domain.ErrNotFound).
func (s *Service) Resolve(ctx context.Context, secret string) (domain.CalendarToken, error) {
	if !ValidSecret(secret) {
		return domain.CalendarToken{}, domain.ErrNotFound
	}
	t, err := s.store.CalendarTokenByHash(ctx, HashToken(secret))
	if err != nil || t.RevokedAt != nil {
		return domain.CalendarToken{}, domain.ErrNotFound
	}
	return t, nil
}

// Feed renders the ICS for a resolved token: every book of its scope the
// owner can still read, dated items in [today-90, today+365].
func (s *Service) Feed(ctx context.Context, t domain.CalendarToken) ([]byte, error) {
	now := s.now()
	_ = s.store.TouchCalendarToken(ctx, t.ID, now.UTC())
	cal := Calendar{Name: t.Name, Stamp: now.UTC()}
	books := append([]uuid.UUID(nil), t.Books...)
	sort.Slice(books, func(i, j int) bool { return books[i].String() < books[j].String() })
	for _, vid := range books {
		r, err := s.resolver.RoleForUser(ctx, vid, t.UserID)
		if err != nil || !canRead(r) {
			continue // left the book, lost read, or the book is gone
		}
		settings, err := s.store.BookSettings(ctx, vid)
		if err != nil {
			continue
		}
		loc := settings.Location()
		if cal.Timezone == "" {
			cal.Timezone = settings.Zone()
		}
		today := now.In(loc)
		q := ops.AgendaQuery{
			From:    today.AddDate(0, 0, -feedPast).Format("2006-01-02"),
			To:      today.AddDate(0, 0, feedFuture).Format("2006-01-02"),
			Include: []string{"tasks", "cards", "canvas", "notes"},
			Done:    true,
			Overdue: new(bool),
			Limit:   2000,
		}
		items, _, err := s.agenda.Agenda(ctx, vid, q, today.Format("2006-01-02"))
		if err != nil {
			return nil, err
		}
		cal.Events = append(cal.Events, s.events(vid, items, loc)...)
	}
	return cal.Bytes(), nil
}

func parseDay(s string) (time.Time, bool) {
	if len(s) < 10 {
		return time.Time{}, false
	}
	t, err := time.Parse("2006-01-02", s[:10])
	return t, err == nil
}

func atLocal(day time.Time, hm string, loc *time.Location) (time.Time, bool) {
	t, err := time.Parse("15:04", hm)
	if err != nil {
		return time.Time{}, false
	}
	return time.Date(day.Year(), day.Month(), day.Day(), t.Hour(), t.Minute(), 0, 0, loc), true
}

// events maps agenda items to VEVENTs (SPEC-DATES §6.3).
func (s *Service) events(vid uuid.UUID, items []notes.AgendaEntry, loc *time.Location) []Event {
	var out []Event
	occ := map[string]int{}
	for _, it := range items {
		day, ok := parseDay(it.Date)
		if !ok {
			continue
		}
		key := vid.String() + "|" + it.NoteID + "|" + it.Kind + "|" + it.Title
		n := occ[key]
		occ[key] = n + 1
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%d", key, n)))
		ev := Event{UID: hex.EncodeToString(sum[:12]) + "@lumi", Summary: it.Title}
		if ev.Summary == "" {
			ev.Summary = "(sem título)"
		}
		if it.Done {
			ev.Summary = "✓ " + ev.Summary
		}
		if s.webBase != "" && it.NoteID != "" {
			ev.URL = s.webBase + "/#/b/" + vid.String() + "/n/" + it.NoteID
		}
		// spans: start (or date) … due (or end)
		startS, endS := it.Start, it.Due
		if startS == "" {
			startS = it.AgendaItem.Date
		}
		if it.End != "" {
			endS = it.End
		}
		st, okS := parseDay(startS)
		en, okE := parseDay(endS)
		switch {
		case okS && okE && en.After(st) && it.Time == "":
			ev.AllDay, ev.Start, ev.End = true, st, en.AddDate(0, 0, 1)
		case it.Time != "":
			t0, ok := atLocal(day, it.Time, loc)
			if !ok {
				ev.AllDay, ev.Start, ev.End = true, day, day.AddDate(0, 0, 1)
				break
			}
			ev.Start, ev.End = t0.UTC(), t0.Add(timedDuration).UTC()
		default:
			ev.AllDay, ev.Start, ev.End = true, day, day.AddDate(0, 0, 1)
		}
		if !it.Done && it.Recurrence != "" {
			if r, ok := ops.ParseRecurrence(it.Recurrence); ok {
				ev.RRule = r.RRule()
			}
		}
		if it.Remind != "" && !it.Done {
			if rd, ok := parseDay(it.Remind); ok {
				hm := defaultRemindTime
				if len(it.Remind) == 16 {
					hm = it.Remind[11:]
				}
				if a, ok := atLocal(rd, hm, loc); ok {
					au := a.UTC()
					ev.Alarm = &au
				}
			}
		}
		out = append(out, ev)
	}
	return out
}
