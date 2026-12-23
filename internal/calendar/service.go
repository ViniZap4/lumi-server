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
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/audit"
	"github.com/ViniZap4/lumi-server/internal/capguard"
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

	// usage answers the projects v2 questions a settings change asks of the
	// issue index (registry ids in use, v1 projects left); nil = no check.
	usage ProjectsUsage
	// overview creates the overview note when the overview is enabled.
	overview OverviewEnsurer
	// setMu serialises book settings writes in this process (the settings
	// patch and the executor's issues.seq raise are read-modify-write).
	setMu sync.Mutex
}

// ProjectsUsage is what the calendar settings ask of the issue index
// (notes.Service): the raw values issues use for one registry field, and
// how many v1 projects the book still has.
type ProjectsUsage interface {
	IssueFieldValues(ctx context.Context, vaultID uuid.UUID, field string) ([]string, error)
	V1ProjectCount(ctx context.Context, vaultID uuid.UUID) (int, error)
}

// SetProjectsUsage wires the issue index checks of the registries and of
// the model switch.
func (s *Service) SetProjectsUsage(u ProjectsUsage) { s.usage = u }

// RaiseIssueSeq raises issues.seq to n when it is lower (the executor
// calls it under the book's key lock; the mark never goes down).
func (s *Service) RaiseIssueSeq(ctx context.Context, vaultID uuid.UUID, n int) error {
	s.setMu.Lock()
	defer s.setMu.Unlock()
	b, err := s.store.BookSettings(ctx, vaultID)
	if err != nil {
		return err
	}
	if b.Issues != nil && b.Issues.Seq >= n {
		return nil
	}
	iss := domain.IssuesSettings{}
	if b.Issues != nil {
		iss = *b.Issues
	}
	iss.Seq = n
	b.Issues = &iss
	return s.store.SetBookSettings(ctx, vaultID, b)
}

// SetProjectsModel sets projects.model (the migration's finish and its
// revert); other projects settings are kept.
func (s *Service) SetProjectsModel(ctx context.Context, vaultID uuid.UUID, model int) error {
	s.setMu.Lock()
	defer s.setMu.Unlock()
	b, err := s.store.BookSettings(ctx, vaultID)
	if err != nil {
		return err
	}
	p := domain.ProjectsSettings{}
	if b.Projects != nil {
		p = *b.Projects
	}
	p.Model = model
	if model != 2 {
		p.Model = 0
	}
	b.Projects = &p
	if err := s.store.SetBookSettings(ctx, vaultID, b); err != nil {
		return err
	}
	if s.feed != nil {
		s.feed.VaultUpdated(vaultID, "settings")
	}
	return nil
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
	// Projects v2 (SPEC-PROJECTS-V2 §4, §9) with the defaults applied;
	// issues.seq is reported, never patched.
	Projects            ProjectsView          `json:"projects"`
	Issues              domain.IssuesSettings `json:"issues"`
	IssueStatuses       []domain.IssueStatus  `json:"issue_statuses"`
	IssueStatusesCustom bool                  `json:"issue_statuses_custom"`
	IssueTypes          []domain.IssueType    `json:"issue_types"`
	IssueTypesCustom    bool                  `json:"issue_types_custom"`
	// Comments is comments.* with the default heading (SPEC-QUADRO-VIVO §10.1).
	Comments domain.CommentsSettings `json:"comments"`
	// Explorer is explorer.* (folder styles, SPEC-CORES-TIPOS §7).
	Explorer ExplorerView `json:"explorer"`
	// Properties is the property schema (SPEC-PROPRIEDADES §2.3; {} when none).
	Properties map[string]domain.PropertySpec `json:"properties"`
}

// ProjectsView is projects.* with the defaults applied.
type ProjectsView struct {
	Model    int                   `json:"model"`
	Overview bool                  `json:"overview"`
	Folders  domain.ProjectFolders `json:"folders"`
}

func effectiveFolders(f *domain.ProjectFolders) domain.ProjectFolders {
	out := domain.ProjectFolders{Projects: "Projetos", Issues: "Issues", Cycles: "Ciclos", Releases: "Releases"}
	if f == nil {
		return out
	}
	pick := func(v string, dst *string) {
		if v = strings.Trim(strings.TrimSpace(v), "/"); v != "" {
			*dst = v
		}
	}
	pick(f.Projects, &out.Projects)
	pick(f.Issues, &out.Issues)
	pick(f.Cycles, &out.Cycles)
	pick(f.Releases, &out.Releases)
	return out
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
	v.Projects = ProjectsView{Model: b.ProjectsModel(), Folders: effectiveFolders(nil)}
	if b.Projects != nil {
		v.Projects.Overview = b.Projects.Overview
		v.Projects.Folders = effectiveFolders(b.Projects.Folders)
	}
	v.Issues = domain.IssuesSettings{Prefix: "ISS"}
	if b.Issues != nil {
		v.Issues.Seq = b.Issues.Seq
		if b.Issues.Prefix != "" {
			v.Issues.Prefix = b.Issues.Prefix
		}
	}
	// Quadro vivo (SPEC-QUADRO-VIVO §2.1, §5.2, §8.1) with defaults applied
	trail := b.TrailOn()
	v.Issues.FlowPolicy, v.Issues.Follow, v.Issues.Trail = b.FlowPolicy(), b.EffectiveFollow(), &trail
	v.Comments = domain.CommentsSettings{Heading: b.CommentsHeading()}
	v.Explorer = explorerView(b)
	v.Properties = propertiesView(b)
	v.IssueStatuses, v.IssueStatusesCustom = b.IssueStatuses, len(b.IssueStatuses) > 0
	if !v.IssueStatusesCustom {
		for _, st := range ops.DefaultIssueStatuses() {
			v.IssueStatuses = append(v.IssueStatuses, domain.IssueStatus(st))
		}
	}
	v.IssueTypes, v.IssueTypesCustom = b.IssueTypes, len(b.IssueTypes) > 0
	if !v.IssueTypesCustom {
		for _, ty := range ops.DefaultIssueTypes() {
			v.IssueTypes = append(v.IssueTypes, domain.IssueType(ty))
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
	// Projects v2 (vault.manage, never an agent: SPEC-PROJECTS-V2 §7). The
	// registries replace the list; [] restores the defaults. Dropping an id
	// that issues still use answers 409 {in_use} unless Force.
	Projects      *ProjectsPatch        `json:"projects"`
	Issues        *IssuesPatch          `json:"issues"`
	IssueStatuses *[]domain.IssueStatus `json:"issue_statuses"`
	IssueTypes    *[]domain.IssueType   `json:"issue_types"`
	Force         bool                  `json:"force"`
	// Comments is comments.* (SPEC-QUADRO-VIVO §10.1).
	Comments *CommentsPatch `json:"comments"`
	// Explorer is explorer.* (folder styles, SPEC-CORES-TIPOS §7).
	Explorer *ExplorerPatch `json:"explorer"`
	// Properties replaces the property schema (SPEC-PROPRIEDADES §2.3); {}
	// clears it, null or absent keeps it. Entries stay raw so wrong types
	// and unknown fields are refused by the validator.
	Properties *map[string]any `json:"properties"`
}

// CommentsPatch is comments.* in a patch ("" heading = the default).
type CommentsPatch struct {
	Heading *string `json:"heading"`
}

// ProjectsPatch is projects.* in a patch (absent = keep).
type ProjectsPatch struct {
	Model    *int                   `json:"model"`
	Overview *bool                  `json:"overview"`
	Folders  *domain.ProjectFolders `json:"folders"`
}

// IssuesPatch is issues.* in a patch. Seq is accepted only to refuse it:
// the mark belongs to the server.
type IssuesPatch struct {
	Prefix *string `json:"prefix"`
	Seq    *int    `json:"seq"`
	// Quadro vivo (SPEC-QUADRO-VIVO §2.1, §5.2, §8.1): flow_policy
	// ("" = free), trail, and follow (an object merged key by key over the
	// current rule, `false` = off, null = back to the default).
	FlowPolicy *string         `json:"flow_policy"`
	Trail      *bool           `json:"trail"`
	Follow     json.RawMessage `json:"follow"`
}

// InUseError is a registry change refused because issues still use a
// removed id (409 {in_use: {<id>: count}}).
type InUseError struct {
	Field string
	InUse map[string]int
}

func (e *InUseError) Error() string { return "registry id in use: " + e.Field }

var reIssuePrefix = regexp.MustCompile(`^[A-Z][A-Z0-9]{0,9}$`)

// projectFolder validates one folders.* value (inside the book, no hidden
// segments, at most 3 levels; "" = the default).
func projectFolder(v string) (string, bool) {
	v = strings.Trim(strings.TrimSpace(v), "/")
	if v == "" {
		return "", true
	}
	if !validFolder(v) || strings.Count(v, "/") > 2 {
		return "", false
	}
	return v, true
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
	v, ensure, err := s.updateSettings(ctx, userID, vaultID, p)
	if err != nil {
		return v, err
	}
	if ensure && s.overview != nil {
		// after the settings lock: the executor raises issues.seq under it.
		// The settings are written; a failed overview note is retried by the
		// next save, never a failed save.
		if oerr := s.overview.EnsureOverview(ctx, vaultID, userID); oerr != nil {
			vid := vaultID
			s.record(ctx, userID, &vid, domain.ActionBookSettingsSet, map[string]any{"overview_note": false, "error": oerr.Error()})
		}
	}
	return v, nil
}

// OverviewEnsurer creates the overview project note (`Projetos/Visão
// geral.md`, `scope: all`) when a model-2 book enables the overview and has
// none (LUMI-101). notes.Service implements it.
type OverviewEnsurer interface {
	EnsureOverview(ctx context.Context, vaultID, userID uuid.UUID) error
}

// SetOverviewEnsurer wires the overview note creation.
func (s *Service) SetOverviewEnsurer(o OverviewEnsurer) { s.overview = o }

func (s *Service) updateSettings(ctx context.Context, userID, vaultID uuid.UUID, p SettingsPatch) (SettingsView, bool, error) {
	s.setMu.Lock()
	defer s.setMu.Unlock()
	b, err := s.store.BookSettings(ctx, vaultID)
	if err != nil {
		return SettingsView{}, false, err
	}
	if p.Timezone != nil {
		tz := strings.TrimSpace(*p.Timezone)
		if tz != "" && !domain.ValidTimezone(tz) {
			return SettingsView{}, false, fmt.Errorf("%w: unknown timezone", domain.ErrValidation)
		}
		b.Timezone = tz
	}
	if p.Daily != nil {
		d := *p.Daily
		d.Folder = strings.Trim(strings.TrimSpace(d.Folder), "/")
		d.Format = strings.TrimSpace(d.Format)
		d.Template = strings.TrimSpace(d.Template)
		if !validFolder(d.Folder) {
			return SettingsView{}, false, fmt.Errorf("%w: invalid daily folder", domain.ErrValidation)
		}
		if d.Format == "" {
			d.Format = domain.DefaultDaily.Format
		}
		if len(d.Format) > 64 || ops.FormatDaily("2026-12-31", d.Format) == ops.FormatDaily("2026-01-01", d.Format) ||
			!validFolder(ops.FormatDaily("2026-12-31", d.Format)) {
			return SettingsView{}, false, fmt.Errorf("%w: the daily format must contain a date (YYYY, MM, DD)", domain.ErrValidation)
		}
		if p, ok := ops.DailyDate(ops.DailyPath("2026-03-09", ops.DailyConfig{Folder: d.Folder, Format: d.Format}), ops.DailyConfig{Folder: d.Folder, Format: d.Format}); !ok || p != "2026-03-09" {
			return SettingsView{}, false, fmt.Errorf("%w: the daily format must contain the year, month and day", domain.ErrValidation)
		}
		if d.Template != "" && !validFolder(d.Template) {
			return SettingsView{}, false, fmt.Errorf("%w: invalid template path", domain.ErrValidation)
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
			return SettingsView{}, false, err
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
				return SettingsView{}, false, err
			}
			clean := make([]domain.TaskStatus, len(ts))
			for i, t := range ts {
				t.Name = strings.TrimSpace(t.Name)
				clean[i] = t
			}
			b.TaskStatuses = clean
		}
	}
	if err := s.patchProjects(ctx, vaultID, &b, p); err != nil {
		return SettingsView{}, false, err
	}
	if err := patchQuadro(&b, p); err != nil {
		return SettingsView{}, false, err
	}
	if err := patchExplorer(&b, p); err != nil {
		return SettingsView{}, false, err
	}
	if err := patchProperties(&b, p); err != nil {
		return SettingsView{}, false, err
	}
	if err := s.store.SetBookSettings(ctx, vaultID, b); err != nil {
		return SettingsView{}, false, err
	}
	vid := vaultID
	s.record(ctx, userID, &vid, domain.ActionBookSettingsSet, map[string]any{"timezone": p.Timezone != nil, "daily": p.Daily != nil,
		"templates": p.Templates != nil, "rules": p.Rules != nil, "task_statuses": p.TaskStatuses != nil,
		"projects": p.Projects != nil, "issues": p.Issues != nil,
		"issue_statuses": p.IssueStatuses != nil, "issue_types": p.IssueTypes != nil, "force": p.Force,
		"flow":     p.Issues != nil && (p.Issues.FlowPolicy != nil || len(p.Issues.Follow) > 0 || p.Issues.Trail != nil),
		"comments": p.Comments != nil, "explorer": p.Explorer != nil, "properties": p.Properties != nil})
	if s.feed != nil {
		s.feed.VaultUpdated(vaultID, "settings")
	}
	// the overview was switched on (or the book moved to model 2 with it on)
	ensure := b.ProjectsModel() == 2 && b.Projects != nil && b.Projects.Overview && p.Projects != nil &&
		(p.Projects.Overview != nil || p.Projects.Model != nil)
	return viewOf(b), ensure, nil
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
		if err != nil && !errors.Is(err, domain.ErrNotFound) {
			return "", domain.CalendarToken{}, err
		}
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
// domain.ErrNotFound). Any other error is a read that failed.
func (s *Service) Resolve(ctx context.Context, secret string) (domain.CalendarToken, error) {
	if !ValidSecret(secret) {
		return domain.CalendarToken{}, domain.ErrNotFound
	}
	t, err := s.store.CalendarTokenByHash(ctx, HashToken(secret))
	if err != nil {
		return domain.CalendarToken{}, err
	}
	if t.RevokedAt != nil {
		return domain.CalendarToken{}, domain.ErrNotFound
	}
	return t, nil
}

// Feed renders the ICS for a resolved token: every book of its scope the
// owner can still read, dated items in [today-90, today+365]. What cannot be
// read fails the whole feed: a calendar app drops the events of a book that is
// left out, and keeps what it has on an error.
func (s *Service) Feed(ctx context.Context, t domain.CalendarToken) ([]byte, error) {
	now := s.now()
	_ = s.store.TouchCalendarToken(ctx, t.ID, now.UTC())
	cal := Calendar{Name: t.Name, Stamp: now.UTC()}
	books := append([]uuid.UUID(nil), t.Books...)
	sort.Slice(books, func(i, j int) bool { return books[i].String() < books[j].String() })
	for _, vid := range books {
		r, err := s.resolver.RoleForUser(ctx, vid, t.UserID)
		if err != nil && !errors.Is(err, domain.ErrNotFound) {
			return nil, err
		}
		if err != nil || !canRead(r) {
			continue // left the book, lost read, or the book is gone
		}
		settings, err := s.store.BookSettings(ctx, vid)
		if errors.Is(err, domain.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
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
		// Filtered by the token owner's folder levels at request time
		// (docs/SPEC-ENTERPRISE.md §8.5): the feed has no request view.
		bctx := ctx
		if capguard.ViewHook != nil {
			bctx, err = capguard.ViewHook(ctx, vid, t.UserID, r.Capabilities)
			if errors.Is(err, domain.ErrNotFound) {
				continue // the book is gone
			}
			if err != nil {
				return nil, err // never without the folder filter
			}
		}
		items, _, err := s.agenda.Agenda(bctx, vid, q, today.Format("2006-01-02"))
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

// patchProjects applies and validates the projects v2 part of a settings
// patch (SPEC-PROJECTS-V2 §4, §9): the model switch, folders, key prefix and
// the two registries. issues.seq is refused; a removed registry id that
// issues still use is an InUseError unless p.Force.
func (s *Service) patchProjects(ctx context.Context, vaultID uuid.UUID, b *domain.BookSettings, p SettingsPatch) error {
	if p.Projects != nil {
		cur := domain.ProjectsSettings{}
		if b.Projects != nil {
			cur = *b.Projects
		}
		if m := p.Projects.Model; m != nil {
			if *m != 1 && *m != 2 {
				return fmt.Errorf("%w: projects.model is 1 or 2", domain.ErrValidation)
			}
			if *m == 2 && cur.Model != 2 && s.usage != nil {
				// the supported path to model 2 is project.migrate; a bare switch
				// would hide the v1 projects the book still has
				n, err := s.usage.V1ProjectCount(ctx, vaultID)
				if err != nil {
					return err
				}
				if n > 0 {
					return fmt.Errorf("%w: projects.model: %d v1 project(s) are not migrated (project.migrate)", domain.ErrValidation, n)
				}
			}
			cur.Model = *m
			if *m != 2 {
				cur.Model = 0
			}
		}
		if p.Projects.Overview != nil {
			cur.Overview = *p.Projects.Overview
		}
		if f := p.Projects.Folders; f != nil {
			var nf domain.ProjectFolders
			var ok [4]bool
			nf.Projects, ok[0] = projectFolder(f.Projects)
			nf.Issues, ok[1] = projectFolder(f.Issues)
			nf.Cycles, ok[2] = projectFolder(f.Cycles)
			nf.Releases, ok[3] = projectFolder(f.Releases)
			for _, k := range ok {
				if !k {
					return fmt.Errorf("%w: projects.folders: invalid folder", domain.ErrValidation)
				}
			}
			if nf == (domain.ProjectFolders{}) {
				cur.Folders = nil
			} else {
				cur.Folders = &nf
			}
		}
		if cur == (domain.ProjectsSettings{}) {
			b.Projects = nil
		} else {
			b.Projects = &cur
		}
	}
	if p.Issues != nil {
		if p.Issues.Seq != nil {
			return fmt.Errorf("%w: issues.seq is maintained by the server", domain.ErrValidation)
		}
		if pf := p.Issues.Prefix; pf != nil {
			v := strings.TrimSpace(*pf)
			if v != "" && !reIssuePrefix.MatchString(v) {
				return fmt.Errorf("%w: issues.prefix is 1 to 10 characters, A-Z and 0-9, starting with a letter", domain.ErrValidation)
			}
			cur := domain.IssuesSettings{}
			if b.Issues != nil {
				cur = *b.Issues
			}
			cur.Prefix = v
			if cur == (domain.IssuesSettings{}) {
				b.Issues = nil
			} else {
				b.Issues = &cur
			}
		}
	}
	if p.IssueStatuses != nil {
		list := *p.IssueStatuses
		if len(list) == 0 {
			if err := s.registryInUse(ctx, vaultID, "status", p.Force, droppedIDs(allIDs(b.IssueStatuses, statusID), defaultStatusIDs(), defaultStatusIDs())); err != nil {
				return err
			}
			b.IssueStatuses = nil
		} else {
			conv := make([]ops.IssueStatus, len(list))
			for i, x := range list {
				x.Name = strings.TrimSpace(x.Name)
				list[i] = x
				conv[i] = ops.IssueStatus(x)
			}
			if msg := ops.ValidateIssueStatuses(conv); msg != "" {
				return fmt.Errorf("%w: issue_statuses: %s", domain.ErrValidation, msg)
			}
			removed := droppedIDs(allIDs(b.IssueStatuses, statusID), defaultStatusIDs(), allIDs(list, statusID))
			if err := s.registryInUse(ctx, vaultID, "status", p.Force, removed); err != nil {
				return err
			}
			b.IssueStatuses = list
		}
	}
	if p.IssueTypes != nil {
		list := *p.IssueTypes
		if len(list) == 0 {
			if err := s.registryInUse(ctx, vaultID, "type", p.Force, droppedIDs(allIDs(b.IssueTypes, typeID), defaultTypeIDs(), defaultTypeIDs())); err != nil {
				return err
			}
			b.IssueTypes = nil
		} else {
			conv := make([]ops.IssueType, len(list))
			for i, x := range list {
				x.Name = strings.TrimSpace(x.Name)
				list[i] = x
				conv[i] = ops.IssueType(x)
			}
			if msg := ops.ValidateIssueTypes(conv); msg != "" {
				return fmt.Errorf("%w: issue_types: %s", domain.ErrValidation, msg)
			}
			removed := droppedIDs(allIDs(b.IssueTypes, typeID), defaultTypeIDs(), allIDs(list, typeID))
			if err := s.registryInUse(ctx, vaultID, "type", p.Force, removed); err != nil {
				return err
			}
			b.IssueTypes = list
		}
	}
	return nil
}

func allIDs[T any](list []T, id func(T) string) []string {
	out := make([]string, len(list))
	for i, x := range list {
		out[i] = id(x)
	}
	return out
}

// droppedIDs are the ids in force (the custom list, else the defaults)
// that the next list no longer has.
func droppedIDs(custom, defaults, next []string) []string {
	old := custom
	if len(old) == 0 {
		old = defaults
	}
	keep := map[string]bool{}
	for _, v := range next {
		keep[v] = true
	}
	var out []string
	for _, v := range old {
		if !keep[v] {
			out = append(out, v)
		}
	}
	return out
}

// registryInUse refuses dropping ids that issues still use (§4.1): the
// supported path is issue.remap first.
func (s *Service) registryInUse(ctx context.Context, vaultID uuid.UUID, field string, force bool, removed []string) error {
	if force || s.usage == nil || len(removed) == 0 {
		return nil
	}
	values, err := s.usage.IssueFieldValues(ctx, vaultID, field)
	if err != nil {
		return err
	}
	if in := ops.RegistryInUse(values, removed); len(in) > 0 {
		return &InUseError{Field: field, InUse: in}
	}
	return nil
}

func defaultStatusIDs() []string {
	var out []string
	for _, d := range ops.DefaultIssueStatuses() {
		out = append(out, d.ID)
	}
	return out
}

func defaultTypeIDs() []string {
	var out []string
	for _, d := range ops.DefaultIssueTypes() {
		out = append(out, d.ID)
	}
	return out
}

func statusID(x domain.IssueStatus) string { return x.ID }
func typeID(x domain.IssueType) string     { return x.ID }
