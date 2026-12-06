package domain

import (
	"strings"
	"time"
	_ "time/tzdata" // the runtime image has no zoneinfo; book time zones need it

	"github.com/google/uuid"
)

// Dates, daily notes and calendar feeds (docs/SPEC-DATES.md, umbrella).

// CalendarTokenPrefix marks a read-only calendar feed token.
const CalendarTokenPrefix = "lpc_"

// Limits.
const (
	CalendarTokensPerUser = 20
	// CalendarBooksPerToken bounds a token's scope.
	CalendarBooksPerToken = 50
)

// DefaultBookTimezone is the zone of a book that never chose one.
const DefaultBookTimezone = "America/Sao_Paulo"

// Audit actions (names and ids only).
const (
	ActionCalendarTokenCreate = "calendar_token.create"
	ActionCalendarTokenRevoke = "calendar_token.revoke"
	ActionBookSettingsSet     = "book_settings.set"
)

// CalendarToken is one `lpc_` token (calendar_tokens, migration 0017).
// The secret is never stored; TokenHash is its sha256 hex.
type CalendarToken struct {
	ID         uuid.UUID
	UserID     uuid.UUID
	TokenHash  string
	Prefix     string // lpc_ + the first 6 secret characters, for lists
	Name       string
	Books      []uuid.UUID
	CreatedAt  time.Time
	LastUsedAt *time.Time
	RevokedAt  *time.Time
}

// DailySettings is a book's daily-note setting (SPEC-DATES §5).
type DailySettings struct {
	Folder   string `json:"folder"`
	Format   string `json:"format,omitempty"`
	Template string `json:"template,omitempty"`
}

// TemplatesSettings is the book's templates setting (SPEC-TEMPLATES §3).
type TemplatesSettings struct {
	Folder string `json:"folder"`
}

// DefaultTemplatesFolder mirrors ops.DefaultTemplatesFolder.
const DefaultTemplatesFolder = "Modelos"

// FolderRule is one folder rule (SPEC-TEMPLATES §3); the shape of
// ops.FolderRule.
type FolderRule struct {
	Folder        string `json:"folder"`
	Template      string `json:"template,omitempty"`
	Name          string `json:"name,omitempty"`
	Kind          string `json:"kind,omitempty"`
	PromoteTarget bool   `json:"promote_target,omitempty"`
}

// BookSettings is vaults.book_settings (and <book>/.lumi/book.yaml for
// local books). Zero values mean the defaults.
type BookSettings struct {
	Timezone  string             `json:"timezone,omitempty"`
	Daily     *DailySettings     `json:"daily,omitempty"`
	Templates *TemplatesSettings `json:"templates,omitempty"`
	Rules     []FolderRule       `json:"rules,omitempty"`
	// TaskStatuses is the book's task status registry (docs/SPEC-PROJECTS.md
	// §2). Empty = the default registry (ops.DefaultTaskStatuses).
	TaskStatuses []TaskStatus `json:"task_statuses,omitempty"`
	// Projects v2 (docs/SPEC-PROJECTS-V2.md §9, §4): the model switch, the
	// folders lumi creates notes in, the key prefix and its server-owned
	// high-water mark, and the two registries (empty = defaults).
	Projects      *ProjectsSettings `json:"projects,omitempty"`
	Issues        *IssuesSettings   `json:"issues,omitempty"`
	IssueStatuses []IssueStatus     `json:"issue_statuses,omitempty"`
	IssueTypes    []IssueType       `json:"issue_types,omitempty"`
}

// ProjectsSettings is `projects.*` (model 0 or 1 = v1, 2 = v2).
type ProjectsSettings struct {
	Model    int             `json:"model,omitempty"`
	Overview bool            `json:"overview,omitempty"`
	Folders  *ProjectFolders `json:"folders,omitempty"`
}

// ProjectFolders are the folders lumi creates v2 notes in.
type ProjectFolders struct {
	Projects string `json:"projects,omitempty"`
	Issues   string `json:"issues,omitempty"`
	Cycles   string `json:"cycles,omitempty"`
	Releases string `json:"releases,omitempty"`
}

// IssuesSettings is `issues.*`: Seq is the server-maintained key
// high-water mark (never lowered, never patched).
type IssuesSettings struct {
	Prefix string `json:"prefix,omitempty"`
	Seq    int    `json:"seq,omitempty"`
}

// IssueStatus and IssueType mirror ops.IssueStatus / ops.IssueType (the
// registries of SPEC-PROJECTS-V2 §4; validated with the ops validators).
type IssueStatus struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Category string `json:"category"`
	Default  bool   `json:"default,omitempty"`
	Icon     string `json:"icon,omitempty"`
	Tone     string `json:"tone,omitempty"`
}

type IssueType struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Level   int    `json:"level"`
	Default bool   `json:"default,omitempty"`
	Icon    string `json:"icon,omitempty"`
	Tone    string `json:"tone,omitempty"`
}

// ProjectsModel is the book's projects.model (1 unless set to 2).
func (b BookSettings) ProjectsModel() int {
	if b.Projects != nil && b.Projects.Model == 2 {
		return 2
	}
	return 1
}

// TemplatesFolder is the templates folder with the default applied.
func (b BookSettings) TemplatesFolder() string {
	if b.Templates != nil {
		if f := strings.Trim(strings.TrimSpace(b.Templates.Folder), "/"); f != "" {
			return f
		}
	}
	return DefaultTemplatesFolder
}

// TaskStatus is one entry of a book's task status registry (the JSON shape
// of ops.TaskStatus; validated with ops.ValidateTaskStatuses).
type TaskStatus struct {
	Symbol string `json:"symbol"`
	Name   string `json:"name"`
	Type   string `json:"type"`
	Next   string `json:"next"`
	Icon   string `json:"icon,omitempty"`
	Tone   string `json:"tone,omitempty"`
}

// DefaultDaily mirrors ops.DefaultDaily.
var DefaultDaily = DailySettings{Folder: "Diário", Format: "YYYY-MM-DD"}

// EffectiveDaily is the daily setting with defaults applied.
func (b BookSettings) EffectiveDaily() DailySettings {
	if b.Daily == nil {
		return DefaultDaily
	}
	d := *b.Daily
	if d.Format == "" {
		d.Format = DefaultDaily.Format
	}
	d.Folder = strings.Trim(d.Folder, "/")
	return d
}

// Zone is the book's timezone name with the default applied.
func (b BookSettings) Zone() string {
	if b.Timezone == "" {
		return DefaultBookTimezone
	}
	return b.Timezone
}

// Location loads the book's zone (default America/Sao_Paulo).
func (b BookSettings) Location() *time.Location {
	if loc, err := time.LoadLocation(b.Zone()); err == nil {
		return loc
	}
	loc, _ := time.LoadLocation(DefaultBookTimezone)
	return loc
}

// ValidTimezone reports whether name is an IANA zone (not "Local").
func ValidTimezone(name string) bool {
	if name == "" || name == "Local" || len(name) > 64 {
		return false
	}
	_, err := time.LoadLocation(name)
	return err == nil
}
