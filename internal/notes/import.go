package notes

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/capguard"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
	"github.com/ViniZap4/lumi-server/internal/storage/fs"
	"github.com/ViniZap4/lumi-server/internal/wsync"
)

// Batch import (docs/SPEC-LIVROS-SERVIDORES.md §2.4, §2.7): the server side
// of linking a local book. One request creates up to MaxImportNotes notes
// whose bytes are written verbatim, each a new CRDT history.

// Import limits (§2.4).
const (
	MaxImportNotes = 100
	MaxImportBytes = 8 << 20
	// maxImportBody caps the raw JSON body: content escaped in JSON is
	// larger than its text.
	maxImportBody = 12 << 20

	importPerUserPerMinute  = 1200
	importPerVaultPerMinute = 3000

	maxImportKeyLen = 128
	maxImportIDLen  = 128
)

// on_conflict policies (§2.4, owner decision 1).
const (
	ImportKeepBoth  = "keep_both"
	ImportSkip      = "skip"
	ImportOverwrite = "overwrite"
)

// Per-entry statuses. "updated" (overwrite of an existing note, an edit)
// is the one addition to the spec's list.
const (
	ImportCreated    = "created"
	ImportExists     = "exists"
	ImportConflicted = "conflict"
	ImportSkipped    = "skipped"
	ImportInvalid    = "invalid"
	ImportUpdated    = "updated"
)

// ImportEntry is one file of the manifest.
type ImportEntry struct {
	Key     string `json:"key"`
	Path    string `json:"path"`
	Content string `json:"content"`
	Mtime   string `json:"mtime,omitempty"`
}

// ImportRequest is the POST /api/vaults/:vault/import body.
type ImportRequest struct {
	Job        string        `json:"job,omitempty"`
	DryRun     bool          `json:"dry_run,omitempty"`
	OnConflict string        `json:"on_conflict,omitempty"`
	Notes      []ImportEntry `json:"notes"`
}

// ImportConflict names what an entry collided with.
type ImportConflict struct {
	Kind        string `json:"kind"` // id | path
	OtherNoteID string `json:"other_note_id"`
	OtherPath   string `json:"other_path"`
}

// ImportResult is one entry's outcome, in request order.
type ImportResult struct {
	Key      string          `json:"key"`
	NoteID   string          `json:"note_id"`
	Path     string          `json:"path"`
	Status   string          `json:"status"`
	Epoch    *string         `json:"epoch"`
	Conflict *ImportConflict `json:"conflict"`
	// Resolution is how a conflict was settled when the entry still wrote:
	// keep_both | overwrite.
	Resolution string `json:"resolution,omitempty"`
	// Clamped: a timestamp from the file or mtime lay in the future and the
	// row carries now instead (the file text is untouched).
	Clamped bool   `json:"clamped,omitempty"`
	Error   string `json:"error,omitempty"`
}

// ImportResponse is the 200 body.
type ImportResponse struct {
	Job       string         `json:"job,omitempty"`
	DryRun    bool           `json:"dry_run"`
	Results   []ImportResult `json:"results"`
	Counts    map[string]int `json:"counts"`
	VaultHead int64          `json:"vault_head"`
}

// ImportCaller is who runs a batch.
type ImportCaller struct {
	UserID uuid.UUID
	IP, UA string
	// CanEdit is note.edit: only then may on_conflict=overwrite replace a
	// server note.
	CanEdit bool
}

// ImportError is a request-level failure (never a per-entry one).
type ImportError struct {
	Status     int
	Code       string
	Message    string
	RetryAfter time.Duration
}

func (e *ImportError) Error() string { return e.Code + ": " + e.Message }

// importSvc is the Service's import state; the zero value is ready.
type importSvc struct {
	locks sync.Map // vault id -> *sync.Mutex: batches of one book run one at a time
	once  sync.Once
	user  *opsLimiter
	vault *opsLimiter
}

func (s *Service) importLimiters() (*opsLimiter, *opsLimiter) {
	s.imp.once.Do(func() {
		clock := func() time.Time { return s.now() }
		s.imp.user = newOpsLimiter(importPerUserPerMinute, clock)
		s.imp.vault = newOpsLimiter(importPerVaultPerMinute, clock)
	})
	return s.imp.user, s.imp.vault
}

func (s *Service) importLock(vaultID uuid.UUID) *sync.Mutex {
	m, _ := s.imp.locks.LoadOrStore(vaultID, &sync.Mutex{})
	return m.(*sync.Mutex)
}

// ---- parsing ----------------------------------------------------------------

var importIDRE = regexp.MustCompile(`^[\pL\pN][\pL\pN._-]*$`)

// parsedImport is what the server reads out of one entry's content.
type parsedImport struct {
	kind    string
	id      string // frontmatter id, "" when absent
	derived string // path-derived id
	title   string
	body    string // the text the CRDT holds (frontmatter excluded)
	created time.Time
	updated time.Time
	hasTime [2]bool
	mtime   time.Time
}

// pathDerivedID is the id of a note whose frontmatter carries none: a
// canvas is its book-relative path, a markdown note the slug of its path
// without extension ("a/b c.md" -> "a-b-c").
func pathDerivedID(p string) string {
	if domain.IsCanvasPath(p) {
		return p
	}
	return slugifyTitle(strings.TrimSuffix(p, domain.NoteExtMarkdown))
}

// parseImportContent validates content and extracts id, title, body and
// timestamps. The returned code is the entry's error on failure.
func parseImportContent(e ImportEntry) (parsedImport, string) {
	p := parsedImport{kind: domain.NoteKindOf(e.Path), derived: pathDerivedID(e.Path)}
	if len(e.Content) > domain.MaxNoteBodyBytes {
		return p, "too_large"
	}
	if !utf8.ValidString(e.Content) {
		return p, "invalid_utf8"
	}
	if strings.IndexByte(e.Content, 0) >= 0 {
		return p, "invalid_nul"
	}
	if e.Mtime != "" {
		t, err := time.Parse(time.RFC3339, e.Mtime)
		if err != nil {
			return p, "invalid_mtime"
		}
		p.mtime = t.UTC()
	}
	if p.kind == domain.NoteKindCanvas {
		if !json.Valid([]byte(e.Content)) {
			return p, "invalid_canvas"
		}
		p.body = e.Content
		p.title = domain.NoteStem(e.Path)
		return p, ""
	}
	front, body, err := fs.ParseFrontmatter([]byte(e.Content))
	if err != nil {
		return p, "invalid_frontmatter"
	}
	p.body = string(body)
	p.title = domain.NoteStem(e.Path)
	if t, ok := front["title"].(string); ok && strings.TrimSpace(t) != "" {
		p.title = strings.TrimSpace(t)
	}
	switch v := front["id"].(type) {
	case nil:
	case string:
		p.id = strings.TrimSpace(v)
	case int:
		p.id = strconv.Itoa(v)
	case int64:
		p.id = strconv.FormatInt(v, 10)
	default:
		return p, "invalid_id"
	}
	if _, has := front["id"]; has {
		if p.id == "" || len(p.id) > maxImportIDLen || !importIDRE.MatchString(p.id) ||
			strings.HasSuffix(p.id, domain.NoteExtCanvas) || strings.HasSuffix(p.id, domain.NoteExtMarkdown) {
			return p, "invalid_id"
		}
	}
	p.created, p.hasTime[0] = frontTime(front["created_at"])
	p.updated, p.hasTime[1] = frontTime(front["updated_at"])
	return p, ""
}

// frontTime reads a frontmatter timestamp (RFC3339 string, YAML timestamp
// or a plain date).
func frontTime(v any) (time.Time, bool) {
	switch t := v.(type) {
	case time.Time:
		return t.UTC(), true
	case string:
		s := strings.TrimSpace(t)
		for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02 15:04:05", "2006-01-02"} {
			if tm, err := time.Parse(layout, s); err == nil {
				return tm.UTC(), true
			}
		}
	}
	return time.Time{}, false
}

// rowTimes resolves created_at/updated_at: frontmatter, else mtime, else
// now; a value in the future is clamped to now.
func (p parsedImport) rowTimes(now time.Time) (created, updated time.Time, clamped bool) {
	pick := func(fm time.Time, has bool) time.Time {
		t := now
		switch {
		case has:
			t = fm
		case !p.mtime.IsZero():
			t = p.mtime
		}
		if t.After(now) {
			clamped = true
			t = now
		}
		return t
	}
	created = pick(p.created, p.hasTime[0])
	updated = pick(p.updated, p.hasTime[1])
	if updated.Before(created) {
		updated = created
	}
	return created, updated, clamped
}

func normSHA(content string) string {
	sum := sha256.Sum256([]byte(strings.ReplaceAll(content, "\r\n", "\n")))
	return hex.EncodeToString(sum[:])
}

var yamlPlainRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._-]*$`)

// rewriteFrontID replaces the top-level `id:` line of content's frontmatter
// with id, touching nothing else (line endings kept). ok is false when
// there is no such line.
func rewriteFrontID(content, id string) (string, bool) {
	val := id
	switch strings.ToLower(id) {
	case "true", "false", "null", "yes", "no", "on", "off", "y", "n":
		val = strconv.Quote(id)
	default:
		if !yamlPlainRE.MatchString(id) {
			val = strconv.Quote(id)
		}
	}
	lines := strings.SplitAfter(content, "\n")
	if len(lines) == 0 || strings.TrimRight(lines[0], "\r\n") != "---" {
		return content, false
	}
	for i := 1; i < len(lines); i++ {
		raw := lines[i]
		line := strings.TrimRight(raw, "\r\n")
		if line == "---" {
			return content, false
		}
		if strings.HasPrefix(line, "id:") || strings.HasPrefix(line, "id :") {
			eol := raw[len(line):]
			lines[i] = "id: " + val + eol
			return strings.Join(lines, ""), true
		}
	}
	return content, false
}

// ---- the batch --------------------------------------------------------------

// known is a note the batch can see: a server row or one this batch
// already planned (dry runs plan without writing).
type known struct {
	id, path, epoch string
	sha             string // "" until read from disk
}

type importRun struct {
	s      *Service
	ctx    context.Context
	v      domain.Vault
	caller ImportCaller
	dry    bool
	policy string
	now    time.Time

	byID   map[string]*known
	byPath map[string]*known
	keys   map[string]string // key -> request hash, within this batch

	maxSeq int64
	counts map[string]int
}

func (r *importRun) lookupID(id string) (*known, error) {
	if k, ok := r.byID[id]; ok {
		return k, nil
	}
	n, err := r.s.notes.Get(r.ctx, r.v.ID, id)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}
	k := &known{id: n.ID, path: n.Path, epoch: n.CRDTEpoch}
	r.byID[id], r.byPath[n.Path] = k, k
	return k, nil
}

func (r *importRun) lookupPath(p string) (*known, error) {
	if k, ok := r.byPath[p]; ok {
		return k, nil
	}
	n, err := r.s.notes.GetByPath(r.ctx, r.v.ID, p)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}
	k := &known{id: n.ID, path: n.Path, epoch: n.CRDTEpoch}
	r.byID[n.ID], r.byPath[p] = k, k
	return k, nil
}

// same reports whether k's current text equals sha (normalised).
func (r *importRun) same(k *known, sha string) bool {
	if k.sha == "" {
		raw, err := r.s.fs.ReadNoteRaw(r.v.Slug, k.path)
		if err != nil {
			return false
		}
		k.sha = normSHA(string(raw))
	}
	return k.sha == sha
}

func (r *importRun) track(k *known) {
	r.byID[k.id], r.byPath[k.path] = k, k
}

func ptr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func importRequestHash(vaultID uuid.UUID, e ImportEntry, policy string) string {
	h := sha256.New()
	for _, part := range []string{vaultID.String(), e.Path, e.Content, policy} {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// entry runs one manifest entry; it never fails the batch.
func (r *importRun) entry(e ImportEntry) ImportResult {
	res := ImportResult{Key: e.Key, Path: e.Path}
	fail := func(status, code string) ImportResult {
		res.Status, res.Error = status, code
		return res
	}
	if e.Key == "" || len(e.Key) > maxImportKeyLen {
		return fail(ImportInvalid, "invalid_key")
	}
	if err := domain.ValidateNotePath(e.Path); err != nil {
		return fail(ImportInvalid, "invalid_path")
	}
	// Each entry needs write level at its path (docs/SPEC-ENTERPRISE.md
	// §8.5), before any existence check.
	if err := requireWrite(r.ctx, r.v.ID, e.Path); err != nil {
		return fail(ImportSkipped, codeFolderDenied)
	}
	p, code := parseImportContent(e)
	if code != "" {
		return fail(ImportInvalid, code)
	}
	hash := importRequestHash(r.v.ID, e, r.policy)
	if prev, ok := r.keys[e.Key]; ok && prev != hash {
		return fail(ImportInvalid, codeIdempotencyMismatch)
	}
	r.keys[e.Key] = hash

	store := r.s.idemStore()
	reserved := false
	idem := "import:" + e.Key
	if !r.dry && store != nil {
		rec, ok, err := store.ReserveOpRequest(r.ctx, domain.OpRequest{
			UserID: r.caller.UserID, IdempotencyKey: idem, VaultID: r.v.ID, RequestSHA256: hash,
			CreatedAt: r.now, ExpiresAt: r.now.Add(domain.OpRequestTTL),
		}, opRequestStaleAfter)
		if err != nil {
			return fail(ImportSkipped, "internal")
		}
		if !ok {
			if rec.RequestSHA256 != hash || rec.VaultID != r.v.ID {
				return fail(ImportInvalid, codeIdempotencyMismatch)
			}
			if rec.Status == 0 {
				return fail(ImportSkipped, "request_in_progress")
			}
			var stored ImportResult
			if err := json.Unmarshal(rec.Response, &stored); err != nil {
				return fail(ImportSkipped, "internal")
			}
			stored.Key, stored.Status, stored.Resolution, stored.Conflict, stored.Clamped = e.Key, ImportExists, "", nil, false
			return stored
		}
		reserved = true
	}

	res = r.decide(e, p, res)

	if reserved {
		if res.Status == ImportCreated || res.Status == ImportUpdated {
			body, _ := json.Marshal(res)
			_ = store.FinishOpRequest(r.ctx, r.caller.UserID, idem, http.StatusOK, body, []string{res.NoteID})
		} else {
			// Nothing landed: a retry (maybe under another policy) runs again.
			_ = store.ReleaseOpRequest(r.ctx, r.caller.UserID, idem)
		}
	}
	return res
}

func (s *Service) idemStore() OpsStore {
	if s.ops == nil {
		return nil
	}
	return s.ops.store
}

// decide finds the entry's relation to the book and acts on it.
func (r *importRun) decide(e ImportEntry, p parsedImport, res ImportResult) ImportResult {
	fail := func(status, code string) ImportResult {
		res.Status, res.Error = status, code
		return res
	}
	id := p.id
	if id == "" {
		id = p.derived
	}
	sha := normSHA(e.Content)

	byID, err := r.lookupID(id)
	if err != nil {
		return fail(ImportSkipped, "internal")
	}
	var conflict *ImportConflict
	var target *known
	switch {
	case byID != nil && byID.path == e.Path:
		if r.same(byID, sha) {
			res.Status, res.NoteID, res.Epoch = ImportExists, byID.id, ptr(byID.epoch)
			return res
		}
		conflict = &ImportConflict{Kind: "id", OtherNoteID: byID.id, OtherPath: byID.path}
		target = byID
	case byID != nil:
		conflict = &ImportConflict{Kind: "id", OtherNoteID: byID.id, OtherPath: byID.path}
		target = byID
	default:
		byPath, err := r.lookupPath(e.Path)
		if err != nil {
			return fail(ImportSkipped, "internal")
		}
		if byPath != nil {
			conflict = &ImportConflict{Kind: "path", OtherNoteID: byPath.id, OtherPath: byPath.path}
			target = byPath
		}
	}

	if conflict == nil {
		return r.create(e, p, id, e.Path, e.Content, sha, res)
	}
	res.Conflict = conflict
	res.NoteID = target.id
	res.Epoch = ptr(target.epoch)
	switch r.policy {
	case ImportSkip:
		res.Status = ImportConflicted
		return res
	case ImportOverwrite:
		if !r.caller.CanEdit {
			return fail(ImportSkipped, "forbidden")
		}
		return r.overwrite(e, p, target, sha, res)
	}
	return r.keepBoth(e, p, id, conflict, sha, res)
}

// keepBoth writes the entry as a copy "<stem> (importado).md" at a free
// path (a fresh id when the id was the clash).
func (r *importRun) keepBoth(e ImportEntry, p parsedImport, id string, c *ImportConflict, sha string, res ImportResult) ImportResult {
	fail := func(status, code string) ImportResult {
		res.Status, res.Error = status, code
		return res
	}
	res.NoteID, res.Epoch = "", nil
	ext := domain.NoteExt(p.kind)
	stem := strings.TrimSuffix(e.Path, ext)
	var newPath string
	for n := 1; n <= 50; n++ {
		suffix := " (importado)"
		if n > 1 {
			suffix = fmt.Sprintf(" (importado %d)", n)
		}
		cand := stem + suffix + ext
		if domain.ValidateNotePath(cand) != nil {
			return fail(ImportInvalid, "invalid_path")
		}
		k, err := r.lookupPath(cand)
		if err != nil {
			return fail(ImportSkipped, "internal")
		}
		if k == nil {
			newPath = cand
			break
		}
		// A copy from an earlier run of this very file: already there.
		if r.same(k, sha) || r.sameAfterIDRewrite(k, e.Content, p) {
			res.Status, res.NoteID, res.Epoch, res.Path = ImportExists, k.id, ptr(k.epoch), k.path
			return res
		}
	}
	if newPath == "" {
		return fail(ImportSkipped, "no_free_path")
	}

	newID, content := id, e.Content
	if c.Kind == "id" {
		var err error
		if newID, err = r.freshID(newPath, p.kind); err != nil {
			return fail(ImportSkipped, "internal")
		}
		if p.id != "" {
			var ok bool
			if content, ok = rewriteFrontID(e.Content, newID); !ok {
				return fail(ImportInvalid, "id_rewrite_failed")
			}
		}
	} else if p.kind == domain.NoteKindCanvas {
		newID = newPath // a canvas is its path
	}
	res.Resolution = ImportKeepBoth
	return r.create(e, p, newID, newPath, content, normSHA(content), res)
}

// sameAfterIDRewrite: an earlier keep_both run wrote the copy with a
// rewritten id; compare against the content with that line ignored.
func (r *importRun) sameAfterIDRewrite(k *known, content string, p parsedImport) bool {
	if p.id == "" {
		return false
	}
	rewritten, ok := rewriteFrontID(content, k.id)
	return ok && r.same(k, normSHA(rewritten))
}

// freshID returns a free id for a note written at path.
func (r *importRun) freshID(path, kind string) (string, error) {
	if kind == domain.NoteKindCanvas {
		return path, nil
	}
	base := slugifyTitle(strings.TrimSuffix(path, domain.NoteExtMarkdown))
	for i := 1; i <= 50; i++ {
		cand := base
		if i > 1 {
			cand = fmt.Sprintf("%s-%d", base, i)
		}
		k, err := r.lookupID(cand)
		if err != nil {
			return "", err
		}
		if k == nil {
			return cand, nil
		}
	}
	return "", domain.ErrConflict
}

// idTakenUnseen reports an id held by a note the caller's view hides
// (the visible ones were found by decide).
func (r *importRun) idTakenUnseen(id string) bool {
	if id == "" || !folders.ForVault(r.ctx, r.v.ID).HasRules() {
		return false
	}
	_, err := r.s.rawNotes.Get(r.ctx, r.v.ID, id)
	return err == nil
}

// create writes a new note (a new CRDT history).
func (r *importRun) create(e ImportEntry, p parsedImport, id, path, content, sha string, res ImportResult) ImportResult {
	res.Status, res.NoteID, res.Path = ImportCreated, id, path
	created, updated, clamped := p.rowTimes(r.now)
	res.Clamped = clamped
	if p.kind == domain.NoteKindCanvas {
		id, res.NoteID = path, path
	} else if r.s.needsOpaqueID(r.ctx, r.v.ID, path) || r.idTakenUnseen(id) {
		// Inside a restricted folder, or the id belongs to a note the
		// caller cannot see (an opaque id named in the file): a fresh
		// opaque id, so nothing tells the two apart (§8.6, §8.7).
		id = folders.OpaqueID()
		res.NoteID = id
		if p.id != "" {
			c, ok := rewriteFrontID(content, id)
			if !ok {
				res.Status, res.Error, res.NoteID = ImportInvalid, "id_rewrite_failed", ""
				return res
			}
			content, sha = c, normSHA(c)
		}
	}
	if r.dry {
		r.track(&known{id: id, path: path, sha: sha})
		return res
	}
	s := r.s
	s.suppressFSEvent(r.v.Slug, path)
	if err := s.fs.WriteNoteRaw(r.v.Slug, path, []byte(content)); err != nil {
		res.Status, res.Error, res.NoteID, res.Resolution = ImportSkipped, "write_failed", "", ""
		return res
	}
	note := domain.Note{
		ID: id, VaultID: r.v.ID, Path: path, Title: p.title,
		CreatedAt: created, UpdatedAt: updated, CRDTEpoch: domain.NewCRDTEpoch(),
	}
	seq, err := s.notes.Upsert(r.ctx, note)
	if err != nil {
		s.suppressFSEvent(r.v.Slug, path)
		_ = s.fs.DeleteNote(r.v.Slug, path)
		res.Status, res.Error, res.NoteID, res.Resolution = ImportSkipped, "internal", "", ""
		return res
	}
	r.maxSeq = max(r.maxSeq, seq)
	body := p.body
	if content != e.Content && p.kind == domain.NoteKindMarkdown {
		if _, b, err := fs.ParseFrontmatter([]byte(content)); err == nil {
			body = string(b)
		}
	}
	if s.crdt != nil {
		s.dropLiveDoc(r.v.ID, id)
		if _, err := s.crdt.InitFromTextEpoch(r.ctx, r.v.ID, id, body, note.CRDTEpoch, r.caller.UserID, "snapshot-init"); err != nil {
			if dseq, derr := s.notes.Delete(r.ctx, r.v.ID, id); derr == nil {
				r.maxSeq = max(r.maxSeq, dseq)
			}
			s.suppressFSEvent(r.v.Slug, path)
			_ = s.fs.DeleteNote(r.v.Slug, path)
			res.Status, res.Error, res.NoteID, res.Resolution = ImportSkipped, "seed_failed", "", ""
			return res
		}
	}
	// A concurrent first load may have seeded from the file before us: the
	// row then carries that seed's epoch and seq.
	if fresh, err := s.notes.Get(r.ctx, r.v.ID, id); err == nil {
		note = fresh
		r.maxSeq = max(r.maxSeq, fresh.ChangeSeq)
	}
	if s.fedNotify != nil {
		s.fedNotify.NoteCreated(r.v.ID, id, path, p.title)
	}
	res.Epoch = ptr(note.CRDTEpoch)
	r.track(&known{id: id, path: path, epoch: note.CRDTEpoch, sha: sha})
	return res
}

// overwrite replaces the text of an existing note as an edit: same id,
// path and epoch, applied as a diff through the doc authority (never a
// replace-all of the history).
func (r *importRun) overwrite(e ImportEntry, p parsedImport, t *known, sha string, res ImportResult) ImportResult {
	content := e.Content
	if p.kind == domain.NoteKindMarkdown && p.id != "" && p.id != t.id {
		var ok bool
		if content, ok = rewriteFrontID(content, t.id); !ok {
			res.Status, res.Error = ImportInvalid, "id_rewrite_failed"
			return res
		}
	}
	res.Status, res.Resolution, res.Path = ImportUpdated, ImportOverwrite, t.path
	_, updated, clamped := p.rowTimes(r.now)
	res.Clamped = clamped
	if r.dry {
		t.sha = normSHA(content)
		return res
	}
	s := r.s
	prev, err := s.notes.Get(r.ctx, r.v.ID, t.id)
	if err != nil {
		res.Status, res.Error, res.Resolution = ImportSkipped, "internal", ""
		return res
	}
	body := p.body
	if content != e.Content && p.kind == domain.NoteKindMarkdown {
		if _, b, err := fs.ParseFrontmatter([]byte(content)); err == nil {
			body = string(b)
		}
	}
	s.suppressFSEvent(r.v.Slug, t.path)
	if err := s.fs.WriteNoteRaw(r.v.Slug, t.path, []byte(content)); err != nil {
		res.Status, res.Error, res.Resolution = ImportSkipped, "write_failed", ""
		return res
	}
	if s.docs != nil {
		_, _ = s.docs.ApplyText(r.ctx, r.v.ID, t.id, body, nil, wsync.ApplyOptions{
			Actor: r.caller.UserID, Origin: "import", Mirror: wsync.MirrorNone,
		})
	}
	prev.Title, prev.UpdatedAt = p.title, updated
	seq, err := s.notes.Upsert(r.ctx, prev)
	if err != nil {
		res.Status, res.Error, res.Resolution = ImportSkipped, "internal", ""
		return res
	}
	r.maxSeq = max(r.maxSeq, seq)
	s.notifyMetaChanged(r.v.ID, t.id)
	t.sha = normSHA(content)
	res.Epoch = ptr(prev.CRDTEpoch)
	return res
}

// Import runs one batch (§2.4). Per-entry problems come back in the
// results; the returned error is for request-level failures only.
func (s *Service) Import(ctx context.Context, vaultID uuid.UUID, caller ImportCaller, req ImportRequest) (ImportResponse, *ImportError) {
	if len(req.Notes) == 0 {
		return ImportResponse{}, &ImportError{Status: http.StatusBadRequest, Code: "invalid_request", Message: "notes is empty"}
	}
	policy := req.OnConflict
	switch policy {
	case "":
		policy = ImportKeepBoth
	case ImportKeepBoth, ImportSkip, ImportOverwrite:
	default:
		return ImportResponse{}, &ImportError{Status: http.StatusBadRequest, Code: "invalid_request", Message: "on_conflict must be keep_both, skip or overwrite"}
	}
	if len(req.Job) > 64 {
		return ImportResponse{}, &ImportError{Status: http.StatusBadRequest, Code: "invalid_request", Message: "job is too long"}
	}
	total := 0
	for _, e := range req.Notes {
		total += len(e.Content)
	}
	if len(req.Notes) > MaxImportNotes || total > MaxImportBytes {
		return ImportResponse{}, &ImportError{Status: http.StatusRequestEntityTooLarge, Code: "batch_too_large",
			Message: fmt.Sprintf("at most %d notes and %d bytes per request", MaxImportNotes, MaxImportBytes)}
	}
	if s.isMirror(ctx, vaultID) {
		return ImportResponse{}, &ImportError{Status: http.StatusForbidden, Code: "mirror_read_only", Message: "this book is a read-only mirror"}
	}
	v, err := s.vaults.GetByID(ctx, vaultID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return ImportResponse{}, &ImportError{Status: http.StatusNotFound, Code: "not_found", Message: "vault not found"}
		}
		return ImportResponse{}, &ImportError{Status: http.StatusInternalServerError, Code: "internal", Message: "vault lookup failed"}
	}
	if !req.DryRun {
		ul, vl := s.importLimiters()
		n := len(req.Notes)
		uk, vk := caller.UserID.String(), vaultID.String()
		if ok, wait := ul.take(uk, n); !ok {
			return ImportResponse{}, &ImportError{Status: http.StatusTooManyRequests, Code: "rate_limited", Message: "too many imports", RetryAfter: wait}
		}
		if ok, wait := vl.take(vk, n); !ok {
			ul.refund(uk, n)
			return ImportResponse{}, &ImportError{Status: http.StatusTooManyRequests, Code: "rate_limited", Message: "too many imports", RetryAfter: wait}
		}
	}

	mu := s.importLock(vaultID)
	mu.Lock()
	defer mu.Unlock()

	r := &importRun{
		s: s, ctx: ctx, v: v, caller: caller, dry: req.DryRun, policy: policy, now: s.now().UTC(),
		byID: map[string]*known{}, byPath: map[string]*known{}, keys: map[string]string{},
		counts: map[string]int{},
	}
	out := ImportResponse{Job: req.Job, DryRun: req.DryRun, Results: make([]ImportResult, 0, len(req.Notes))}
	for _, e := range req.Notes {
		res := r.entry(e)
		r.counts[res.Status]++
		out.Results = append(out.Results, res)
	}
	out.Counts = r.counts

	if !req.DryRun {
		if r.maxSeq > 0 {
			s.publishHead(vaultID, r.maxSeq)
		}
		s.recordAudit(ctx, caller.UserID, vaultID, domain.ActionImportBatch, caller.IP, caller.UA, map[string]any{
			"job":         req.Job,
			"on_conflict": policy,
			"total":       len(req.Notes),
			"created":     r.counts[ImportCreated],
			"updated":     r.counts[ImportUpdated],
			"exists":      r.counts[ImportExists],
			"conflict":    r.counts[ImportConflicted],
			"skipped":     r.counts[ImportSkipped],
			"invalid":     r.counts[ImportInvalid],
		})
	}
	head := r.maxSeq
	if ch, err := s.notes.Changes(ctx, vaultID, math.MaxInt64, 1); err == nil {
		head = max(head, ch.Head)
	}
	out.VaultHead = head
	return out, nil
}

// ---- HTTP -------------------------------------------------------------------

// RegisterImport mounts POST /api/vaults/:vault/import on the authenticated
// /api group. Session-only: an `lpk_` token is refused here and is not on
// the agent route allowlist either (SPEC-AI §3.4).
func (h *Handlers) RegisterImport(r fiber.Router) {
	r.Post("/vaults/:vault/import",
		func(c *fiber.Ctx) error {
			if err := capguard.RequireSession(c); err != nil {
				return nil
			}
			return c.Next()
		},
		capguard.RequireCapability(h.svc.resolver, domain.CapNoteCreate),
		h.importBatch,
	)
}

// IsImportRoute reports whether method+path is the import route: it may
// carry a body above the global 4 MiB limit (see main's body guard).
func IsImportRoute(method, p string) bool {
	if method != fiber.MethodPost {
		return false
	}
	rest, ok := strings.CutPrefix(p, "/api/vaults/")
	if !ok {
		return false
	}
	i := strings.IndexByte(rest, '/')
	return i > 0 && rest[i:] == "/import"
}

func importFail(c *fiber.Ctx, e *ImportError) error {
	if e.RetryAfter > 0 {
		c.Set(fiber.HeaderRetryAfter, itoaSeconds(e.RetryAfter))
	}
	return c.Status(e.Status).JSON(fiber.Map{"error": e.Code, "message": e.Message})
}

func (h *Handlers) importBatch(c *fiber.Ctx) error {
	vaultID, err := capguard.WithVaultID(c)
	if err != nil {
		return nil
	}
	var body []byte
	if c.Request().IsBodyStream() {
		buf, err := io.ReadAll(io.LimitReader(c.Request().BodyStream(), maxImportBody+1))
		if err != nil {
			return importFail(c, &ImportError{Status: http.StatusBadRequest, Code: "invalid_request", Message: "unreadable body"})
		}
		body = buf
	} else {
		body = c.Body()
	}
	if len(body) > maxImportBody {
		return importFail(c, &ImportError{Status: http.StatusRequestEntityTooLarge, Code: "batch_too_large", Message: "request body too large"})
	}
	var req ImportRequest
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || dec.More() {
		return importFail(c, &ImportError{Status: http.StatusBadRequest, Code: "invalid_request", Message: "invalid JSON body"})
	}
	if q := c.Query("dry_run"); q == "1" || q == "true" {
		req.DryRun = true
	}
	uid, _ := capguard.UserIDFrom(c)
	caller := ImportCaller{UserID: uid, IP: c.IP(), UA: string(c.Request().Header.UserAgent())}
	if role, err := h.svc.resolver.RoleForUser(c.UserContext(), vaultID, uid); err == nil {
		caller.CanEdit = !role.MirrorReadOnly && role.Capabilities.Has(domain.CapNoteEdit)
	}
	out, ierr := h.svc.Import(c.UserContext(), vaultID, caller, req)
	if ierr != nil {
		return importFail(c, ierr)
	}
	c.Set(fiber.HeaderCacheControl, "no-store")
	return c.JSON(out)
}
