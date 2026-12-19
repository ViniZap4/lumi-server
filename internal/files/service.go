// Package files serves book attachments (SPEC.md "Files", attachments v1):
// images, media and PDFs stored as ordinary files inside the book
// directory, outside the CRDT. The filesystem is the source of truth for
// their bytes; Postgres only logs each API write at a vault seq so the
// account feed and GET /changes can tell clients a file changed.
//
// Security model (all mandatory):
//
//   - Paths follow the note rules (ValidatePath): relative, no dot
//     segments (so never .lumi/ or a hidden file), no backslash or
//     control characters. fs.SafeJoin then confines the path to the book
//     directory after symlink resolution, a symlinked leaf is refused and
//     the resolved parent must not sit under a dot directory.
//   - Only allow-listed extensions (no notes, no SVG/HTML), and the bytes
//     must carry the extension's signature (SniffMatches).
//   - Writes stream into a hidden temp file in the destination directory
//     and land with one rename (or a hard link for create-only writes),
//     so readers never see a half-written file.
//   - Reads send the allow-listed Content-Type with nosniff, a sandbox CSP
//     and Content-Disposition inline (see Handlers).
package files

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/audit"
	"github.com/ViniZap4/lumi-server/internal/capguard"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
	lfs "github.com/ViniZap4/lumi-server/internal/storage/fs"
)

// DefaultMaxMB is the upload limit when LUMI_MAX_FILE_MB is unset.
const DefaultMaxMB = 25

// MaxListEntries bounds one GET /files listing; a longer one is cut and
// flagged with X-Lumi-Truncated.
const MaxListEntries = 10000

const (
	filePerm os.FileMode = 0o644
	dirPerm  os.FileMode = 0o755
)

var (
	// ErrUnsupportedType: extension not allow-listed, or the content does
	// not match it (415).
	ErrUnsupportedType = errors.New("files: unsupported type")
	// ErrTooLarge: the body exceeds the limit (413).
	ErrTooLarge = errors.New("files: too large")
	// ErrExists: a create-only write found the path taken (412).
	ErrExists = errors.New("files: exists")
)

// ChangeLog records attachment writes at a vault seq (pg.NoteStore).
type ChangeLog interface {
	RecordFile(ctx context.Context, vaultID uuid.UUID, ch domain.FileChange) (int64, error)
}

// HeadPublisher hears each new vault seq (feed.Broker → vault.head).
type HeadPublisher interface {
	VaultHead(vaultID uuid.UUID, seq int64)
}

// VaultLookup resolves a vault id to its row (for the on-disk slug).
type VaultLookup interface {
	GetByID(ctx context.Context, id uuid.UUID) (domain.Vault, error)
}

// Info describes one stored file.
type Info struct {
	Path      string
	Size      int64
	MIME      string
	SHA256    string
	UpdatedAt time.Time
}

// Service implements the file operations. Safe for concurrent use.
type Service struct {
	fs       *lfs.Manager
	vaults   VaultLookup
	log      ChangeLog
	heads    HeadPublisher
	audit    audit.Recorder
	resolver capguard.Resolver
	maxBytes int64
	hashes   *hashCache
	notify   Notifier
}

// Notifier hears every attachment write and removal (the federation
// relay announces and removes them on its links, docs/SPEC-ENTERPRISE.md
// §14.8.5). Implementations must not block.
type Notifier interface {
	FilePut(vaultID uuid.UUID, path string)
	FileDeleted(vaultID uuid.UUID, path string)
}

// SetNotifier wires the federation relay; nil disables.
func (s *Service) SetNotifier(n Notifier) { s.notify = n }

// NewService wires the file service. maxBytes <= 0 uses DefaultMaxMB.
func NewService(fsMgr *lfs.Manager, vaults VaultLookup, log ChangeLog, heads HeadPublisher, a audit.Recorder, resolver capguard.Resolver, maxBytes int64) *Service {
	if fsMgr == nil || vaults == nil || log == nil || resolver == nil {
		panic("files.NewService: missing dependency")
	}
	if a == nil {
		a = audit.Noop{}
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxMB << 20
	}
	return &Service{fs: fsMgr, vaults: vaults, log: log, heads: heads, audit: a, resolver: resolver, maxBytes: maxBytes, hashes: newHashCache(8192)}
}

// MaxBytes is the upload limit.
func (s *Service) MaxBytes() int64 { return s.maxBytes }

// vaultDir returns the book directory, resolved.
func (s *Service) vaultDir(ctx context.Context, vaultID uuid.UUID) (string, error) {
	v, err := s.vaults.GetByID(ctx, vaultID)
	if err != nil {
		return "", err
	}
	dir, err := lfs.SafeJoin(s.fs.Root, v.Slug)
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		dir = resolved
	}
	return dir, nil
}

// resolve maps a validated book-relative path to its absolute path and
// refuses symlink games: a symlinked leaf, or a parent that resolves under
// a dot directory (.lumi/) or outside the book.
func (s *Service) resolve(ctx context.Context, vaultID uuid.UUID, rel string) (abs, root string, err error) {
	if err := ValidatePath(rel); err != nil {
		return "", "", err
	}
	if !Allowed(rel) {
		return "", "", ErrUnsupportedType
	}
	root, err = s.vaultDir(ctx, vaultID)
	if err != nil {
		return "", "", err
	}
	abs, err = lfs.SafeJoin(root, rel)
	if err != nil {
		return "", "", err
	}
	if fi, err := os.Lstat(abs); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return "", "", fmt.Errorf("%w: symlinked file", domain.ErrPathEscape)
	}
	if err := checkParent(root, filepath.Dir(abs)); err != nil {
		return "", "", err
	}
	return abs, root, nil
}

// checkParent resolves the deepest existing ancestor of dir and checks it
// sits inside root and under no dot directory.
func checkParent(root, dir string) error {
	cur := dir
	for {
		resolved, err := filepath.EvalSymlinks(cur)
		if err == nil {
			rel, err := filepath.Rel(root, resolved)
			if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				return fmt.Errorf("%w: parent escapes the book", domain.ErrPathEscape)
			}
			if rel == "." {
				return nil
			}
			for _, seg := range strings.Split(filepath.ToSlash(rel), "/") {
				if strings.HasPrefix(seg, ".") {
					return fmt.Errorf("%w: parent under a dot directory", domain.ErrPathEscape)
				}
			}
			return nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %v", domain.ErrPathEscape, err)
		}
		next := filepath.Dir(cur)
		if next == cur || len(next) < len(root) {
			return fmt.Errorf("%w: no existing ancestor", domain.ErrPathEscape)
		}
		cur = next
	}
}

// Exists reports whether rel names an existing regular file.
func (s *Service) Exists(ctx context.Context, vaultID uuid.UUID, rel string) (bool, error) {
	if v := folders.ForVault(ctx, vaultID); v != nil && !v.Visible(rel) {
		return false, nil // hidden = missing (docs/SPEC-ENTERPRISE.md §8.5)
	}
	abs, _, err := s.resolve(ctx, vaultID, rel)
	if err != nil {
		return false, err
	}
	fi, err := os.Lstat(abs)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !fi.Mode().IsRegular() {
		return false, fmt.Errorf("%w: %q is not a regular file", domain.ErrConflict, rel)
	}
	return true, nil
}

// PutInput is one upload.
type PutInput struct {
	Path string
	Body io.Reader
	// Exclusive: create only; an existing path yields ErrExists. Set for
	// If-None-Match: * and for callers without note.edit.
	Exclusive bool
	Actor     uuid.UUID
	IP, UA    string
}

// Put streams the body into the book: size limit, content sniff, sha256,
// atomic landing, change log + vault head, audit. created reports a new
// path.
func (s *Service) Put(ctx context.Context, vaultID uuid.UUID, in PutInput) (Info, bool, error) {
	if v := folders.ForVault(ctx, vaultID); v != nil && !v.CanWrite(in.Path) {
		return Info{}, false, folders.ErrFolderDenied // before any existence check (§8.6)
	}
	info, created, err := s.put(ctx, vaultID, in)
	if err != nil {
		return Info{}, false, err
	}
	s.recordAudit(ctx, in.Actor, vaultID, domain.ActionFilePut, in.IP, in.UA, map[string]any{
		"path": in.Path, "size": info.Size, "sha256": info.SHA256, "mime": info.MIME, "created": created,
	})
	return info, created, nil
}

// Land writes bytes received from a federation peer into the book
// (docs/SPEC-ENTERPRISE.md §14.8.4): the same path as Put (ValidatePath,
// SafeJoin, the parent check, size limit, sniff, a temp file and one
// rename, the change log and vault head), without a user, a folder view
// or a per-file audit row (the link's health counts them).
func (s *Service) Land(ctx context.Context, vaultID uuid.UUID, rel string, src io.Reader) (Info, error) {
	info, _, err := s.put(folders.WithoutView(ctx), vaultID, PutInput{Path: rel, Body: src})
	return info, err
}

// Remove deletes a file a federation peer had sent (an erasure from home,
// a sever purge) and logs the delete so clients drop cached bytes. No
// user, no folder view, no per-file audit row.
func (s *Service) Remove(ctx context.Context, vaultID uuid.UUID, rel string) error {
	_, err := s.remove(folders.WithoutView(ctx), vaultID, rel)
	return err
}

// WalkAll lists every allow-listed file of the book with its hash, at
// most max entries (an error past it), ignoring any folder view: the
// federation relay computes what a link may carry itself.
func (s *Service) WalkAll(ctx context.Context, vaultID uuid.UUID, max int) ([]Info, error) {
	out, truncated, err := s.list(folders.WithoutView(ctx), vaultID, "", max)
	if err != nil {
		return nil, err
	}
	if truncated {
		return nil, fmt.Errorf("%w: more than %d files", domain.ErrValidation, max)
	}
	return out, nil
}

func (s *Service) put(ctx context.Context, vaultID uuid.UUID, in PutInput) (Info, bool, error) {
	abs, root, err := s.resolve(ctx, vaultID, in.Path)
	if err != nil {
		return Info{}, false, err
	}
	dir := filepath.Dir(abs)
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return Info{}, false, fmt.Errorf("files: mkdir: %w", err)
	}
	// MkdirAll may have walked through a directory planted meanwhile:
	// re-check the now existing parent.
	if err := checkParent(root, dir); err != nil {
		return Info{}, false, err
	}

	tmp, err := os.CreateTemp(dir, ".lumi-upload-*")
	if err != nil {
		return Info{}, false, fmt.Errorf("files: temp: %w", err)
	}
	tmpPath := tmp.Name()
	landed := false
	defer func() {
		if !landed {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(filePerm); err != nil {
		return Info{}, false, fmt.Errorf("files: chmod: %w", err)
	}

	lr := io.LimitReader(in.Body, s.maxBytes+1)
	head := make([]byte, SniffLen)
	hn, err := io.ReadFull(lr, head)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return Info{}, false, fmt.Errorf("files: read body: %w", err)
	}
	head = head[:hn]
	if !SniffMatches(in.Path, head) {
		return Info{}, false, ErrUnsupportedType
	}
	h := sha256.New()
	w := io.MultiWriter(tmp, h)
	if _, err := w.Write(head); err != nil {
		return Info{}, false, fmt.Errorf("files: write: %w", err)
	}
	n, err := io.Copy(w, lr)
	if err != nil {
		return Info{}, false, fmt.Errorf("files: write: %w", err)
	}
	size := int64(hn) + n
	if size > s.maxBytes {
		return Info{}, false, ErrTooLarge
	}
	if err := tmp.Sync(); err != nil {
		return Info{}, false, fmt.Errorf("files: fsync: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return Info{}, false, fmt.Errorf("files: close: %w", err)
	}
	sum := hex.EncodeToString(h.Sum(nil))

	created, err := land(tmpPath, abs, in.Exclusive)
	if err != nil {
		return Info{}, false, err
	}
	landed = true
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}

	fi, err := os.Stat(abs)
	if err != nil {
		return Info{}, false, fmt.Errorf("files: stat: %w", err)
	}
	s.hashes.put(abs, fi, sum)
	mime, _ := TypeOf(in.Path)
	info := Info{Path: in.Path, Size: size, MIME: mime, SHA256: sum, UpdatedAt: fi.ModTime().UTC()}

	s.record(ctx, vaultID, domain.FileChange{Path: in.Path, Op: domain.FileOpPut, SHA256: sum, Size: size})
	if s.notify != nil {
		s.notify.FilePut(vaultID, in.Path)
	}
	return info, created, nil
}

// land moves the finished temp file to dst. Exclusive uses a hard link,
// which fails atomically when dst exists; filesystems without hard links
// fall back to check-then-rename.
func land(tmpPath, dst string, exclusive bool) (created bool, err error) {
	if exclusive {
		err := os.Link(tmpPath, dst)
		if err == nil {
			_ = os.Remove(tmpPath)
			return true, nil
		}
		if errors.Is(err, os.ErrExist) {
			return false, ErrExists
		}
		if _, serr := os.Lstat(dst); serr == nil {
			return false, ErrExists
		}
		// No hard links here: fall through to a rename.
	}
	existed := false
	if fi, err := os.Lstat(dst); err == nil {
		if !fi.Mode().IsRegular() {
			return false, fmt.Errorf("%w: destination is not a regular file", domain.ErrConflict)
		}
		existed = true
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return false, fmt.Errorf("files: rename: %w", err)
	}
	return !existed, nil
}

// Delete removes a file and logs the delete.
func (s *Service) Delete(ctx context.Context, vaultID uuid.UUID, rel string, actor uuid.UUID, ip, ua string) error {
	if v := folders.ForVault(ctx, vaultID); v != nil && !v.CanWrite(rel) {
		if !v.Visible(rel) {
			return fmt.Errorf("%w: file %q", domain.ErrNotFound, rel)
		}
		return folders.ErrFolderDenied
	}
	size, err := s.remove(ctx, vaultID, rel)
	if err != nil {
		return err
	}
	s.recordAudit(ctx, actor, vaultID, domain.ActionFileDelete, ip, ua, map[string]any{
		"path": rel, "size": size,
	})
	return nil
}

func (s *Service) remove(ctx context.Context, vaultID uuid.UUID, rel string) (int64, error) {
	abs, _, err := s.resolve(ctx, vaultID, rel)
	if err != nil {
		return 0, err
	}
	fi, err := os.Lstat(abs)
	if errors.Is(err, os.ErrNotExist) || (err == nil && !fi.Mode().IsRegular()) {
		return 0, fmt.Errorf("%w: file %q", domain.ErrNotFound, rel)
	}
	if err != nil {
		return 0, fmt.Errorf("files: stat: %w", err)
	}
	if err := os.Remove(abs); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, fmt.Errorf("%w: file %q", domain.ErrNotFound, rel)
		}
		return 0, fmt.Errorf("files: remove: %w", err)
	}
	s.hashes.drop(abs)
	s.record(ctx, vaultID, domain.FileChange{Path: rel, Op: domain.FileOpDelete})
	if s.notify != nil {
		// Erasure reaches every link that held the file (§14.8.6).
		s.notify.FileDeleted(vaultID, rel)
	}
	return fi.Size(), nil
}

// Open returns the open file, its info and the strong validator. The
// caller closes the file.
func (s *Service) Open(ctx context.Context, vaultID uuid.UUID, rel string) (*os.File, Info, error) {
	if v := folders.ForVault(ctx, vaultID); v != nil && !v.Visible(rel) {
		return nil, Info{}, fmt.Errorf("%w: file %q", domain.ErrNotFound, rel)
	}
	abs, _, err := s.resolve(ctx, vaultID, rel)
	if err != nil {
		return nil, Info{}, err
	}
	// O_NOFOLLOW-equivalent: resolve() refused a symlinked leaf; Lstat
	// after open would race, so compare the opened inode instead.
	f, err := os.Open(abs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, Info{}, fmt.Errorf("%w: file %q", domain.ErrNotFound, rel)
		}
		return nil, Info{}, fmt.Errorf("files: open: %w", err)
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, Info{}, fmt.Errorf("files: stat: %w", err)
	}
	lfi, lerr := os.Lstat(abs)
	if !fi.Mode().IsRegular() || lerr != nil || !os.SameFile(fi, lfi) {
		_ = f.Close()
		return nil, Info{}, fmt.Errorf("%w: file %q", domain.ErrNotFound, rel)
	}
	sum, err := s.hashes.sum(abs, fi, f)
	if err != nil {
		_ = f.Close()
		return nil, Info{}, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		_ = f.Close()
		return nil, Info{}, fmt.Errorf("files: seek: %w", err)
	}
	mime, _ := TypeOf(rel)
	return f, Info{Path: rel, Size: fi.Size(), MIME: mime, SHA256: sum, UpdatedAt: fi.ModTime().UTC()}, nil
}

// List walks the book for allow-listed files whose path starts with
// prefix, in path order. Hidden entries, symlinks and anything not on the
// allowlist (notes included) are skipped. truncated reports a cut at
// MaxListEntries.
func (s *Service) List(ctx context.Context, vaultID uuid.UUID, prefix string) ([]Info, bool, error) {
	return s.list(ctx, vaultID, prefix, MaxListEntries)
}

func (s *Service) list(ctx context.Context, vaultID uuid.UUID, prefix string, maxEntries int) ([]Info, bool, error) {
	if err := ValidatePrefix(prefix); err != nil {
		return nil, false, err
	}
	root, err := s.vaultDir(ctx, vaultID)
	if err != nil {
		return nil, false, err
	}
	// Walk only the prefix's directory part.
	start := root
	if i := strings.LastIndex(prefix, "/"); i > 0 {
		start, err = lfs.SafeJoin(root, prefix[:i])
		if err != nil {
			return nil, false, err
		}
		if err := checkParent(root, start); err != nil {
			return nil, false, err
		}
	}
	var out []Info
	truncated := false
	view := folders.ForVault(ctx, vaultID)
	err = filepath.WalkDir(start, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == start && errors.Is(err, os.ErrNotExist) {
				return filepath.SkipAll
			}
			return nil // unreadable entry: skip it
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if p == start {
			return nil
		}
		name := d.Name()
		if strings.HasPrefix(name, ".") {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		relOS, err := filepath.Rel(root, p)
		if err != nil {
			return nil
		}
		rel := filepath.ToSlash(relOS)
		if !strings.HasPrefix(rel, prefix) || !Allowed(rel) || ValidatePath(rel) != nil {
			return nil
		}
		if view != nil && !view.Visible(rel) {
			return nil // hidden: absent, and not counted (§8.6)
		}
		if len(out) >= maxEntries {
			truncated = true
			return filepath.SkipAll
		}
		fi, err := d.Info()
		if err != nil {
			return nil
		}
		sum, err := s.hashes.sumPath(p, fi)
		if err != nil {
			return nil
		}
		mime, _ := TypeOf(rel)
		out = append(out, Info{Path: rel, Size: fi.Size(), MIME: mime, SHA256: sum, UpdatedAt: fi.ModTime().UTC()})
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, truncated, nil
}

// record logs the change and publishes the head. Best effort: the bytes
// already landed; a lost log entry only delays other clients until their
// next full listing (TUI) or on-demand fetch (web/Apple).
func (s *Service) record(ctx context.Context, vaultID uuid.UUID, ch domain.FileChange) {
	seq, err := s.log.RecordFile(context.WithoutCancel(ctx), vaultID, ch)
	if err != nil || seq <= 0 {
		return
	}
	if s.heads != nil {
		s.heads.VaultHead(vaultID, seq)
	}
}

func (s *Service) recordAudit(ctx context.Context, userID, vaultID uuid.UUID, action, ip, ua string, payload map[string]any) {
	body, err := json.Marshal(payload)
	if err != nil {
		body = []byte(`{}`)
	}
	entry := domain.AuditEntry{Action: action, Payload: body}
	if userID != uuid.Nil {
		uid := userID
		entry.UserID = &uid
	}
	vid := vaultID
	entry.VaultID = &vid
	if ip != "" {
		entry.IP = &ip
	}
	if ua != "" {
		entry.UserAgent = &ua
	}
	_ = s.audit.Record(context.WithoutCancel(ctx), entry)
}
