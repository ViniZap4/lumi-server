package fs

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// NotePath returns the absolute path for a note inside the given vault.
// Enforces two boundaries: vault directory inside root, and relative path
// inside vault directory.
func (m *Manager) NotePath(slug, relativePath string) (string, error) {
	if slug == "" {
		return "", fmt.Errorf("%w: empty slug", domain.ErrValidation)
	}
	vaultDir, err := SafeJoin(m.Root, slug)
	if err != nil {
		return "", err
	}
	full, err := SafeJoin(vaultDir, relativePath)
	if err != nil {
		return "", err
	}
	return full, nil
}

// WriteNote writes a note atomically. Markdown notes get frontmatter
// rendered above body; canvas files (".canvas", SPEC-PARTE2 §6) have no
// frontmatter, so frontmatter is ignored and body is written verbatim.
func (m *Manager) WriteNote(slug, relativePath string, frontmatter map[string]any, body []byte) error {
	full, err := m.NotePath(slug, relativePath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(full), noteDirPerm); err != nil {
		return fmt.Errorf("storage/fs: ensure note dir: %w", err)
	}
	data := body
	if !domain.IsCanvasPath(relativePath) {
		if data, err = WriteFrontmatter(frontmatter, body); err != nil {
			return err
		}
	}
	if err := AtomicWrite(full, data, noteFilePerm); err != nil {
		return fmt.Errorf("storage/fs: write note: %w", err)
	}
	m.noteWritten(slug, relativePath)
	return nil
}

// ReadNote returns a note's frontmatter and body. A canvas file has no
// frontmatter: it comes back whole as the body with an empty map.
func (m *Manager) ReadNote(slug, relativePath string) (map[string]any, []byte, error) {
	full, err := m.NotePath(slug, relativePath)
	if err != nil {
		return nil, nil, err
	}
	data, err := os.ReadFile(full)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, fmt.Errorf("%w: note %q in vault %q", domain.ErrNotFound, relativePath, slug)
		}
		return nil, nil, fmt.Errorf("storage/fs: read note: %w", err)
	}
	if domain.IsCanvasPath(relativePath) {
		return map[string]any{}, data, nil
	}
	front, body, err := ParseFrontmatter(data)
	if err != nil {
		return nil, nil, err
	}
	return front, body, nil
}

func (m *Manager) DeleteNote(slug, relativePath string) error {
	full, err := m.NotePath(slug, relativePath)
	if err != nil {
		return err
	}
	if err := os.Remove(full); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: note %q in vault %q", domain.ErrNotFound, relativePath, slug)
		}
		return fmt.Errorf("storage/fs: remove note: %w", err)
	}
	return nil
}

func (m *Manager) MoveNote(slug, oldPath, newPath string) error {
	src, err := m.NotePath(slug, oldPath)
	if err != nil {
		return err
	}
	dst, err := m.NotePath(slug, newPath)
	if err != nil {
		return err
	}
	if src == dst {
		return nil
	}
	if _, err := os.Stat(src); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: note %q in vault %q", domain.ErrNotFound, oldPath, slug)
		}
		return fmt.Errorf("storage/fs: stat source: %w", err)
	}
	if _, err := os.Stat(dst); err == nil {
		return fmt.Errorf("%w: note %q already exists in vault %q", domain.ErrConflict, newPath, slug)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("storage/fs: stat dest: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(dst), noteDirPerm); err != nil {
		return fmt.Errorf("storage/fs: ensure dest dir: %w", err)
	}
	if err := os.Rename(src, dst); err != nil {
		return fmt.Errorf("storage/fs: rename note: %w", err)
	}
	m.noteWritten(slug, newPath)
	return nil
}

// WriteNoteRaw writes a note file's bytes exactly as given (frontmatter
// included, nothing re-encoded) and creates missing folders. Used by the
// batch import, which preserves the on-disk format byte for byte.
func (m *Manager) WriteNoteRaw(slug, relativePath string, data []byte) error {
	full, err := m.NotePath(slug, relativePath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(full), noteDirPerm); err != nil {
		return fmt.Errorf("storage/fs: ensure note dir: %w", err)
	}
	if err := AtomicWrite(full, data, noteFilePerm); err != nil {
		return fmt.Errorf("storage/fs: write note: %w", err)
	}
	m.noteWritten(slug, relativePath)
	return nil
}

// ReadNoteRaw returns a note file's bytes as stored. A missing file is
// domain.ErrNotFound.
func (m *Manager) ReadNoteRaw(slug, relativePath string) ([]byte, error) {
	full, err := m.NotePath(slug, relativePath)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(full)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, domain.ErrNotFound
		}
		return nil, fmt.Errorf("storage/fs: read note: %w", err)
	}
	return data, nil
}

// ReadNoteBody returns a note's body (frontmatter stripped) read from at
// most the first limit bytes of the file: the issue index's bounded task
// scan (docs/SPEC-QUADRO-VIVO.md §6.3). A missing file is
// domain.ErrNotFound.
func (m *Manager) ReadNoteBody(slug, relativePath string, limit int) ([]byte, error) {
	full, err := m.NotePath(slug, relativePath)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(full)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, domain.ErrNotFound
		}
		return nil, fmt.Errorf("storage/fs: read note body: %w", err)
	}
	defer f.Close()
	buf := make([]byte, limit)
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, fmt.Errorf("storage/fs: read note body: %w", err)
	}
	buf = buf[:n]
	if !startsWithFrontmatter(buf) {
		return buf, nil
	}
	_, body, perr := ParseFrontmatter(buf)
	if perr != nil {
		return buf, nil
	}
	return body, nil
}

// Frontmatter read bounds (SPEC-PROJECTS-V2 §3.5): indexers read the first
// 8 KiB; a block that does not close within it is read once up to 64 KiB;
// past that the note counts as having none.
const (
	frontReadLimit    = 8 << 10
	frontReadMaxLimit = 64 << 10
)

// ReadFrontmatter returns a note's frontmatter without reading its body:
// at most the first 8 KiB (64 KiB when the block is longer). A canvas, a
// file without a block, one whose block does not close in 64 KiB and a
// missing file yield an empty map ("oversized" is not an error here: the
// index just does not hold the note).
func (m *Manager) ReadFrontmatter(slug, relativePath string) (map[string]any, error) {
	if domain.IsCanvasPath(relativePath) {
		return map[string]any{}, nil
	}
	full, err := m.NotePath(slug, relativePath)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(full)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: note %q in vault %q", domain.ErrNotFound, relativePath, slug)
		}
		return nil, fmt.Errorf("storage/fs: read frontmatter: %w", err)
	}
	defer f.Close()
	buf := make([]byte, frontReadLimit)
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, fmt.Errorf("storage/fs: read frontmatter: %w", err)
	}
	buf = buf[:n]
	if !startsWithFrontmatter(buf) {
		return map[string]any{}, nil
	}
	closes := func(b []byte) bool {
		return bytes.Contains(b[len(frontmatterDelim):], []byte("\n"+frontmatterDelim))
	}
	if !closes(buf) && n == frontReadLimit {
		more := make([]byte, frontReadMaxLimit-frontReadLimit)
		k, merr := io.ReadFull(f, more)
		if merr != nil && !errors.Is(merr, io.EOF) && !errors.Is(merr, io.ErrUnexpectedEOF) {
			return nil, fmt.Errorf("storage/fs: read frontmatter: %w", merr)
		}
		buf = append(buf, more[:k]...)
	}
	if !closes(buf) {
		return map[string]any{}, nil
	}
	front, _, perr := ParseFrontmatter(buf)
	if perr != nil {
		return map[string]any{}, nil
	}
	return front, nil
}
