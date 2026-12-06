package fs

import (
	"errors"
	"fmt"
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
