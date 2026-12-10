package calendar

// Folder styles (docs/SPEC-CORES-TIPOS.md §7): `explorer.folders` of the
// book settings. A PATCH replaces the whole list after the shared
// validator (lumi-spec kindstyle.ValidateFolderStyles, vendored) accepts
// it — vault.manage only, like every book setting, never an `lpk_` agent
// (the settings route is outside the agent allowlist). Reads drop invalid
// entries one by one (kindstyle.ReadFolderStyles). A folder move or delete
// rewrites the entries on behalf of the user who moved it (§7.4): only
// keys change, never a style.

import (
	"context"
	"fmt"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/specops/kindstyle"
)

// ExplorerPatch is explorer.* in a patch. Folders replaces the list ([]
// clears it; null or absent keeps it). Entries stay raw so unknown keys
// and wrong types are refused by the validator.
type ExplorerPatch struct {
	Folders *[]map[string]any `json:"folders"`
}

// ExplorerView is explorer.* as read: the valid entries (never null).
type ExplorerView struct {
	Folders []domain.FolderStyle `json:"folders"`
}

func toEntries(list []domain.FolderStyle) []kindstyle.FolderEntry {
	out := make([]kindstyle.FolderEntry, len(list))
	for i, f := range list {
		out[i] = kindstyle.FolderEntry{Path: f.Path, Tone: f.Tone, Icon: f.Icon, Inherit: f.Inherit}
	}
	return out
}

func fromEntries(list []kindstyle.FolderEntry) []domain.FolderStyle {
	out := make([]domain.FolderStyle, len(list))
	for i, f := range list {
		out[i] = domain.FolderStyle{Path: f.Path, Tone: f.Tone, Icon: f.Icon, Inherit: f.Inherit}
	}
	return out
}

// explorerView is the read side of explorer.folders.
func explorerView(b domain.BookSettings) ExplorerView {
	v := ExplorerView{Folders: []domain.FolderStyle{}}
	if b.Explorer != nil {
		if r := kindstyle.ReadFolderStyles(toEntries(b.Explorer.Folders)); len(r) > 0 {
			v.Folders = fromEntries(r)
		}
	}
	return v
}

// patchExplorer validates and applies explorer.* (caller holds setMu).
func patchExplorer(b *domain.BookSettings, p SettingsPatch) error {
	if p.Explorer == nil || p.Explorer.Folders == nil {
		return nil
	}
	raw := *p.Explorer.Folders
	if msg := kindstyle.ValidateFolderStyles(raw); msg != "" {
		return fmt.Errorf("%w: explorer.folders: %s", domain.ErrValidation, msg)
	}
	list := make([]domain.FolderStyle, 0, len(raw))
	for _, e := range raw {
		f := domain.FolderStyle{}
		f.Path, _ = e["path"].(string)
		f.Tone, _ = e["tone"].(string)
		f.Icon, _ = e["icon"].(string)
		if v, ok := e["inherit"].(bool); ok && !v {
			off := false
			f.Inherit = &off // true is the default: not stored
		}
		list = append(list, f)
	}
	if len(list) == 0 {
		b.Explorer = nil
		return nil
	}
	b.Explorer = &domain.ExplorerSettings{Folders: list}
	return nil
}

// FolderStylePaths are the paths of a book's folder style entries (nil
// when it has none, or on a read error).
func (s *Service) FolderStylePaths(ctx context.Context, vaultID uuid.UUID) []string {
	b, err := s.store.BookSettings(ctx, vaultID)
	if err != nil || b.Explorer == nil {
		return nil
	}
	out := make([]string, len(b.Explorer.Folders))
	for i, f := range b.Explorer.Folders {
		out[i] = f.Path
	}
	return out
}

// FollowFolder rewrites explorer.folders after folder `from` moved to
// `to` (nil: deleted), §7.4. The actor moved the folder; they may lack
// vault.manage. A moved entry whose new path already has an entry is
// dropped (the destination keeps its own style).
func (s *Service) FollowFolder(ctx context.Context, vaultID, actor uuid.UUID, from string, to *string) error {
	s.setMu.Lock()
	defer s.setMu.Unlock()
	b, err := s.store.BookSettings(ctx, vaultID)
	if err != nil {
		return err
	}
	if b.Explorer == nil || len(b.Explorer.Folders) == 0 {
		return nil
	}
	before := toEntries(b.Explorer.Folders)
	out := followEntries(before, from, to)
	if out == nil {
		return nil
	}
	if len(out) == 0 {
		b.Explorer = nil
	} else {
		b.Explorer = &domain.ExplorerSettings{Folders: fromEntries(out)}
	}
	if err := s.store.SetBookSettings(ctx, vaultID, b); err != nil {
		return err
	}
	vid := vaultID
	s.record(ctx, actor, &vid, domain.ActionBookSettingsSet, map[string]any{"explorer_follow": true, "deleted": to == nil})
	if s.feed != nil {
		s.feed.VaultUpdated(vaultID, "settings")
	}
	return nil
}

// followEntries is the §7.4 rewrite; nil when nothing changed. A moved
// entry whose new path already has an entry that did not move is dropped
// (the destination keeps its own style).
func followEntries(before []kindstyle.FolderEntry, from string, to *string) []kindstyle.FolderEntry {
	after := kindstyle.RewriteFolderStyles(before, from, to)
	if to == nil {
		if len(after) == len(before) {
			return nil
		}
		return after
	}
	// a move keeps the order and the count: after[i] is before[i]
	stay := map[string]bool{}
	moved := false
	for i := range after {
		if after[i].Path == before[i].Path {
			stay[after[i].Path] = true
		} else {
			moved = true
		}
	}
	if !moved {
		return nil
	}
	out := make([]kindstyle.FolderEntry, 0, len(after))
	for i, e := range after {
		if e.Path != before[i].Path && stay[e.Path] {
			continue
		}
		out = append(out, e)
	}
	return out
}
