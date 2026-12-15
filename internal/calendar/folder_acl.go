package calendar

import (
	"strings"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
)

// Book settings under restricted folders (docs/SPEC-ENTERPRISE.md §8.5):
// path-bearing keys under a prefix the reader cannot see are omitted on
// read; a write cannot add or change them, and keeps the hidden entries
// it could not see.

func folderHidden(v *folders.View, folder string) bool {
	f := strings.Trim(strings.TrimSpace(folder), "/")
	return f != "" && !v.Visible(f+"/")
}

// filterSettings removes what the view hides.
func filterSettings(v *folders.View, s SettingsView) SettingsView {
	if !v.Restricted() {
		return s
	}
	if folderHidden(v, s.Daily.Folder) {
		s.Daily.Folder, s.Daily.Template = "", ""
	}
	if folderHidden(v, s.Templates.Folder) {
		s.Templates.Folder = ""
	}
	rules := make([]domain.FolderRule, 0, len(s.Rules))
	for _, r := range s.Rules {
		if !folderHidden(v, r.Folder) && !folderHidden(v, r.Template) {
			rules = append(rules, r)
		}
	}
	s.Rules = rules
	pf := &s.Projects.Folders
	for _, f := range []*string{&pf.Projects, &pf.Issues, &pf.Cycles, &pf.Releases} {
		if folderHidden(v, *f) {
			*f = ""
		}
	}
	styles := make([]domain.FolderStyle, 0, len(s.Explorer.Folders))
	for _, f := range s.Explorer.Folders {
		if !folderHidden(v, f.Path) {
			styles = append(styles, f)
		}
	}
	s.Explorer.Folders = styles
	return s
}

// guardPatch refuses a patch that names a hidden folder and merges back
// the hidden entries of replace-all lists. ok=false: folder_denied.
func guardPatch(v *folders.View, cur SettingsView, p *SettingsPatch) bool {
	if !v.Restricted() {
		return true
	}
	if p.Daily != nil && (folderHidden(v, p.Daily.Folder) || folderHidden(v, cur.Daily.Folder) && p.Daily.Folder != cur.Daily.Folder) {
		return false
	}
	if p.Templates != nil && (folderHidden(v, p.Templates.Folder) || folderHidden(v, cur.Templates.Folder) && p.Templates.Folder != cur.Templates.Folder) {
		return false
	}
	if p.Rules != nil {
		next := make([]domain.FolderRule, 0, len(*p.Rules))
		for _, r := range *p.Rules {
			if folderHidden(v, r.Folder) || folderHidden(v, r.Template) {
				return false
			}
			next = append(next, r)
		}
		for _, r := range cur.Rules {
			if folderHidden(v, r.Folder) || folderHidden(v, r.Template) {
				next = append(next, r)
			}
		}
		p.Rules = &next
	}
	if p.Projects != nil && p.Projects.Folders != nil {
		nf, cf := *p.Projects.Folders, cur.Projects.Folders
		pairs := [][2]string{{nf.Projects, cf.Projects}, {nf.Issues, cf.Issues}, {nf.Cycles, cf.Cycles}, {nf.Releases, cf.Releases}}
		for _, pr := range pairs {
			if folderHidden(v, pr[0]) || folderHidden(v, pr[1]) && pr[0] != pr[1] {
				return false
			}
		}
	}
	if p.Explorer != nil && p.Explorer.Folders != nil {
		next := make([]map[string]any, 0, len(*p.Explorer.Folders))
		for _, e := range *p.Explorer.Folders {
			if path, _ := e["path"].(string); folderHidden(v, path) {
				return false
			}
			next = append(next, e)
		}
		for _, f := range cur.Explorer.Folders {
			if folderHidden(v, f.Path) {
				m := map[string]any{"path": f.Path}
				if f.Tone != "" {
					m["tone"] = f.Tone
				}
				if f.Icon != "" {
					m["icon"] = f.Icon
				}
				if f.Inherit != nil {
					m["inherit"] = *f.Inherit
				}
				next = append(next, m)
			}
		}
		p.Explorer.Folders = &next
	}
	return true
}
