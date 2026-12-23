package calendar

import (
	"testing"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
)

func hiddenView(prefixes ...string) *folders.View {
	var rules []*folders.Rule
	for _, p := range prefixes {
		rules = append(rules, &folders.Rule{ID: uuid.New(), Prefix: p, PrefixFold: folders.Fold(p)})
	}
	return folders.Compile(uuid.New(), folders.Subject{User: uuid.New()}, true, true, rules)
}

// TestSettingsACL_HiddenTemplateRefused: somebody who cannot see a folder
// cannot make a note in it a template, by path or by a bare name of a
// hidden templates folder (docs/SPEC-ENTERPRISE.md §8.5).
func TestSettingsACL_HiddenTemplateRefused(t *testing.T) {
	v := hiddenView("RH/", "Ocultos/")
	hiddenTF := SettingsView{Templates: domain.TemplatesSettings{Folder: "Ocultos"}}
	openTF := SettingsView{Templates: domain.TemplatesSettings{Folder: "Modelos"}}
	for _, c := range []struct {
		name, template string
		cur            SettingsView
		ok             bool
	}{
		{"path", "RH/Plano.md", openTF, false},
		{"without extension", "RH/Plano", openTF, false},
		{"slashes and spaces", " /rh/Plano ", openTF, false},
		{"bare in a hidden folder", "Dia", hiddenTF, false},
		{"bare in an open folder", "Dia", openTF, true},
		{"open path", "Modelos/Dia.md", hiddenTF, true},
		{"none", "", openTF, true},
	} {
		if got := guardPatch(v, c.cur, &SettingsPatch{Daily: &domain.DailySettings{Folder: "Diário", Template: c.template}}); got != c.ok {
			t.Errorf("daily, %s: %v", c.name, got)
		}
		rules := []domain.FolderRule{{Folder: "Atas", Template: c.template}}
		if got := guardPatch(v, c.cur, &SettingsPatch{Rules: &rules}); got != c.ok {
			t.Errorf("rule, %s: %v", c.name, got)
		}
	}
	// Default templates folder, hidden.
	if guardPatch(hiddenView("Modelos/"), SettingsView{}, &SettingsPatch{Daily: &domain.DailySettings{Template: "Dia"}}) {
		t.Error("bare name in the hidden default folder")
	}
}

// TestSettingsACL_HiddenDailyTemplateKept: a hidden daily template is blank
// on read, survives being sent back blank, and cannot be replaced.
func TestSettingsACL_HiddenDailyTemplateKept(t *testing.T) {
	for _, c := range []struct{ name, template string }{{"path", "RH/Plano.md"}, {"bare", "Dia"}} {
		v := hiddenView("RH/", "Modelos/")
		rule := domain.FolderRule{Folder: "Atas", Template: c.template}
		cur := SettingsView{Daily: domain.DailySettings{Folder: "Diário", Format: "YYYY-MM-DD", Template: c.template},
			Templates: domain.TemplatesSettings{Folder: "Modelos"}, Rules: []domain.FolderRule{rule}}
		seen := filterSettings(v, cur)
		if seen.Daily.Template != "" || seen.Daily.Folder != "Diário" || len(seen.Rules) != 0 || cur.Daily.Template != c.template {
			t.Fatalf("%s read: %+v", c.name, seen)
		}
		back := seen.Daily
		back.Format = "DD-MM-YYYY"
		p := SettingsPatch{Daily: &back, Rules: &seen.Rules}
		if !guardPatch(v, cur, &p) || p.Daily.Template != c.template || p.Daily.Format != "DD-MM-YYYY" || len(*p.Rules) != 1 || (*p.Rules)[0] != rule {
			t.Fatalf("%s sent back blank: %+v", c.name, p)
		}
		if guardPatch(v, cur, &SettingsPatch{Daily: &domain.DailySettings{Folder: "Diário", Template: "Abertos/Dia.md"}}) {
			t.Fatalf("%s: a hidden template was replaced", c.name)
		}
	}
	// Who sees everything is not touched.
	cur := SettingsView{Daily: domain.DailySettings{Template: "RH/Plano.md"}}
	if got := filterSettings(hiddenView(), cur); got.Daily.Template != "RH/Plano.md" {
		t.Fatalf("unrestricted: %+v", got)
	}
}
