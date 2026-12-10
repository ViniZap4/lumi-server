package calendar

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/specops/kindstyle"
)

func folderPatch(t *testing.T, raw string) SettingsPatch {
	t.Helper()
	var list []map[string]any
	if err := json.Unmarshal([]byte(raw), &list); err != nil {
		t.Fatal(err)
	}
	return SettingsPatch{Explorer: &ExplorerPatch{Folders: &list}}
}

// explorer.folders: validated on write (the whole list refused), read
// back clean, rewritten by folder moves and deletes (SPEC-CORES-TIPOS §7).
func TestSettings_FolderStyles(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	v, err := f.svc.Settings(ctx, f.bookA)
	if err != nil || v.Explorer.Folders == nil || len(v.Explorer.Folders) != 0 {
		t.Fatalf("default explorer %+v %v", v.Explorer, err)
	}
	v, err = f.svc.UpdateSettings(ctx, f.user, f.bookA, folderPatch(t,
		`[{"path":"Projetos","tone":"primary","icon":"folder.star"},{"path":"Projetos/Web","icon":"folder.code"},{"path":"Diário","tone":"info","inherit":false},{"path":"Trabalho","tone":"accent"}]`))
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Explorer.Folders) != 4 || v.Explorer.Folders[2].Inherit == nil || *v.Explorer.Folders[2].Inherit {
		t.Fatalf("stored %+v", v.Explorer.Folders)
	}
	for i, bad := range []string{
		`[{"path":"A","tone":"#ff0000"}]`,
		`[{"path":"A","icon":"star"}]`,
		`[{"path":"A"}]`,
		`[{"path":"/A","tone":"info"}]`,
		`[{"path":".lumi","tone":"info"}]`,
		`[{"path":"A","tone":"info"},{"path":"A","icon":"folder"}]`,
		`[{"path":"A","tone":"info","inherit":"no"}]`,
		`[{"path":"A","tone":"info","color":"x"}]`,
	} {
		if _, err := f.svc.UpdateSettings(ctx, f.user, f.bookA, folderPatch(t, bad)); !errors.Is(err, domain.ErrValidation) {
			t.Fatalf("bad %d accepted: %v", i, err)
		}
	}

	// Projetos moved onto Trabalho: Trabalho keeps its own entry, the
	// subfolder entry follows.
	to := "Trabalho"
	if err := f.svc.FollowFolder(ctx, f.bookA, f.user, "Projetos", &to); err != nil {
		t.Fatal(err)
	}
	v, _ = f.svc.Settings(ctx, f.bookA)
	got, _ := json.Marshal(v.Explorer.Folders)
	if string(got) != `[{"path":"Trabalho/Web","icon":"folder.code"},{"path":"Diário","tone":"info","inherit":false},{"path":"Trabalho","tone":"accent"}]` {
		t.Fatalf("after move %s", got)
	}
	if err := f.svc.FollowFolder(ctx, f.bookA, f.user, "Diário", nil); err != nil {
		t.Fatal(err)
	}
	if paths := f.svc.FolderStylePaths(ctx, f.bookA); len(paths) != 2 {
		t.Fatalf("after delete %v", paths)
	}
	// [] clears
	v, err = f.svc.UpdateSettings(ctx, f.user, f.bookA, folderPatch(t, `[]`))
	if err != nil || len(v.Explorer.Folders) != 0 || f.svc.FolderStylePaths(ctx, f.bookA) != nil {
		t.Fatalf("cleared %+v %v", v.Explorer, err)
	}
}

// The vendored kindstyle (scripts/sync-spec.sh) answers the spec's
// folder vectors: validation verdicts and the rename rewrite.
func TestVendoredKindstyleVectors(t *testing.T) {
	raw, err := os.ReadFile("../specops/testdata/kindstyle/tone.cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		Validate []struct {
			Name    string           `json:"name"`
			Folders []map[string]any `json:"folders"`
			OK      bool             `json:"ok"`
		} `json:"validate_folders"`
		Rewrite []struct {
			Name    string                  `json:"name"`
			Folders []kindstyle.FolderEntry `json:"folders"`
			From    string                  `json:"from"`
			To      *string                 `json:"to"`
			Expect  []kindstyle.FolderEntry `json:"expect"`
		} `json:"rewrite"`
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	for _, x := range c.Validate {
		if (kindstyle.ValidateFolderStyles(x.Folders) == "") != x.OK {
			t.Errorf("validate/%s: want ok=%v", x.Name, x.OK)
		}
	}
	for _, x := range c.Rewrite {
		a, _ := json.Marshal(kindstyle.RewriteFolderStyles(x.Folders, x.From, x.To))
		b, _ := json.Marshal(x.Expect)
		if string(a) != string(b) {
			t.Errorf("rewrite/%s: %s, want %s", x.Name, a, b)
		}
	}
	if len(c.Validate) == 0 || len(c.Rewrite) == 0 {
		t.Fatal("no vectors")
	}
}
