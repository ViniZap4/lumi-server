package notes

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
)

// The lumi-spec import vectors (spec/vectors/books-servers) run through
// the HTTP handler. They live in the umbrella's spec/ submodule, which the
// server's standalone CI does not check out: the test skips without it
// (point LUMI_SPEC_DIR at a checkout to run it anywhere).

type impVecEntry struct {
	Key           string `json:"key"`
	Path          string `json:"path"`
	Content       string `json:"content"`
	Mtime         string `json:"mtime"`
	ContentRepeat *struct {
		Unit  string `json:"unit"`
		Times int    `json:"times"`
	} `json:"content_repeat"`
}

func (e impVecEntry) entry() ImportEntry {
	c := e.Content
	if e.ContentRepeat != nil {
		c = strings.Repeat(e.ContentRepeat.Unit, e.ContentRepeat.Times)
	}
	return ImportEntry{Key: e.Key, Path: e.Path, Content: c, Mtime: e.Mtime}
}

type impVecDoc struct {
	Cases []struct {
		Name  string        `json:"name"`
		Now   string        `json:"now"`
		Setup []impVecEntry `json:"setup"`
		Steps []struct {
			Request struct {
				Job        string        `json:"job"`
				DryRun     bool          `json:"dry_run"`
				OnConflict string        `json:"on_conflict"`
				Notes      []impVecEntry `json:"notes"`
			} `json:"request"`
			Expect struct {
				HTTP    int               `json:"http"`
				Results []map[string]any  `json:"results"`
				Files   map[string]string `json:"files"`
				Absent  []string          `json:"absent"`
				Rows    []struct {
					Path      string `json:"path"`
					CreatedAt string `json:"created_at"`
					UpdatedAt string `json:"updated_at"`
				} `json:"rows"`
			} `json:"expect"`
		} `json:"steps"`
	} `json:"cases"`
}

func specVectorsDir() string {
	if d := os.Getenv("LUMI_SPEC_DIR"); d != "" {
		return filepath.Join(d, "vectors", "books-servers")
	}
	return filepath.Join("..", "..", "..", "spec", "vectors", "books-servers")
}

func TestImport_SpecVectors(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join(specVectorsDir(), "import.*.json"))
	if len(files) == 0 {
		t.Skip("no lumi-spec checkout (vectors/books-servers)")
	}
	ran := 0
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var doc impVecDoc
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		for _, c := range doc.Cases {
			t.Run(filepath.Base(file)+"/"+c.Name, func(t *testing.T) {
				f := newImportFixture(t)
				now, err := time.Parse(time.RFC3339, c.Now)
				if err != nil {
					t.Fatal(err)
				}
				f.svc.now = func() time.Time { return now }
				if len(c.Setup) > 0 {
					var es []ImportEntry
					for _, e := range c.Setup {
						es = append(es, e.entry())
					}
					f.importOK(ImportRequest{OnConflict: ImportKeepBoth, Notes: es})
				}
				for i, st := range c.Steps {
					var es []ImportEntry
					for _, e := range st.Request.Notes {
						es = append(es, e.entry())
					}
					r := f.post(ImportRequest{Job: st.Request.Job, DryRun: st.Request.DryRun, OnConflict: st.Request.OnConflict, Notes: es}, nil, "")
					at := fmt.Sprintf("step %d", i+1)
					if r.status != st.Expect.HTTP {
						t.Fatalf("%s: status %d: %s", at, r.status, r.raw)
					}
					var got struct {
						Results []map[string]any `json:"results"`
					}
					_ = json.Unmarshal(r.raw, &got)
					if len(got.Results) != len(st.Expect.Results) {
						t.Fatalf("%s: %d results, want %d: %s", at, len(got.Results), len(st.Expect.Results), r.raw)
					}
					for j, want := range st.Expect.Results {
						for k, wv := range want {
							gv := got.Results[j][k]
							switch {
							case wv == "<set>":
								if s, ok := gv.(string); !ok || s == "" {
									t.Errorf("%s result %d: %s = %v, want a set value (%v)", at, j, k, gv, got.Results[j])
								}
							case wv == "<opaque>":
								if s, _ := gv.(string); !folders.IsOpaqueID(s) || domain.IsCanvasPath(s) != domain.IsCanvasPath(st.Request.Notes[j].Path) {
									t.Errorf("%s result %d: %s = %v, want an opaque id (%v)", at, j, k, gv, got.Results[j])
								}
							case !jsonEq(gv, wv):
								t.Errorf("%s result %d: %s = %v, want %v (%v)", at, j, k, gv, wv, got.Results[j])
							}
						}
					}
					for p, want := range st.Expect.Files {
						raw, err := f.fsm.ReadNoteRaw(f.vault.Slug, p)
						if err != nil {
							t.Errorf("%s: file %q: %v", at, p, err)
						} else if string(raw) != want {
							t.Errorf("%s: file %q = %q, want %q", at, p, raw, want)
						}
					}
					for _, p := range st.Expect.Absent {
						if _, err := f.fsm.ReadNoteRaw(f.vault.Slug, p); err == nil {
							t.Errorf("%s: %q must not exist", at, p)
						}
					}
					for _, row := range st.Expect.Rows {
						n, err := f.yjs.notes.GetByPath(context.Background(), f.vault.ID, row.Path)
						if err != nil {
							t.Errorf("%s: row %q: %v", at, row.Path, err)
							continue
						}
						if n.CreatedAt.UTC().Format(time.RFC3339) != row.CreatedAt || n.UpdatedAt.UTC().Format(time.RFC3339) != row.UpdatedAt {
							t.Errorf("%s: row %q times %s / %s, want %s / %s", at, row.Path,
								n.CreatedAt.UTC().Format(time.RFC3339), n.UpdatedAt.UTC().Format(time.RFC3339), row.CreatedAt, row.UpdatedAt)
						}
					}
				}
			})
			ran++
		}
	}
	if ran < 15 {
		t.Errorf("only %d import vectors ran", ran)
	}
}
