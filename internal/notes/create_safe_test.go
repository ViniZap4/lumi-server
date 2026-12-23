package notes

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
	"github.com/ViniZap4/lumi-server/internal/storage/fs"
)

// Creates of one name at the same time are as many notes, each with its own
// text, by POST and by import.
func TestCreate_TogetherEachKeepsItsText(t *testing.T) {
	f := newCRDTFixture(t)
	ctx := context.Background()
	var wg sync.WaitGroup
	for i := range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			text := fmt.Sprint("text ", i)
			if i%3 == 0 {
				resp, err := f.svc.Import(ctx, f.vault.ID, ImportCaller{UserID: uuid.New(), CanEdit: true},
					ImportRequest{Notes: []ImportEntry{{Key: text, Path: "igual.md", Content: text}}})
				if err != nil || len(resp.Results) != 1 || resp.Results[0].Status != ImportCreated {
					t.Errorf("import: %+v %v", resp, err)
				}
				return
			}
			if _, err := f.svc.Create(ctx, f.vault.ID, CreateInput{Title: "Igual", Body: text}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	list, err := f.svc.List(ctx, f.vault.ID, 50, 0)
	if err != nil || len(list) != 12 {
		t.Fatalf("%d notes, %v", len(list), err)
	}
	paths, texts := map[string]bool{}, map[string]bool{}
	for _, n := range list {
		paths[n.Path], texts[f.diskBody(t, n)] = true, true
	}
	if len(paths) != 12 || len(texts) != 12 {
		t.Errorf("%d paths, %d texts: %v", len(paths), len(texts), texts)
	}
}

// overtakenRepo brings another note to the path of each new one before its
// row, as a move or another server can, and refuses the row.
type overtakenRepo struct {
	*fakeNoteRepo
	arrive func(path string)
}

func (r *overtakenRepo) Upsert(_ context.Context, n domain.Note) (int64, error) {
	r.arrive(n.Path)
	return 0, domain.ErrConflict
}

// The file of a path that has a row is never deleted by the create that lost;
// without a row it goes.
func TestCreate_LoserNeverDeletesAnothersFile(t *testing.T) {
	const theirs = "their text"
	for name, create := range map[string]func(*crdtFixture) error{
		"post": func(f *crdtFixture) error {
			_, err := f.svc.Create(context.Background(), f.vault.ID, CreateInput{Title: "a", Body: "mine"})
			return err
		},
		"ops": func(f *crdtFixture) error {
			_, err := f.svc.createForOp(context.Background(), f.vault.ID, "a.md", "", nil, OpsCaller{UserID: uuid.New()})
			return err
		},
		"import": func(f *crdtFixture) error {
			resp, err := f.svc.Import(context.Background(), f.vault.ID, ImportCaller{UserID: uuid.New(), CanEdit: true},
				ImportRequest{Notes: []ImportEntry{{Key: "k", Path: "a.md", Content: "mine"}}})
			if err != nil {
				return err
			}
			if resp.Results[0].Status == ImportSkipped {
				return domain.ErrConflict
			}
			return nil
		},
	} {
		for _, arrives := range []bool{true, false} {
			t.Run(fmt.Sprint(name, " arrives=", arrives), func(t *testing.T) {
				f := newCRDTFixture(t)
				inner := f.svc.rawNotes.(*fakeNoteRepo)
				repo := &overtakenRepo{fakeNoteRepo: inner, arrive: func(path string) {
					if !arrives {
						return
					}
					if _, err := inner.Upsert(context.Background(), domain.Note{ID: "theirs", VaultID: f.vault.ID, Path: path}); err != nil {
						t.Error(err)
					}
					if err := f.fsm.WriteNoteRaw(f.vault.Slug, path, []byte(theirs)); err != nil {
						t.Error(err)
					}
				}}
				f.svc.rawNotes, f.svc.notes = repo, viewRepo{inner: repo}
				if err := create(f); !errors.Is(err, domain.ErrConflict) {
					t.Fatalf("err = %v", err)
				}
				got, err := f.fsm.ReadNoteRaw(f.vault.Slug, "a.md")
				if arrives && (err != nil || string(got) != theirs) {
					t.Errorf("their file: %q %v", got, err)
				}
				if !arrives && !errors.Is(err, domain.ErrNotFound) {
					t.Errorf("a file without a note stays: %q %v", got, err)
				}
			})
		}
	}
}

// A create does not wait for ever, writes nothing when it gives up, and the
// next one goes on.
func TestCreate_GivesUpWaiting(t *testing.T) {
	f := newCRDTFixture(t)
	unlock, err := f.svc.lockCreate(context.Background(), f.vault.ID)
	if err != nil {
		t.Fatal(err)
	}
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	f.svc.createWait = time.Minute
	if _, err := f.svc.Create(ended, f.vault.ID, CreateInput{Title: "a"}); !errors.Is(err, errCreateBusy) {
		t.Errorf("the request ended: %v", err)
	}
	f.svc.createWait = 20 * time.Millisecond
	if _, err := f.svc.Create(context.Background(), f.vault.ID, CreateInput{Title: "a"}); !errors.Is(err, errCreateBusy) {
		t.Errorf("waited long enough: %v", err)
	}
	resp, ierr := f.svc.Import(context.Background(), f.vault.ID, ImportCaller{UserID: uuid.New()},
		ImportRequest{Notes: []ImportEntry{{Key: "k", Path: "a.md", Content: "x"}, {Key: "l", Path: "b.md", Content: "y"}}})
	if ierr != nil || len(resp.Results) != 2 {
		t.Fatalf("import: %+v %v", resp, ierr)
	}
	for _, r := range resp.Results {
		if r.Status != ImportSkipped || r.Error != codeUnavailable {
			t.Errorf("import: %+v", r)
		}
	}
	// One wait for the whole batch, not one for each entry.
	f.svc.createWait = 300 * time.Millisecond
	var many []ImportEntry
	for i := range 20 {
		many = append(many, ImportEntry{Key: fmt.Sprint("m", i), Path: fmt.Sprint("m", i, ".md"), Content: "x"})
	}
	start := time.Now()
	if _, ierr := f.svc.Import(context.Background(), f.vault.ID, ImportCaller{UserID: uuid.New()}, ImportRequest{Notes: many}); ierr != nil {
		t.Error(ierr)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("20 entries waited %v", took)
	}
	if list, err := f.svc.List(context.Background(), f.vault.ID, 10, 0); err != nil || len(list) != 0 {
		t.Errorf("%d notes, %v", len(list), err)
	}
	unlock()
	unlock() // twice is once
	for range 2 {
		if _, err := f.svc.Create(context.Background(), f.vault.ID, CreateInput{Title: "a"}); err != nil {
			t.Error(err)
		}
	}

	app := fiber.New()
	app.Get("/", func(c *fiber.Ctx) error { return mapErr(c, fmt.Errorf("create: %w", errCreateBusy)) })
	r, err := app.Test(httptest.NewRequest(http.MethodGet, "/", nil))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusServiceUnavailable || opStatus(codeUnavailable) != http.StatusServiceUnavailable {
		t.Errorf("answers %d and %d", r.StatusCode, opStatus(codeUnavailable))
	}
}

// Two canvases of one name in different folders are two canvases, and each is
// known again by its path. No id has a "/": no route of a note accepts one.
func TestImport_CanvasIDs(t *testing.T) {
	f := newCRDTFixture(t)
	const a, b = `{"nodes":[],"edges":[]}`, `{"nodes":[],"edges":[],"b":1}`
	run := func(policy string, entries ...ImportEntry) []ImportResult {
		t.Helper()
		resp, err := f.svc.Import(context.Background(), f.vault.ID, ImportCaller{UserID: uuid.New(), CanEdit: true},
			ImportRequest{OnConflict: policy, Notes: entries})
		if err != nil {
			t.Fatal(err)
		}
		return resp.Results
	}
	first := run(ImportOverwrite,
		ImportEntry{Key: "1", Path: "boards/x.canvas", Content: a}, ImportEntry{Key: "2", Path: "x.canvas", Content: b})
	if r := first[0]; r.Status != ImportCreated || !opaqueCanvasID(r.NoteID) {
		t.Errorf("in a folder: %+v", r)
	}
	if r := first[1]; r.Status != ImportCreated || r.NoteID != "x.canvas" {
		t.Errorf("at the root: %+v", r)
	}
	for i, r := range run(ImportOverwrite,
		ImportEntry{Key: "3", Path: "boards/x.canvas", Content: a}, ImportEntry{Key: "4", Path: "x.canvas", Content: b}) {
		if r.Status != ImportExists || r.NoteID != first[i].NoteID {
			t.Errorf("again: %+v", r)
		}
	}
	if r := run(ImportKeepBoth, ImportEntry{Key: "5", Path: "boards/x.canvas", Content: b})[0]; r.Status != ImportCreated ||
		r.Path != "boards/x (importado).canvas" || !opaqueCanvasID(r.NoteID) {
		t.Errorf("both kept: %+v", r)
	}
	// At the root the id is the file name to the letter, or opaque.
	for _, r := range run(ImportKeepBoth, ImportEntry{Key: "6", Path: "x.canvas", Content: a},
		ImportEntry{Key: "7", Path: "Meu Plano.canvas", Content: a}, ImportEntry{Key: "8", Path: "Y.canvas", Content: a}) {
		if r.Status != ImportCreated || !opaqueCanvasID(r.NoteID) {
			t.Errorf("another name at the root: %+v", r)
		}
	}
	if got := f.rawFile(t, "boards/x.canvas"); got != a {
		t.Errorf("boards/x.canvas = %q", got)
	}
}

// A dry run does not name an id that the real run would not give.
func TestImport_DryRunNamesNoRandomID(t *testing.T) {
	f := newImportFixture(t)
	const a, b = `{"nodes":[],"edges":[]}`, `{"nodes":[],"edges":[],"b":1}`
	raw := func(dry bool, entries ...ImportEntry) (out struct {
		Results []map[string]any `json:"results"`
	}) {
		t.Helper()
		r := f.post(ImportRequest{DryRun: dry, OnConflict: ImportSkip, Notes: entries}, nil, "")
		if err := json.Unmarshal(r.raw, &out); err != nil || r.status != 200 || len(out.Results) != len(entries) {
			t.Fatalf("%d %v: %s", r.status, err, r.raw)
		}
		return out
	}
	entries := []ImportEntry{ent("1", "sub/x.canvas", a), ent("2", "sub/x.canvas", a), ent("3", "sub/x.canvas", b),
		ent("4", "x.canvas", a), ent("5", "nota.md", "n\n")}
	got := raw(true, entries...).Results
	for i, want := range []struct {
		status string
		id     any
	}{{ImportCreated, nil}, {ImportExists, nil}, {ImportConflicted, nil}, {ImportCreated, "x.canvas"}, {ImportCreated, "nota"}} {
		id, named := got[i]["note_id"]
		if got[i]["status"] != want.status || !named || id != want.id {
			t.Errorf("entry %d: %v, want %s with note_id %v", i+1, got[i], want.status, want.id)
		}
	}
	if c, _ := got[2]["conflict"].(map[string]any); c == nil || c["other_note_id"] != nil || c["other_path"] != "sub/x.canvas" {
		t.Errorf("conflict: %v", got[2]["conflict"])
	}
	got = raw(false, entries...).Results
	first, _ := got[0]["note_id"].(string)
	if !opaqueCanvasID(first) || got[1]["note_id"] != first || got[2]["note_id"] != first {
		t.Errorf("the real run: %v", got)
	}
	// A note that is there has its id, in a dry run too.
	if got = raw(true, ent("6", "sub/x.canvas", b)).Results; got[0]["note_id"] != first {
		t.Errorf("afterwards: %v, want %s", got[0], first)
	}
}

// After fifty notes of one name in different folders, the next gets an opaque
// id, not a refusal.
func TestNewNoteID_ManyOfOneName(t *testing.T) {
	f := newCRDTFixture(t)
	ctx := context.Background()
	for i := range 50 {
		if _, err := f.svc.createForOp(ctx, f.vault.ID, fmt.Sprintf("d%d/ata.md", i), "", nil, OpsCaller{UserID: uuid.New()}); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{"mais/ata.md", "mais/ata.canvas"} {
		n, err := f.svc.createForOp(ctx, f.vault.ID, path, "", nil, OpsCaller{UserID: uuid.New()})
		if err != nil {
			t.Fatal(err)
		}
		if !folders.IsOpaqueID(n.ID) {
			t.Errorf("%s has the id %q", path, n.ID)
		}
	}
}

func opaqueCanvasID(id string) bool {
	return folders.IsOpaqueID(id) && strings.HasSuffix(id, domain.NoteExtCanvas)
}

// A canvas that /ops makes in a folder never has an id that a terminal would
// take for that of a new file at the root. The one made there next, by /ops or
// POST, has its own name.
func TestOps_CanvasInAFolderLeavesTheRootNameFree(t *testing.T) {
	f := newCRDTFixture(t)
	ctx := context.Background()
	who := OpsCaller{UserID: uuid.New()}
	create := func(path string) string {
		t.Helper()
		n, err := f.svc.createForOp(ctx, f.vault.ID, path, domain.NoteKindCanvas, nil, who)
		if err != nil {
			t.Fatal(err)
		}
		return n.ID
	}
	for _, path := range []string{"sub/mapa.canvas", "sub/deep/mapa.canvas", "Mapa Novo.canvas"} {
		if id := create(path); !opaqueCanvasID(id) {
			t.Errorf("%s has the id %q", path, id)
		}
	}
	if id := create("mapa.canvas"); id != "mapa.canvas" {
		t.Errorf("at the root by /ops: %q", id)
	}
	n, err := f.svc.Create(ctx, f.vault.ID, CreateInput{Title: "Mapa Novo", Kind: domain.NoteKindCanvas})
	if err != nil || n.ID != "mapa-novo.canvas" || n.Path != n.ID {
		t.Errorf("at the root by POST: %q at %q, %v", n.ID, n.Path, err)
	}
	// The name is taken by a canvas that moved away with it.
	if _, err := f.svc.Update(ctx, f.vault.ID, "mapa.canvas", UpdateInput{Path: ptr("sub/outro.canvas")}); err != nil {
		t.Fatal(err)
	}
	if id := create("mapa.canvas"); !opaqueCanvasID(id) {
		t.Errorf("the name of a canvas that moved: %q", id)
	}
}

// movedRepo moves the note to another path once an import found it.
type movedRepo struct {
	*fakeNoteRepo
	t   *testing.T
	fsm *fs.Manager
	v   domain.Vault
}

func (r *movedRepo) GetByPath(ctx context.Context, vaultID uuid.UUID, path string) (domain.Note, error) {
	n, err := r.fakeNoteRepo.GetByPath(ctx, vaultID, path)
	if err == nil && path == "a.md" {
		to := n
		to.Path = "b.md"
		if _, err := r.fakeNoteRepo.Upsert(ctx, to); err != nil {
			r.t.Error(err)
		}
		if err := r.fsm.MoveNote(r.v.Slug, "a.md", "b.md"); err != nil {
			r.t.Error(err)
		}
	}
	return n, err
}

func TestImport_OverwriteOfANoteThatMoved(t *testing.T) {
	f := newCRDTFixture(t)
	ctx := context.Background()
	if _, err := f.svc.Create(ctx, f.vault.ID, CreateInput{Title: "a", Body: "old"}); err != nil {
		t.Fatal(err)
	}
	repo := &movedRepo{fakeNoteRepo: f.svc.rawNotes.(*fakeNoteRepo), t: t, fsm: f.fsm, v: f.vault}
	f.svc.rawNotes, f.svc.notes = repo, viewRepo{inner: repo}
	resp, ierr := f.svc.Import(ctx, f.vault.ID, ImportCaller{UserID: uuid.New(), CanEdit: true},
		ImportRequest{OnConflict: ImportOverwrite, Notes: []ImportEntry{{Key: "k", Path: "a.md", Content: "---\nid: outro\n---\n\nnew\n"}}})
	if ierr != nil || resp.Results[0].Status != ImportSkipped || resp.Results[0].Error != codeUnavailable {
		t.Fatalf("%+v %v", resp, ierr)
	}
	if _, err := f.fsm.ReadNoteRaw(f.vault.Slug, "a.md"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("a file at the old path: %v", err)
	}
	if n, err := repo.GetByPath(ctx, f.vault.ID, "b.md"); err != nil || !bytes.Contains([]byte(f.diskBody(t, n)), []byte("old")) {
		t.Errorf("the note changed: %+v %v", n, err)
	}
}
