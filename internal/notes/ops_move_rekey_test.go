package notes

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/rs/zerolog"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
	"github.com/ViniZap4/lumi-server/internal/wsync"
)

// restrict makes RH/ a restricted folder the caller may write to and not
// manage, with a Move that re-keys as pg.FolderStore does.
func (f *opsFixture) restrict(onMove func(newID string)) {
	uid := f.user
	rule := &folders.Rule{ID: uuid.New(), VaultID: f.vault.ID, Prefix: "RH/", PrefixFold: folders.Fold("RH/"),
		ACL: []folders.ACL{{SubjectKind: folders.SubjectUser, SubjectID: &uid, Level: folders.Write}}}
	rules := []*folders.Rule{rule}
	f.views = map[uuid.UUID]*folders.View{f.user: folders.Compile(f.vault.ID, folders.Subject{User: f.user}, true, true, rules)}
	repo := f.svc.rawNotes.(*fakeNoteRepo)
	f.svc.SetFolders(FolderDeps{
		Rules: func(context.Context, uuid.UUID) ([]*folders.Rule, error) { return rules, nil },
		Move: func(_ context.Context, v, _ uuid.UUID, _ []folders.RuleMove, moves []folders.NoteMove, _ *domain.AuditEntry) (int64, error) {
			for _, m := range moves {
				repo.mu.Lock()
				for i, n := range repo.byVault[v] {
					if n.ID == m.ID {
						n.ID, n.Path, n.Title = m.NewID, m.To, m.Title
						repo.byVault[v][i] = n
					}
				}
				repo.mu.Unlock()
				y := f.yjs.memYjs
				y.mu.Lock()
				y.snaps[yk(v, m.NewID)], y.updates[yk(v, m.NewID)] = y.snaps[yk(v, m.ID)], y.updates[yk(v, m.ID)]
				delete(y.snaps, yk(v, m.ID))
				delete(y.updates, yk(v, m.ID))
				y.mu.Unlock()
			}
			if onMove != nil {
				onMove(moves[0].NewID)
			}
			return 1, nil
		},
	})
}

// The move into the folder is done and the note's own links cannot be written:
// the note goes back, although its mover may not take notes out of the folder.
func TestOps_MoveIntoRestrictedFolderPutBackWhenItsEditsFail(t *testing.T) {
	f := newOpsFixture(t)
	f.mkNote("Docs/Alvo.md", "alvo\n")
	n := f.mkNote("Docs/Texto.md", "Ver [a](<Alvo.md>)\n")
	fail := func(err error) {
		f.yjs.memYjs.mu.Lock()
		defer f.yjs.memYjs.mu.Unlock()
		f.yjs.memYjs.appendErr = err
	}
	f.restrict(func(string) { fail(errors.New("database is away")) })
	r := f.ops(map[string]any{"ops": []any{op("note.move", "", map[string]any{"path": "Docs/Texto.md", "to": "RH/"})}})
	fail(nil)
	if r.status < 500 {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	ctx := context.Background()
	back, err := f.svc.notes.GetByPath(ctx, f.vault.ID, "Docs/Texto.md")
	if err != nil {
		t.Fatalf("the note is not back: %v", err)
	}
	if !folders.IsOpaqueID(back.ID) || back.ID == n.ID || back.CRDTEpoch != n.CRDTEpoch {
		t.Errorf("back as %+v", back)
	}
	if _, err := f.svc.notes.GetByPath(ctx, f.vault.ID, "RH/Texto.md"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("still in the folder: %v", err)
	}
	if _, body := f.disk(back); !strings.Contains(body, "[a](<Alvo.md>)") {
		t.Errorf("text %q", body)
	}
	// It can be tried again.
	f.restrict(nil)
	if r := f.ops(map[string]any{"ops": []any{op("note.move", "", map[string]any{"path": "Docs/Texto.md", "to": "RH/"})}}); r.status != 200 {
		t.Fatalf("again: %d %s", r.status, r.raw)
	}
}

// Someone who may read the folder writes into the note after the move and
// before the step's own edits. That was written in the folder: the note stays
// there, and the op says that it failed.
func TestOps_MoveIntoRestrictedFolderKeepsWhatAMemberWrote(t *testing.T) {
	ctx := context.Background()
	for name, write := range map[string]func(f *opsFixture, id string) error{
		"text": func(f *opsFixture, id string) error {
			_, err := f.hub.ApplyText(ctx, f.vault.ID, id, "Ver [a](<Alvo.md>)\nzebra\n", nil, wsync.ApplyOptions{Origin: "web", Mirror: wsync.MirrorNow})
			return err
		},
		"tags": func(f *opsFixture, id string) error {
			tags := []string{"zebra"}
			_, err := f.svc.Update(ctx, f.vault.ID, id, UpdateInput{Tags: &tags})
			f.yjs.memYjs.mu.Lock()
			f.yjs.memYjs.appendErr = errors.New("database is away")
			f.yjs.memYjs.mu.Unlock()
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newOpsFixture(t)
			f.mkNote("Docs/Alvo.md", "alvo\n")
			f.mkNote("Docs/Texto.md", "Ver [a](<Alvo.md>)\n")
			f.restrict(func(id string) {
				if n, err := f.svc.notes.Get(ctx, f.vault.ID, id); err != nil || n.Path != "RH/Texto.md" {
					t.Errorf("before the member writes: %+v %v", n, err)
				}
				if err := write(f, id); err != nil {
					t.Error(err)
				}
			})
			r := f.ops(map[string]any{"ops": []any{op("note.move", "", map[string]any{"path": "Docs/Texto.md", "to": "RH/"})}})
			if r.status != 409 || errCode(r) != "stale_address" {
				t.Errorf("%d %s", r.status, r.raw)
			}
			n, err := f.svc.notes.GetByPath(ctx, f.vault.ID, "RH/Texto.md")
			if err != nil {
				t.Fatalf("not in the folder: %v", err)
			}
			raw, err := f.fsm.ReadNoteRaw(f.vault.Slug, n.Path)
			if err != nil || !strings.Contains(string(raw), "zebra") {
				t.Errorf("%v %q", err, raw)
			}
			if _, err := f.svc.notes.GetByPath(ctx, f.vault.ID, "Docs/Texto.md"); !errors.Is(err, domain.ErrNotFound) {
				t.Errorf("open again: %v", err)
			}
		})
	}
}

// A note leaves a restricted folder and its own links cannot be written. It
// goes back under another id, which cannot be done under the lock on its text.
// Whichever read of the rules fails meanwhile, the op ends: the note is back,
// or it stays where it was moved to and the op says so.
func TestOps_MoveBackIntoFolderNeverWaitsForItself(t *testing.T) {
	ctx := context.Background()
	stayed, wentBack, sameID := 0, 0, 0
	for failing := range 8 {
		f := newOpsFixture(t)
		f.mkNote("RH/Alvo.md", "alvo\n")
		n := f.mkNote("RH/Texto.md", "Ver [a](<Alvo.md>)\n")
		f.restrict(nil)
		f.views = nil // a manager of the folder
		deps, reads := f.svc.folders, 0
		rules := deps.Rules
		deps.Rules = func(ctx context.Context, v uuid.UUID) ([]*folders.Rule, error) {
			if _, err := f.svc.rawNotes.GetByPath(ctx, v, "Docs/Texto.md"); err == nil {
				if reads++; reads == failing+1 {
					return nil, errors.New("database is away")
				}
			}
			return rules(ctx, v)
		}
		f.svc.SetFolders(deps)
		f.yjs.memYjs.mu.Lock()
		f.yjs.memYjs.appendErr = errors.New("database is away")
		f.yjs.memYjs.mu.Unlock()

		done := make(chan httpResp, 1)
		go func() {
			done <- f.ops(map[string]any{"ops": []any{op("note.move", "", map[string]any{"path": "RH/Texto.md", "to": "Docs/"})}})
		}()
		var r httpResp
		select {
		case r = <-done:
		case <-time.After(20 * time.Second):
			t.Fatalf("read %d of the rules failed: the op waits for itself", failing+1)
		}
		if at, err := f.svc.rawNotes.GetByPath(ctx, f.vault.ID, "Docs/Texto.md"); err == nil {
			stayed++
			if at.ID != n.ID || r.status != 409 || errCode(r) != "stale_address" {
				t.Errorf("read %d: stays as %+v, %d %s", failing+1, at, r.status, r.raw)
			}
			f.disk(at)
			continue
		}
		wentBack++
		at, err := f.svc.rawNotes.GetByPath(ctx, f.vault.ID, "RH/Texto.md")
		if err != nil {
			t.Fatalf("read %d: the note is gone: %v", failing+1, err)
		}
		// Its own old id only when that read, the one that asks for a new
		// id, is the one that failed.
		if at.ID != n.ID && !folders.IsOpaqueID(at.ID) || r.status < 500 {
			t.Errorf("read %d: back as %+v, %d %s", failing+1, at, r.status, r.raw)
		}
		if at.ID == n.ID {
			sameID++
		}
		f.disk(at)
	}
	if stayed != 1 || sameID > 1 || wentBack != 7 {
		t.Errorf("stayed %d, went back %d (%d under its old id)", stayed, wentBack, sameID)
	}
}

// The move back fails for its own reason: the op names an address where the
// note no longer is, so it says stale_address, and the log has it without the
// path.
func TestOps_MoveBackThatFailsIsToldAndLogged(t *testing.T) {
	f := newOpsFixture(t)
	f.mkNote("Docs/Alvo.md", "alvo\n")
	f.mkNote("Docs/Texto.md", "Ver [a](<Alvo.md>)\n")
	var log bytes.Buffer
	f.svc.SetLogger(zerolog.New(&log))
	f.restrict(func(string) {
		f.yjs.memYjs.mu.Lock()
		f.yjs.memYjs.appendErr = errors.New("database is away")
		f.yjs.memYjs.mu.Unlock()
		// The old place is taken.
		if err := f.fsm.WriteNote(f.vault.Slug, "Docs/Texto.md", map[string]any{}, []byte("outra\n")); err != nil {
			t.Error(err)
		}
	})
	r := f.ops(map[string]any{"ops": []any{op("note.move", "", map[string]any{"path": "Docs/Texto.md", "to": "RH/"})}})
	if r.status != 409 || errCode(r) != "stale_address" {
		t.Errorf("%d %s", r.status, r.raw)
	}
	n, err := f.svc.rawNotes.GetByPath(context.Background(), f.vault.ID, "RH/Texto.md")
	if err != nil {
		t.Fatal(err)
	}
	if l := log.String(); !strings.Contains(l, n.ID) || !strings.Contains(l, "database is away") || strings.Contains(l, "Texto") {
		t.Errorf("log %q", l)
	}
}
