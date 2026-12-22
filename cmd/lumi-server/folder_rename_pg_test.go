package main

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/rs/zerolog"

	"github.com/ViniZap4/lumi-server/internal/access"
	"github.com/ViniZap4/lumi-server/internal/capguard"
	"github.com/ViniZap4/lumi-server/internal/crdt"
	"github.com/ViniZap4/lumi-server/internal/feed"
	"github.com/ViniZap4/lumi-server/internal/files"
	"github.com/ViniZap4/lumi-server/internal/folders"
	"github.com/ViniZap4/lumi-server/internal/notes"
	"github.com/ViniZap4/lumi-server/internal/storage/pg"
	"github.com/ViniZap4/lumi-server/internal/wsync"
)

// movedNotes sees what the relay is told, at the time it is told.
type movedNotes struct {
	onMove func(path string)
}

func (movedNotes) NoteCreated(uuid.UUID, string, string, string) {}
func (movedNotes) NoteDeleted(uuid.UUID, string)                 {}
func (m movedNotes) NoteMoved(_ uuid.UUID, _, path, _ string)    { m.onMove(path) }

type noWatch struct{}

func (noWatch) SkipNext(string) {}

// Whoever is told that a note of a renamed restricted folder moved finds the
// rule at the new path already. The cache is in use and no database
// notification comes, as in the moment before one does.
func TestFolderACL_RenamedFolderIsNeverOpen(t *testing.T) {
	fb := newFolderBook(t)
	e, vault := fb.e, uuid.MustParse(fb.vault)
	if r := e.raw("alice", "DELETE", fb.url("/files/RH/doc.png"), nil); r.status/100 != 2 {
		t.Fatalf("delete file: %d %s", r.status, r.raw)
	}
	hook, hookVault := capguard.ViewHook, capguard.ViewVault
	t.Cleanup(func() { capguard.ViewHook, capguard.ViewVault = hook, hookVault })

	ar := access.NewResolver(e.pg)
	ar.SetHealthy(true)
	store := pg.NewFolderStore(e.pool)
	svc := folders.NewService(store, ar)
	reg := crdt.NewRegistry(crdtRepoAdapter{pg.NewNoteYjsStore(e.pool)})
	vaults, noteStore, audits := pg.NewVaultStore(e.pool), pg.NewNoteStore(e.pool), pg.NewAuditStore(e.pool)
	ns := notes.NewService(noteStore, vaults, e.fsMgr, audits, ar, reg, noWatch{})
	broker := feed.NewBroker(feed.DefaultConfig(), feed.VaultsDirectory{}, func(context.Context, string) (string, error) { return "", nil }, zerolog.Nop())
	fileSvc := files.NewService(e.fsMgr, vaults, noteStore, broker, audits, ar, 1<<20)
	wireFolders(svc, store, ar, ar, ns, &wsync.Handler{}, broker, zerolog.Nop(), fileSvc, nil)

	told := 0
	ns.SetFederationNotifier(movedNotes{func(path string) {
		told++
		if rules, err := svc.Rules(e.ctx, vault); err != nil || !folders.UnderAny(rules, path) {
			t.Errorf("%s is told of while it is under no rule (%v)", path, err)
		}
	}})
	if rules, err := svc.Rules(e.ctx, vault); err != nil || len(rules) != 1 { // now cached
		t.Fatalf("rules: %v, %v", rules, err)
	}
	role, err := ar.RoleForUser(e.ctx, vault, e.id("alice"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, err := capguard.ViewHook(e.ctx, vault, e.id("alice"), role.Capabilities)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ns.RenameFolder(ctx, vault, folders.RenameInput{From: "RH/", To: "Pessoas/", Actor: e.id("alice")}); err != nil {
		t.Fatal(err)
	}
	if told != 1 {
		t.Fatalf("told of %d notes", told)
	}
}
