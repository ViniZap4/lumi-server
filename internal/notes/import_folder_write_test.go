package notes

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/folders"
)

// The id in an imported file names a note in a folder the caller may only
// read: nothing of it is overwritten, and the preview says so too.
func TestImport_OverwriteNeedsWriteWhereTheNoteIs(t *testing.T) {
	f := newOpsFixture(t)
	n := f.mkNote("rh/n.md", "x\n")
	row := func() string {
		got, err := f.svc.rawNotes.Get(context.Background(), f.vault.ID, n.ID)
		if err != nil {
			t.Fatal(err)
		}
		return got.Path + " " + got.Title
	}
	before := row()
	run := func(level folders.Level, dry bool) ImportResult {
		t.Helper()
		uid := f.user
		rule := &folders.Rule{
			ID: uuid.New(), VaultID: f.vault.ID, Prefix: "rh/", PrefixFold: folders.Fold("rh/"),
			ACL: []folders.ACL{{SubjectKind: folders.SubjectUser, SubjectID: &uid, Level: level}},
		}
		view := folders.Compile(f.vault.ID, folders.Subject{User: uid}, true, true, []*folders.Rule{rule})
		res, ierr := f.svc.Import(folders.WithView(context.Background(), view), f.vault.ID,
			ImportCaller{UserID: uid, CanEdit: true}, ImportRequest{
				OnConflict: ImportOverwrite, DryRun: dry,
				Notes: []ImportEntry{{Key: "k", Path: "livre/x.md", Content: "---\nid: " + n.ID + "\ntitle: Tomada\n---\nnovo\n"}},
			})
		if ierr != nil || len(res.Results) != 1 {
			t.Fatalf("%+v %+v", res, ierr)
		}
		return res.Results[0]
	}
	for _, dry := range []bool{true, false} {
		if r := run(folders.Read, dry); r.Status != ImportSkipped || r.Error != codeFolderDenied {
			t.Errorf("dry %v: %+v", dry, r)
		}
		if _, body := f.disk(n); !strings.HasSuffix(body, "x\n") || f.text(n.ID) != "x\n" || row() != before {
			t.Fatalf("dry %v: %q %q %q", dry, body, f.text(n.ID), row())
		}
	}
	// With write level the same file goes in.
	if r := run(folders.Write, false); r.Status != ImportUpdated {
		t.Errorf("write level: %+v", r)
	}
	if got := f.text(n.ID); !strings.Contains(got, "novo") {
		t.Errorf("write level: %q", got)
	}
}
