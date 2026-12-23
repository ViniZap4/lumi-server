package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/crdt"
	"github.com/ViniZap4/lumi-server/internal/crdt/crdttest"
	"github.com/ViniZap4/lumi-server/internal/storage/pg"
)

// `crdt check` counts what a load would refuse, what a client could not send, and the
// notes that hold an id and its 32-bit alias. Needs LUMI_TEST_DATABASE_URL.
func TestCRDTCheck(t *testing.T) {
	dsn := os.Getenv("LUMI_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("LUMI_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	if err := pg.Migrate(ctx, dsn, "../../migrations"); err != nil {
		t.Fatal(err)
	}
	pool, err := pg.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	check := func() (res crdtCheck) {
		t.Helper()
		var out, errw bytes.Buffer
		if code := runCRDTCLI(ctx, pool, []string{"crdt", "check", "--json"}, &out, &errw); code != 0 {
			t.Fatalf("exit %d: %s", code, errw.String())
		}
		if strings.Contains(out.String(), "secret-name") {
			t.Errorf("a note id in the output: %s", out.String())
		}
		if err := json.Unmarshal(out.Bytes(), &res); err != nil {
			t.Fatal(err)
		}
		return res
	}
	before := check()

	user, vault := uuid.New(), uuid.New()
	name := "chk" + user.String()[:8]
	exec(`INSERT INTO users (id, username, password_hash) VALUES ($1, $2, 'x')`, user, name)
	defer func() { _, _ = pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, user) }()
	exec(`INSERT INTO vaults (id, slug, name, created_by, owner_user_id) VALUES ($1, $2, 'c', $3, $3)`, vault, name, user)
	defer func() { _, _ = pool.Exec(ctx, `DELETE FROM vaults WHERE id = $1`, vault) }()

	d := crdt.NewDoc()
	defer d.Close()
	if _, err := d.ApplyTextDiff("olá", ""); err != nil {
		t.Fatal(err)
	}
	good, err := d.EncodeStateAsUpdate()
	if err != nil {
		t.Fatal(err)
	}
	ownRef := crdttest.HostileUpdates()[0].Updates[0]
	deep := [][]byte{good}
	for range 300 { // one type inside item 0 of client 1
		deep = append(deep, []byte{1, 1, 1, 1, 7, 0, 1, 0, 0, 0})
	}
	// n characters in the root "c", by client 2^32+5 or by its alias.
	const big = 1<<32 + 5
	by := func(client uint64, n int) []byte {
		id := crdt.StateVector{client: 0}.Encode() // count, client, clock 0
		u := append([]byte{1}, id...)              // one client, one block (the count), client, clock 0
		u = append(u, 4, 1, 1, 'c', byte(n))
		return append(append(u, bytes.Repeat([]byte{'x'}, n)...), 0)
	}
	alias := crdt.Alias32(big)
	for id, rows := range map[string][][]byte{
		"secret-name-good":  {good},
		"secret-name-bad":   {good, ownRef, ownRef},
		"secret-name-deep":  deep,
		"secret-name-big":   {by(big, 3)},
		"secret-name-both":  {by(big, 3), by(alias, 3)},
		"secret-name-ahead": {by(alias, 3), by(big, 4)},
	} {
		exec(`INSERT INTO notes (id, vault_id, path) VALUES ($1::text, $2, $1::text || '.md')`, id, vault)
		exec(`INSERT INTO note_yjs_snapshots (vault_id, note_id, state) VALUES ($1, $2, $3)`, vault, id, rows[0])
		for _, u := range rows[1:] {
			exec(`INSERT INTO note_yjs_updates (vault_id, note_id, update_blob, origin_kind) VALUES ($1, $2, $3, 'web')`, vault, id, u)
		}
	}
	got := check()
	want := crdtCheck{
		Snapshots: before.Snapshots + 6, Updates: before.Updates + 304, NotesRefused: before.NotesRefused + 2,
		Refused:     map[string]int{"own_ref": before.Refused["own_ref"] + 2, "nested": before.Refused["nested"] + 1},
		PeerRefused: map[string]int{"nested": before.PeerRefused["nested"] + 300},
		AliasNotes:  before.AliasNotes + 2, AliasAhead: before.AliasAhead + 1,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	// What it counts is what a load does.
	reg := crdt.NewRegistry(crdtRepoAdapter{pg.NewNoteYjsStore(pool)})
	for id, reason := range map[string]string{
		"secret-name-good": "", "secret-name-both": "", "secret-name-bad": "own_ref", "secret-name-deep": "nested",
	} {
		doc, err := reg.LoadDoc(ctx, vault, id)
		if (err == nil) != (reason == "") || crdt.RefusalReason(err) != reason {
			t.Errorf("%s: %v", id, err)
		}
		if err == nil {
			doc.Close()
		}
	}
	if code := runCRDTCLI(ctx, pool, []string{"crdt", "repair"}, &bytes.Buffer{}, &bytes.Buffer{}); code != exitUsage {
		t.Errorf("unknown subcommand: exit %d", code)
	}
}
