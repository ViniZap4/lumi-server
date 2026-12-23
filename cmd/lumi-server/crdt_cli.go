package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/joho/godotenv"

	"github.com/ViniZap4/lumi-server/internal/crdt"
	"github.com/ViniZap4/lumi-server/internal/storage/pg"
)

const crdtUsage = `Stored documents (read only):
  lumi-server crdt check [--json]   count the stored rows this version refuses, by reason; no content, no ids`

// crdtCheck is what `crdt check` prints.
type crdtCheck struct {
	Snapshots int `json:"snapshots"`
	Updates   int `json:"updates"`
	// NotesRefused counts the notes that would not open; Refused, their rows by reason.
	NotesRefused int            `json:"notes_refused"`
	Refused      map[string]int `json:"refused"`
	// PeerRefused counts rows that load, and that would be refused if a client or a
	// peer sent the same bytes today.
	PeerRefused map[string]int `json:"peer_refused"`
	// AliasNotes counts the notes that hold a client id over 32 bits and its 32-bit
	// alias (CRDT protocol §15); AliasAhead, those where the first has the higher clock.
	AliasNotes int `json:"alias_notes"`
	AliasAhead int `json:"alias_ahead"`
}

func crdtCLI(args []string) int {
	_ = godotenv.Load()
	cfg, err := loadConfig()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: config:", err)
		return 1
	}
	ctx := context.Background()
	pool, err := pg.New(ctx, cfg.databaseURL)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: postgres:", err)
		return 1
	}
	defer pool.Close()
	return runCRDTCLI(ctx, pool, args, os.Stdout, os.Stderr)
}

func runCRDTCLI(ctx context.Context, pool *pgxpool.Pool, args []string, out, errw io.Writer) int {
	asJSON := slices.Equal(args, []string{"crdt", "check", "--json"})
	if !asJSON && !slices.Equal(args, []string{"crdt", "check"}) {
		fmt.Fprintln(errw, crdtUsage)
		return exitUsage
	}
	res, err := checkStoredCRDT(ctx, pg.NewNoteYjsStore(pool))
	if err == nil && asJSON {
		err = printJSON(out, res)
	}
	if err != nil {
		fmt.Fprintln(errw, "error:", err)
		return 1
	}
	if !asJSON {
		fmt.Fprintf(out, "snapshots\t%d\nupdates\t%d\nnotes refused\t%d\nrows refused\t%v\nrows a client could not send today\t%v\nnotes with an id and its alias\t%d (ahead %d)\n",
			res.Snapshots, res.Updates, res.NotesRefused, res.Refused, res.PeerRefused, res.AliasNotes, res.AliasAhead)
	}
	return exitOK
}

func checkStoredCRDT(ctx context.Context, store *pg.NoteYjsStore) (crdtCheck, error) {
	type note struct {
		vault uuid.UUID
		id    string
	}
	res := crdtCheck{Refused: map[string]int{}, PeerRefused: map[string]int{}}
	bad, nested, clocks := map[note]bool{}, map[note]int{}, map[note]crdt.StateVector{}
	err := store.EachYjsRow(ctx, func(vault uuid.UUID, id string, snapshot bool, blob []byte) {
		if snapshot {
			res.Snapshots++
		} else {
			res.Updates++
		}
		if len(blob) == 0 {
			return
		}
		key := note{vault, id}
		if sv, err := crdt.UpdateStateVector(blob); err == nil {
			if clocks[key] == nil {
				clocks[key] = crdt.StateVector{}
			}
			clocks[key].Merge(sv)
		}
		n, err := crdt.CheckStoredUpdate(blob)
		if n > 0 {
			nested[key] += n
		}
		if err != nil {
			bad[key] = true
			res.Refused[crdt.RefusalReason(err)]++
		} else if err := crdt.CheckPeerUpdate(blob); err != nil {
			res.PeerRefused[crdt.RefusalReason(err)]++
		}
	})
	for key, n := range nested {
		if err := crdt.NestedTooDeep(n); err != nil && !bad[key] {
			bad[key] = true
			res.Refused[crdt.RefusalReason(err)]++
		}
	}
	for _, sv := range clocks {
		held, ahead := false, false
		for client, clock := range sv {
			if client <= crdt.MaxClientID32 {
				continue
			}
			if other, ok := sv[crdt.Alias32(client)]; ok {
				held, ahead = true, ahead || clock > other
			}
		}
		if held {
			res.AliasNotes++
		}
		if ahead {
			res.AliasAhead++
		}
	}
	res.NotesRefused = len(bad)
	return res, err
}
