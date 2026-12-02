package crdt

import (
	"encoding/hex"
	"errors"
	"testing"
)

// Pairs observed in the duplicated "Exemplos" notes (2026-12-02): the
// server-authored client (yrs 0.26, 53-bit) and the client the Mac app
// (yswift 0.2.1 = yrs 0.18.2) re-sent the same items under.
var incidentAliases = []struct{ server, alias uint64 }{
	{851754565545425, 2421403641},  // Quadro do projeto, board.create
	{5514230460317859, 3554645931}, // Mapa.canvas, canvas.create
	{8981624602592586, 1879043578}, // Comece aqui
	{8010754598450509, 641562109},  // Alinhamento e mídia
	{7519011326313778, 1060829106}, // Usando componentes
	{3595377014619851, 4056875003}, // Quadro, card.add
}

func TestAlias32MatchesIncident(t *testing.T) {
	for _, p := range incidentAliases {
		if got := Alias32(p.server); got != p.alias {
			t.Errorf("Alias32(%d) = %d, want %d", p.server, got, p.alias)
		}
	}
	for _, id := range []uint64{0, 1, 127, 128, 1 << 31, MaxClientID32} {
		if got := Alias32(id); got != id {
			t.Errorf("Alias32(%d) = %d, want identity", id, got)
		}
	}
}

func TestNewDocAuthors32BitClientIDs(t *testing.T) {
	for i := 0; i < 64; i++ {
		d := NewDoc()
		if _, err := d.ApplyTextDiff("x", "test"); err != nil {
			t.Fatal(err)
		}
		raw, err := d.StateVectorV1()
		if err != nil {
			t.Fatal(err)
		}
		sv, err := DecodeStateVector(raw)
		if err != nil {
			t.Fatal(err)
		}
		for c := range sv {
			if c == 0 || c > MaxClientID32 {
				t.Fatalf("server authored client id %d (must be 1..2^32-1)", c)
			}
		}
		_ = d.Close()
	}
}

// encodeUpdate writes a lib0 v1 update with one client group holding one
// root-level string item, optionally with an origin.
func stringItemUpdate(client, clock uint64, origin *[2]uint64, text string) []byte {
	var b []byte
	vu := func(v uint64) {
		for v >= 0x80 {
			b = append(b, byte(v)|0x80)
			v >>= 7
		}
		b = append(b, byte(v))
	}
	vu(1) // one client group
	vu(1) // one block
	vu(client)
	vu(clock)
	if origin != nil {
		b = append(b, contentString|hasOrigin)
		vu(origin[0])
		vu(origin[1])
	} else {
		b = append(b, contentString)
		vu(1) // parent is a named root
		vu(uint64(len("content")))
		b = append(b, "content"...)
	}
	vu(uint64(len(text)))
	b = append(b, text...)
	vu(0) // empty delete set
	return b
}

// docWithClient builds a doc whose text was authored by a 53-bit client,
// as every server doc was before the 32-bit rule (yrs 0.26 default).
func docWithClient(t *testing.T, client uint64, text string) *Doc {
	t.Helper()
	d := NewDoc()
	if err := d.ApplyUpdate(stringItemUpdate(client, 0, nil, text)); err != nil {
		t.Fatal(err)
	}
	return d
}

// TestCheckClientAliasRefusesDuplicate reproduces the incident: a doc
// authored by a 53-bit client receives the Mac's SyncStep2, i.e. the
// same text under Alias32(client). Unguarded, the text doubles.
func TestCheckClientAliasRefusesDuplicate(t *testing.T) {
	const body = "# Comece aqui\n"
	server := uint64(8981624602592586)
	macResend := stringItemUpdate(Alias32(server), 0, nil, body)

	// Unguarded apply: the incident.
	d := docWithClient(t, server, body)
	if err := d.ApplyUpdate(macResend); err != nil {
		t.Fatal(err)
	}
	if got, _ := d.Text(); got != body+body {
		t.Fatalf("expected the unguarded merge to duplicate, got %q", got)
	}
	_ = d.Close()

	// Guarded.
	d = docWithClient(t, server, body)
	defer d.Close()
	if err := d.CheckClientAlias(macResend); !errors.Is(err, ErrClientIDAlias) {
		t.Fatalf("CheckClientAlias = %v, want ErrClientIDAlias", err)
	}
	// An edit whose origin points at an aliased item is refused too: it
	// could never integrate here (it would sit pending forever).
	edit := stringItemUpdate(12345, 0, &[2]uint64{Alias32(server), 3}, "!")
	if err := d.CheckClientAlias(edit); !errors.Is(err, ErrClientIDAlias) {
		t.Fatalf("aliased origin: %v, want ErrClientIDAlias", err)
	}
	// An ordinary peer edit is accepted.
	ok := stringItemUpdate(12345, 0, &[2]uint64{server, 3}, "!")
	if err := d.CheckClientAlias(ok); err != nil {
		t.Fatalf("ordinary edit refused: %v", err)
	}
	if err := d.CheckClientAlias([]byte{0, 0}); err != nil {
		t.Fatalf("empty update refused: %v", err)
	}
}

// A doc that already holds the aliased copy (a note duplicated before
// the guard) keeps accepting the Mac's edits on it: re-sending the copy
// is a no-op and refusing would lock the note.
func TestCheckClientAliasAllowsKnownAlias(t *testing.T) {
	const body = "abc\n"
	server := uint64(7519011326313778)
	d := docWithClient(t, server, body)
	defer d.Close()
	alias := stringItemUpdate(Alias32(server), 0, nil, body)
	if err := d.ApplyUpdate(alias); err != nil {
		t.Fatal(err)
	}
	if err := d.CheckClientAlias(alias); err != nil {
		t.Fatalf("known alias refused: %v", err)
	}
	edit := stringItemUpdate(99, 0, &[2]uint64{Alias32(server), 1}, "z")
	if err := d.CheckClientAlias(edit); err != nil {
		t.Fatalf("edit on known alias refused: %v", err)
	}
}

// Docs authored only by 32-bit clients (Yjs, the server after the fix)
// never trigger the guard.
func TestCheckClientAliasNo53BitClients(t *testing.T) {
	d := docWithClient(t, 3554645931, "x")
	defer d.Close()
	if err := d.CheckClientAlias(stringItemUpdate(42, 0, nil, "y")); err != nil {
		t.Fatal(err)
	}
}

// Wire fixture from lumi-spec vectors/crdt/clientid.cases.json
// ("alias-resend"): the server state was authored under a 53-bit client,
// the SyncStep2 was produced by ywasm 0.18.2 (yswift 0.2.1's decoder)
// after it had loaded that state.
func TestCheckClientAliasWireFixture(t *testing.T) {
	mustHex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	state := mustHex("0101ca8ac6ffd697fa0f00040107636f6e74656e740e2320436f6d65636520617175690a00")
	step2 := mustHex("0101fadbffff0600040107636f6e74656e740e2320436f6d65636520617175690a00")
	d, err := LoadDoc(state)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := d.CheckClientAlias(step2); !errors.Is(err, ErrClientIDAlias) {
		t.Fatalf("CheckClientAlias = %v, want ErrClientIDAlias", err)
	}
	probe, _ := LoadDoc(state)
	defer probe.Close()
	if err := probe.ApplyUpdate(step2); err != nil {
		t.Fatal(err)
	}
	if got, _ := probe.Text(); got != "# Comece aqui\n# Comece aqui\n" {
		t.Fatalf("unguarded text = %q, want the duplicate", got)
	}
}
