package webhooks

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/rs/zerolog"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
	"github.com/ViniZap4/lumi-server/internal/secretbox"
	"github.com/ViniZap4/lumi-server/internal/specops/events"
)

// ---- vectors -------------------------------------------------------------------------------

// The spec's events vectors (vectors/events/signature.json, vendored by
// scripts/sync-spec.sh): the server's signer gives the exact header of
// every sign case and the verifier the answer of every verify case (W8,
// W9: forged and replayed deliveries).
func TestEvents_SignatureVectors(t *testing.T) {
	b, err := os.ReadFile("../specops/testdata/events/signature.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Tolerance int `json:"tolerance_seconds"`
		Sign      []struct {
			Name      string   `json:"name"`
			Secrets   []string `json:"secrets"`
			ID        string   `json:"id"`
			Timestamp int64    `json:"timestamp"`
			Body      string   `json:"body"`
			Expect    string   `json:"expect"`
		} `json:"sign"`
		Verify []struct {
			Name      string   `json:"name"`
			Secrets   []string `json:"secrets"`
			ID        string   `json:"id"`
			Timestamp string   `json:"timestamp"`
			Signature string   `json:"signature"`
			Body      string   `json:"body"`
			Now       int64    `json:"now"`
			Seen      []string `json:"seen"`
			Expect    string   `json:"expect"`
		} `json:"verify"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Tolerance != events.Tolerance || len(doc.Sign) < 4 || len(doc.Verify) < 20 {
		t.Fatalf("vectors: tolerance %d, %d sign, %d verify", doc.Tolerance, len(doc.Sign), len(doc.Verify))
	}
	keys := func(ss []string) [][]byte {
		var out [][]byte
		for _, s := range ss {
			k, err := events.DecodeSecret(s)
			if err != nil {
				t.Fatalf("%s: %v", s, err)
			}
			out = append(out, k)
		}
		return out
	}
	for _, c := range doc.Sign {
		if got := events.SignatureHeader(keys(c.Secrets), c.ID, c.Timestamp, []byte(c.Body)); got != c.Expect {
			t.Errorf("sign %s: got %s want %s", c.Name, got, c.Expect)
		}
	}
	for _, c := range doc.Verify {
		seen := map[string]bool{}
		for _, s := range c.Seen {
			seen[s] = true
		}
		got := events.Verify(keys(c.Secrets), c.ID, c.Timestamp, c.Signature, []byte(c.Body), c.Now, func(id string) bool { return seen[id] })
		if got != c.Expect {
			t.Errorf("verify %s: got %s want %s", c.Name, got, c.Expect)
		}
	}
	// the server's own envelope is the canonical JSON the lumi vector signs
	for _, c := range doc.Sign {
		if c.Name != "lumi-envelope-canonical-json" {
			continue
		}
		var v map[string]any
		if err := json.Unmarshal([]byte(c.Body), &v); err != nil {
			t.Fatal(err)
		}
		if got := string(Canonical(v)); got != c.Body {
			t.Errorf("canonical JSON differs:\n got  %s\n want %s", got, c.Body)
		}
	}
}

// ---- destinations (W1–W3, W12) ---------------------------------------------------------------

func staticResolver(m map[string][]string) func(context.Context, string) ([]netip.Addr, error) {
	return func(_ context.Context, host string) ([]netip.Addr, error) {
		var out []netip.Addr
		for _, s := range m[host] {
			out = append(out, netip.MustParseAddr(s))
		}
		if len(out) == 0 {
			return nil, errors.New("no such host")
		}
		return out, nil
	}
}

// W1: URLs that are not https, carry credentials or a fragment, name an IP
// literal or a private-network suffix, or use another port are refused
// before any lookup; private, loopback, link-local (cloud metadata), CGNAT,
// ULA and reserved answers are refused at send.
func TestWebhooks_BlocksPrivateAndMetadata(t *testing.T) {
	p := Policy{}
	for _, raw := range []string{
		"http://hooks.example.com/x", "https://user:pw@hooks.example.com/x", "https://hooks.example.com/x#frag",
		"https://169.254.169.254/latest/meta-data", "https://127.0.0.1/x", "https://[::1]/x", "https://10.0.0.1/x",
		"https://metadata.google.internal/x", "https://printer.local/x", "https://hooks.example.com:8443/x",
		"https://localhost/x", "https://0x7f.1/x", "ftp://hooks.example.com/x", "https://" + strings.Repeat("a", 2050) + ".com/",
		"/relative", "",
	} {
		if _, err := p.CheckURL(raw); !errors.Is(err, ErrBlocked) {
			t.Errorf("%q passed the URL check", raw)
		}
	}
	if _, err := p.CheckURL("https://hooks.example.com/x?token=1"); err != nil {
		t.Fatalf("a public https URL was refused: %v", err)
	}
	for _, addr := range []string{"169.254.169.254", "127.0.0.1", "10.1.2.3", "192.168.0.10", "172.16.0.1", "100.64.0.1",
		"::1", "fd00::1", "fe80::1", "0.0.0.0", "198.18.0.1", "::ffff:127.0.0.1"} {
		s := &Sender{Policy: p, Resolve: staticResolver(map[string][]string{"hooks.example.com": {addr}})}
		r := s.Send(context.Background(), "https://hooks.example.com/x", "msg_1", 1, "v1,x", []byte("{}"), false)
		if r.Error != "blocked" {
			t.Errorf("%s: sent (error %q)", addr, r.Error)
		}
	}
	// the operator allow-list lifts the rule for a matching destination only
	suf, cidrs, err := ParseAllow("hooks.interno.example, 10.20.0.0/16")
	if err != nil {
		t.Fatal(err)
	}
	lp := Policy{AllowSuffixes: suf, AllowCIDRs: cidrs}
	d, err := lp.CheckURL("http://a.hooks.interno.example:8080/x")
	if err != nil || !lp.addrAllowed(d, netip.MustParseAddr("10.9.9.9")) {
		t.Fatalf("an allow-listed host was refused: %v", err)
	}
	d, _ = lp.CheckURL("https://other.example.com/x")
	if !lp.addrAllowed(d, netip.MustParseAddr("10.20.1.1")) || lp.addrAllowed(d, netip.MustParseAddr("10.21.1.1")) {
		t.Fatal("CIDR allow-list does not match exactly")
	}
	// the org's host list narrows further
	op := Policy{OrgHosts: []string{"hooks.empresa.example"}}
	if _, err := op.CheckURL("https://hooks.example.com/x"); err == nil {
		t.Fatal("a host outside the org list passed")
	}
	if _, err := op.CheckURL("https://a.hooks.empresa.example/x"); err != nil {
		t.Fatalf("a host inside the org list was refused: %v", err)
	}
	if _, _, err := ParseAllow("not a cidr/x"); err == nil {
		t.Fatal("a bad allow-list parsed")
	}
}

// W1: a NAT64 address embedding a private v4 is private; one embedding a
// public v4 is not refused for that reason.
func TestWebhooks_BlocksNAT64Embedded(t *testing.T) {
	p := Policy{}
	d, err := p.CheckURL("https://hooks.example.com/x")
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []string{"64:ff9b::a00:1", "64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "2002:a00:1::1", "2001::1"} {
		if p.addrAllowed(d, netip.MustParseAddr(a)) {
			t.Errorf("%s allowed", a)
		}
	}
	if !p.addrAllowed(d, netip.MustParseAddr("64:ff9b::808:808")) {
		t.Error("NAT64 of a public v4 refused")
	}
}

// tlsReceiver is an https receiver for example.com (the httptest cert's
// name) reached through a public-looking address mapped to the server.
func tlsReceiver(t *testing.T, h http.Handler) (*httptest.Server, *Sender) {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().String()
	pool := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	s := &Sender{
		Resolve:    staticResolver(map[string][]string{"example.com": {"93.184.216.34"}}),
		RootCAs:    pool,
		DialTarget: func(netip.AddrPort) string { return addr },
	}
	return srv, s
}

// W2: the host is resolved once per send; a mixed answer (public and
// private) refuses the host; the vetted address is dialled (a rebinding
// resolver that turns private after the first answer never gets a second
// lookup).
func TestWebhooks_RebindingRefused(t *testing.T) {
	s := &Sender{Resolve: staticResolver(map[string][]string{"hooks.example.com": {"93.184.216.34", "10.0.0.1"}})}
	if r := s.Send(context.Background(), "https://hooks.example.com/x", "m", 1, "v1,x", nil, false); r.Error != "blocked" {
		t.Fatalf("mixed answer sent: %+v", r)
	}
	var lookups atomic.Int32
	srv, recv := tlsReceiver(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	recv.Resolve = func(_ context.Context, host string) ([]netip.Addr, error) {
		if lookups.Add(1) == 1 {
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	var dialled []string
	recv.DialTarget = func(ap netip.AddrPort) string {
		dialled = append(dialled, ap.Addr().String())
		return srv.Listener.Addr().String()
	}
	r := recv.Send(context.Background(), "https://example.com/x", "m", 1, "v1,x", nil, false)
	if r.Status != 204 {
		t.Fatalf("send: %+v", r)
	}
	if lookups.Load() != 1 {
		t.Fatalf("%d lookups for one send", lookups.Load())
	}
	if len(dialled) == 0 || dialled[0] != "93.184.216.34" {
		t.Fatalf("dialled %v, want the vetted address", dialled)
	}
	// the next send resolves again and is refused (re-check per send)
	if r := recv.Send(context.Background(), "https://example.com/x", "m", 1, "v1,x", nil, false); r.Error != "blocked" {
		t.Fatalf("a rebound answer was sent: %+v", r)
	}
}

// W3: a redirect is never followed: a 3xx is a failure and its target is
// never contacted.
func TestWebhooks_NoRedirects(t *testing.T) {
	var hit atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hit.Store(true) }))
	defer target.Close()
	_, s := tlsReceiver(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/internal", http.StatusTemporaryRedirect)
	}))
	r := s.Send(context.Background(), "https://example.com/x", "m", 1, "v1,x", []byte("{}"), false)
	if r.Status != http.StatusTemporaryRedirect || r.Error != "redirect" || Classify(r.Status) != OutcomeRetry {
		t.Fatalf("redirect result %+v", r)
	}
	if hit.Load() {
		t.Fatal("the redirect target was contacted")
	}
}

// W12: a slow receiver is cut at the request timeout and a huge answer is
// read only up to 4 KiB.
func TestWebhooks_SlowReceiverBounded(t *testing.T) {
	release := make(chan struct{})
	_, s := tlsReceiver(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			select {
			case <-release:
			case <-time.After(5 * time.Second):
			}
			return
		}
		w.WriteHeader(200)
		big := make([]byte, 1<<20)
		_, _ = w.Write(big)
	}))
	defer close(release)
	s.Timeout = 300 * time.Millisecond
	start := time.Now()
	r := s.Send(context.Background(), "https://example.com/slow", "m", 1, "v1,x", nil, false)
	if r.Error != "timeout" || time.Since(start) > 2*time.Second {
		t.Fatalf("slow receiver: %+v after %v", r, time.Since(start))
	}
	s.Timeout = 0
	r = s.Send(context.Background(), "https://example.com/big", "m", 1, "v1,x", nil, true)
	if r.Status != 200 || len(r.Body) > MaxResponse {
		t.Fatalf("big answer: status %d, read %d bytes", r.Status, len(r.Body))
	}
}

// ---- the visibility filter (W4, W5) -----------------------------------------------------------

func rule(prefix string) *folders.Rule {
	return &folders.Rule{ID: uuid.New(), Prefix: prefix, PrefixFold: folders.Fold(prefix)}
}

func viewOf(rules []*folders.Rule, cur map[string]string) View {
	return View{Rules: rules, CurrentPath: func(id string) (string, bool) { p, ok := cur[id]; return p, ok },
		KindOf: func(string) string { return "issue" }}
}

// W4: an event whose path, old path or the note's current path is under
// any rule is never delivered, whoever owns the subscription; a
// changeset keeps only the ids outside every rule and is dropped when
// none is left.
func TestWebhooks_RestrictedNeverDelivered(t *testing.T) {
	v := viewOf([]*folders.Rule{rule("RH/")}, map[string]string{"a": "Pub/a.md", "h": "RH/h.md", "moved": "rh/x.md"})
	for _, ev := range []domain.BookEvent{
		{Type: domain.EventNoteCreated, NoteID: "h", PathAt: "RH/h.md"},
		{Type: domain.EventNoteUpdated, NoteID: "h", PathAt: "RH/h.md"},
		{Type: domain.EventNoteUpdated, NoteID: "moved", PathAt: "Pub/x.md"}, // it is under the rule now (case folded)
		{Type: domain.EventNoteDeleted, NoteID: "gone", PathAt: "RH/gone.md", Reason: "deleted"},
		{Type: domain.EventFilePut, PathAt: "rh/anexo.png"},
		{Type: domain.EventNoteMoved, NoteID: "h", PathAt: "RH/h2.md", OldPathAt: "RH/h.md"},
		{Type: domain.EventChangesetApplied, NoteIDs: []string{"h"}, NotePaths: []string{"RH/h.md"}},
		{Type: domain.EventNoteUpdated, NoteID: "x", PathAt: ""},
	} {
		if _, ok := Decide(ev, v); ok {
			t.Errorf("%s %s %s delivered", ev.Type, ev.NoteID, ev.PathAt)
		}
	}
	got, ok := Decide(domain.BookEvent{Type: domain.EventChangesetApplied, NoteIDs: []string{"a", "h"},
		NotePaths: []string{"Pub/a.md", "RH/h.md"}}, v)
	if !ok || len(got.NoteIDs) != 1 || got.NoteIDs[0] != "a" {
		t.Fatalf("changeset ids %v (ok %v), want [a]", got.NoteIDs, ok)
	}
	if _, ok := Decide(domain.BookEvent{Type: domain.EventNoteUpdated, NoteID: "a", PathAt: "Pub/a.md"}, v); !ok {
		t.Fatal("a visible event was dropped")
	}
}

// W4: a move into a rule reads as note.deleted {hidden} without new_id; a
// move out as note.created; a re-key as note.deleted {rekeyed} without its
// opaque new id.
func TestWebhooks_MoveIntoRestrictedIsHiddenDelete(t *testing.T) {
	v := viewOf([]*folders.Rule{rule("RH/")}, map[string]string{"n": "RH/n.md", "o": "Pub/o.md"})
	in, ok := Decide(domain.BookEvent{Type: domain.EventNoteMoved, NoteID: "n", PathAt: "RH/n.md", OldPathAt: "Pub/n.md"}, v)
	if !ok || in.Type != domain.EventNoteDeleted || in.Reason != "hidden" || in.NewNoteID != "" || in.PathAt != "" {
		t.Fatalf("move in: %+v %v", in, ok)
	}
	out, ok := Decide(domain.BookEvent{Type: domain.EventNoteMoved, NoteID: "o", PathAt: "Pub/o.md", OldPathAt: "RH/o.md"}, v)
	if !ok || out.Type != domain.EventNoteCreated || out.Kind != "issue" {
		t.Fatalf("move out: %+v %v", out, ok)
	}
	rk, ok := Decide(domain.BookEvent{Type: domain.EventNoteDeleted, NoteID: "old", NewNoteID: "n0123456789abcdefghjkmnpqrs",
		Reason: "rekeyed", PathAt: "RH/n.md", OldPathAt: "Pub/n.md"}, v)
	if !ok || rk.NewNoteID != "" || rk.Reason != "rekeyed" {
		t.Fatalf("rekey: %+v %v", rk, ok)
	}
	body := string(Envelope(rk, uuid.New(), Cursor{}, []byte("k")))
	if strings.Contains(body, "n0123456789") || strings.Contains(body, "new_id") {
		t.Fatalf("the opaque id leaked: %s", body)
	}
	if strings.Contains(string(Envelope(in, uuid.New(), Cursor{}, []byte("k"))), "RH/") {
		t.Fatal("a path leaked")
	}
}

// W6: every envelope of the ids scope carries ids, key names and op names
// only: no path, title, value or body, even though the log row holds the
// paths for filtering.
func TestWebhooks_PayloadIdsOnly(t *testing.T) {
	actor := uuid.New()
	size := int64(10)
	secret := "Diretoria/Plano secreto de demissões.md"
	at := time.Date(2026, 12, 17, 21, 4, 5, 0, time.UTC)
	base := domain.BookEvent{ID: "evt_01JF8X3K2M9Q7R4T6V8W0Y2Z4A", NoteID: "plano", PathAt: secret, OldPathAt: secret,
		ActorID: &actor, Origin: "user", CreatedAt: at, Fields: []string{"status"}}
	types := []string{domain.EventNoteCreated, domain.EventNoteUpdated, domain.EventNoteMoved, domain.EventNoteDeleted,
		domain.EventFilePut, domain.EventFileDeleted, domain.EventChangesetApplied, domain.EventChangesetReverted,
		domain.EventActorErased, domain.EventIssueChanged, domain.EventVaultUpdated}
	allowed := map[string]bool{"note_id": true, "kind": true, "change_seq": true, "fields": true, "reason": true,
		"file_ref": true, "size": true, "changeset_id": true, "ops": true, "origin": true, "note_ids": true, "actor_id": true, "key": true}
	for _, typ := range types {
		ev := base
		ev.Type = typ
		ev.Size = &size
		ev.ChangesetID = "cs_1"
		ev.Ops = []string{"issue.move"}
		ev.NoteIDs = []string{"plano"}
		ev.NotePaths = []string{secret}
		ev.SubjectID = &actor
		seq := int64(7)
		body := Envelope(ev, uuid.New(), Cursor{SubSeq: &seq}, []byte("server-key"))
		if strings.Contains(string(body), "Diretoria") || strings.Contains(string(body), "secreto") || strings.Contains(string(body), ".md") {
			t.Errorf("%s leaks a path: %s", typ, body)
		}
		var env map[string]any
		if err := json.Unmarshal(body, &env); err != nil {
			t.Fatal(err)
		}
		if _, ok := env["seq"]; ok {
			t.Errorf("%s: a webhook carries the book seq", typ)
		}
		for k := range env["data"].(map[string]any) {
			if !allowed[k] {
				t.Errorf("%s: data key %q", typ, k)
			}
		}
	}
	// file_ref is stable per book and path, and opaque
	v := uuid.New()
	a, b := FileRef([]byte("k"), v, "anexos/x.png"), FileRef([]byte("k"), v, "anexos/x.png")
	if a != b || !strings.HasPrefix(a, "fref_") || len(a) != 31 || FileRef([]byte("k"), uuid.New(), "anexos/x.png") == a {
		t.Fatalf("file_ref %q %q", a, b)
	}
}

// W14: an org subscription takes admin-domain metadata types only, and a
// book subscription no org type (the org surface itself is not mounted in
// this wave).
func TestWebhooks_OrgSubscriptionMetadataOnly(t *testing.T) {
	for _, ts := range [][]string{{"note.*"}, {"note.created"}, {"changeset.applied"}, {"*"}, {"issue.changed"}} {
		if ValidTypes(LevelOrg, ts) {
			t.Errorf("org subscription took %v", ts)
		}
	}
	if !ValidTypes(LevelOrg, []string{"grant.changed", "book.*"}) {
		t.Error("org metadata types refused")
	}
	if ValidTypes(LevelBook, []string{"grant.changed"}) || ValidTypes(LevelBook, []string{"*"}) || ValidTypes(LevelBook, nil) {
		t.Error("book subscription took a non-book type")
	}
	if !ValidTypes(LevelBook, DefaultTypes) {
		t.Error("default types refused")
	}
	if !TypeMatches([]string{"note.*"}, domain.EventActorErased) {
		t.Error("actor.erased must always match")
	}
}

// ---- delivery policy ------------------------------------------------------------------------

func TestWebhooks_BackoffAndRetryAfter(t *testing.T) {
	for n := 1; n < MaxAttempts; n++ {
		lo, _ := Backoff(n, 0)
		hi, _ := Backoff(n, 0.999999)
		if lo != backoffBase[n-1]/2 || hi > backoffBase[n-1] || hi < lo {
			t.Errorf("attempt %d: [%v, %v]", n, lo, hi)
		}
	}
	if _, ok := Backoff(MaxAttempts, 0.5); ok {
		t.Error("the 12th failure must be dead")
	}
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	if d, ok := RetryAfter("120", now); !ok || d != 2*time.Minute {
		t.Errorf("seconds: %v %v", d, ok)
	}
	if d, _ := RetryAfter("999999", now); d != RetryAfterCap {
		t.Errorf("cap: %v", d)
	}
	if d, ok := RetryAfter(now.Add(10*time.Minute).Format(http.TimeFormat), now); !ok || d != 10*time.Minute {
		t.Errorf("date: %v %v", d, ok)
	}
	if Classify(410) != OutcomeGone || Classify(204) != OutcomeOK || Classify(302) != OutcomeRetry || Classify(500) != OutcomeRetry {
		t.Error("classify")
	}
}

// W15 (unit part): the display form keeps the host and hides the path
// tail and the query, where tokens live.
func TestWebhooks_MaskURL(t *testing.T) {
	u, _ := url.Parse("https://hooks.example.com/services/T000/B000/XXXXSECRET?token=abc")
	m := MaskURL(u)
	if strings.Contains(m, "SECRET") || strings.Contains(m, "token") || !strings.HasPrefix(m, "https://hooks.example.com/") {
		t.Fatalf("masked %q", m)
	}
}

// W10: a sealed secret or URL opens only for its own row and column, and
// without LUMI_SECRET_KEY creation is refused (fail closed).
func TestWebhooks_SecretAADBindsRow(t *testing.T) {
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	box, err := secretbox.New(k, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := NewService(nil, box, nil, nil, nil, Config{}, zerolog.Nop())
	a, b := uuid.New(), uuid.New()
	sealed, err := s.seal(a, "secret_enc", []byte("whsec"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.open(a, "secret_enc", sealed); err != nil {
		t.Fatalf("own row: %v", err)
	}
	if _, err := s.open(b, "secret_enc", sealed); err == nil {
		t.Fatal("opened as another row")
	}
	if _, err := s.open(a, "url_enc", sealed); err == nil {
		t.Fatal("opened as another column")
	}
}

func TestWebhooks_RefuseWithoutKey(t *testing.T) {
	box, _ := secretbox.New(nil, nil)
	s := NewService(nil, box, nil, nil, nil, Config{Enabled: true}, zerolog.Nop())
	_, err := s.Create(context.Background(), Actor{UserID: uuid.New()}, uuid.New(), CreateInput{URL: "https://hooks.example.com/x"})
	var coded *domain.CodedError
	if !errors.As(err, &coded) || coded.Code != "secret_key_missing" || coded.Status != 409 {
		t.Fatalf("without a key: %v", err)
	}
	off := NewService(nil, box, nil, nil, nil, Config{}, zerolog.Nop())
	if _, err := off.Create(context.Background(), Actor{}, uuid.New(), CreateInput{}); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("webhooks off must be not found: %v", err)
	}
}

func TestWebhooks_PrefixAndTypes(t *testing.T) {
	for in, want := range map[string]string{"Projetos": "Projetos/", "/a/b/": "a/b/", "": ""} {
		if got, ok := NormalizePrefix(in); !ok || got != want {
			t.Errorf("%q → %q %v", in, got, ok)
		}
	}
	for _, bad := range []string{"../x", "a/../b", ".lumi/", "a//b"} {
		if _, ok := NormalizePrefix(bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
	f := Filter{Prefix: "Projetos/"}
	if !FilterMatches(f, domain.BookEvent{Type: domain.EventNoteUpdated, PathAt: "projetos/a.md"}, View{}) ||
		FilterMatches(f, domain.BookEvent{Type: domain.EventNoteUpdated, PathAt: "Outros/a.md"}, View{}) {
		t.Error("prefix filter")
	}
}

// W4, §14 Q1: the visibility of a re-keyed id is decided when the event
// is logged (pg rekeyTx, tested there end to end): rekeyed_hidden (an id
// minted inside an earlier rule, a move into a nested rule) is never
// delivered; rekeyed (the id was visible, opaque or not) sends its end
// without the new id; hidden (a visible note under a new rule, no re-key)
// sends its end without a path.
func TestWebhooks_NestedRuleRekeyNeverLeaksID(t *testing.T) {
	inner, next := "n0123456789abcdefghjkmnpqrs", "nzyxwvtsrqpnmkjhgfedcba9876"
	v := viewOf([]*folders.Rule{rule("A/"), rule("A/B/")}, map[string]string{next: "A/B/x.md"})
	hidden := domain.BookEvent{Type: domain.EventNoteDeleted, Reason: domain.ReasonRekeyedHidden, NoteID: inner,
		NewNoteID: next, PathAt: "A/B/x.md", OldPathAt: "A/x.md"}
	if got, ok := Decide(hidden, v); ok {
		t.Fatalf("nested re-key delivered: %+v", got)
	}
	visible := domain.BookEvent{Type: domain.EventNoteDeleted, Reason: domain.ReasonRekeyed, NoteID: inner,
		NewNoteID: next, PathAt: "A/B/x.md", OldPathAt: "Pub/x.md"}
	if got, ok := Decide(visible, v); !ok || got.NoteID != inner || got.NewNoteID != "" {
		t.Fatalf("visible opaque id's end: %+v %v", got, ok)
	}
	gone := domain.BookEvent{Type: domain.EventNoteDeleted, Reason: domain.ReasonHidden, NoteID: inner, PathAt: "A/B/x.md"}
	if got, ok := Decide(gone, v); !ok || got.PathAt != "" || got.NoteID != inner {
		t.Fatalf("hidden end: %+v %v", got, ok)
	}
}

// L1: a short or token-shaped first path segment is masked too; only a
// plain lowercase word stays readable.
func TestWebhooks_MaskURLHidesShortTokens(t *testing.T) {
	for raw, want := range map[string]string{
		"https://h.example.com/abc123":                "https://h.example.com/…",
		"https://h.example.com/T0K":                   "https://h.example.com/…",
		"https://h.example.com/deadbeef/x":            "https://h.example.com/…/…",
		"https://h.example.com/Secret":                "https://h.example.com/…",
		"https://h.example.com/hooks/T0K3N?k=v":       "https://h.example.com/hooks/…?…",
		"https://h.example.com/services/x":            "https://h.example.com/services/…",
		"https://h.example.com/averyveryverylongword": "https://h.example.com/…",
	} {
		u, _ := url.Parse(raw)
		if got := MaskURL(u); got != want {
			t.Errorf("%s → %s, want %s", raw, got, want)
		}
	}
}

// L2: the operator allow-list opens a private network, never loopback,
// link-local, multicast or a cloud metadata endpoint (also through NAT64).
func TestWebhooks_AllowListNeverLiftsLoopbackOrMetadata(t *testing.T) {
	suf, cidrs, err := ParseAllow("hooks.interno.example, 0.0.0.0/0, ::/0")
	if err != nil {
		t.Fatal(err)
	}
	p := Policy{AllowSuffixes: suf, AllowCIDRs: cidrs}
	listed, err := p.CheckURL("https://a.hooks.interno.example/x")
	if err != nil || !listed.Listed {
		t.Fatalf("listed host: %v", err)
	}
	other, _ := p.CheckURL("https://other.example.com/x")
	for _, a := range []string{"127.0.0.1", "::1", "169.254.169.254", "fe80::1", "fd00:ec2::254", "100.100.100.200",
		"168.63.129.16", "0.0.0.0", "::", "224.0.0.1", "64:ff9b::a9fe:a9fe", "64:ff9b::7f00:1", "::ffff:169.254.169.254"} {
		ip := netip.MustParseAddr(a)
		if p.addrAllowed(listed, ip) || p.addrAllowed(other, ip) {
			t.Errorf("%s lifted by the allow-list", a)
		}
	}
	if !p.addrAllowed(listed, netip.MustParseAddr("10.9.9.9")) || !p.addrAllowed(other, netip.MustParseAddr("10.20.1.1")) {
		t.Error("a private address on the list was refused")
	}
}

// L3: access invalidations are coalesced: a burst of requests is one
// queued pass per book (or one full pass), never a goroutine each.
func TestWebhooks_OwnerChecksCoalesced(t *testing.T) {
	s := NewService(nil, nil, nil, nil, nil, Config{}, zerolog.Nop())
	a, b := uuid.New(), uuid.New()
	for i := 0; i < 1000; i++ {
		s.RequestOwnerCheck(&a)
		s.RequestOwnerCheck(&b)
	}
	if len(s.owners.wake) != 1 {
		t.Fatalf("%d wake-ups queued", len(s.owners.wake))
	}
	all, books := s.owners.take()
	if all || len(books) != 2 {
		t.Fatalf("take: all %v books %v", all, books)
	}
	s.RequestOwnerCheck(&a)
	s.RequestOwnerCheck(nil)
	s.RequestOwnerCheck(&b)
	if all, books := s.owners.take(); !all || len(books) != 0 {
		t.Fatalf("a full pass absorbs the books: %v %v", all, books)
	}
}
