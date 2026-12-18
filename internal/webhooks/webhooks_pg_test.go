package webhooks_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rs/zerolog"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
	"github.com/ViniZap4/lumi-server/internal/secretbox"
	"github.com/ViniZap4/lumi-server/internal/specops/events"
	"github.com/ViniZap4/lumi-server/internal/storage/pg"
	"github.com/ViniZap4/lumi-server/internal/webhooks"
)

// ---- fixture --------------------------------------------------------------------------------

type fakeAccess struct {
	mu    sync.Mutex
	roles map[uuid.UUID]domain.CapabilitySet
}

func (f *fakeAccess) RoleForUser(_ context.Context, _ uuid.UUID, u uuid.UUID) (domain.Role, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	caps, ok := f.roles[u]
	if !ok {
		return domain.Role{}, domain.ErrNotFound
	}
	return domain.Role{Name: "r", Capabilities: caps}, nil
}

func (f *fakeAccess) set(u uuid.UUID, caps domain.CapabilitySet) {
	f.mu.Lock()
	f.roles[u] = caps
	f.mu.Unlock()
}

type fakeRules struct{ rules []*folders.Rule }

func (f *fakeRules) Rules(context.Context, uuid.UUID) ([]*folders.Rule, error) { return f.rules, nil }

type fakeNotify struct {
	mu      sync.Mutex
	admins  []string
	notices []string
}

func (f *fakeNotify) NoticeBookAdmins(_ context.Context, _ uuid.UUID, _ uuid.UUID, reason string) {
	f.mu.Lock()
	f.admins = append(f.admins, reason)
	f.mu.Unlock()
}

func (f *fakeNotify) Notice(_ uuid.UUID, _ []uuid.UUID, reason string, _ uuid.UUID) {
	f.mu.Lock()
	f.notices = append(f.notices, reason)
	f.mu.Unlock()
}

// receiver is an https endpoint that answers the challenge, records every
// delivery and answers events with a chosen status.
type receiver struct {
	// hold, when set, makes every event delivery wait for it (a hanging
	// receiver); pings answer at once
	hold     chan struct{}
	mu       sync.Mutex
	srv      *httptest.Server
	got      []delivered
	status   int
	noEcho   bool
	pingSeen int
}

type delivered struct {
	header http.Header
	body   []byte
	env    map[string]any
}

func (r *receiver) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	b, _ := io.ReadAll(req.Body)
	var env map[string]any
	_ = json.Unmarshal(b, &env)
	r.mu.Lock()
	defer r.mu.Unlock()
	if env["type"] == "webhook.ping" {
		r.pingSeen++
		if r.noEcho {
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		ch, _ := env["data"].(map[string]any)["challenge"].(string)
		_, _ = w.Write([]byte(ch))
		return
	}
	r.got = append(r.got, delivered{header: req.Header.Clone(), body: b, env: env})
	if hold := r.hold; hold != nil {
		r.mu.Unlock()
		select {
		case <-hold:
		case <-req.Context().Done():
		}
		r.mu.Lock()
	}
	st := r.status
	if st == 0 {
		st = 204
	}
	w.WriteHeader(st)
}

func (r *receiver) deliveries() []delivered {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]delivered(nil), r.got...)
}

func (r *receiver) setStatus(s int) {
	r.mu.Lock()
	r.status = s
	r.mu.Unlock()
}

type env struct {
	t      *testing.T
	ctx    context.Context
	pool   *pgxpool.Pool
	store  *pg.WebhookStore
	notes  *pg.NoteStore
	svc    *webhooks.Service
	access *fakeAccess
	rules  *fakeRules
	notify *fakeNotify
	recv   *receiver
	owner  domain.User
	vault  domain.Vault
	box    *secretbox.Box
	skew   time.Duration
	hostMu sync.Mutex
	hosts  map[string]string // host → receiver address
}

// route serves https://<host> (a *.example.com name) from h.
func (e *env) route(host string, h http.Handler) *httptest.Server {
	srv := httptest.NewTLSServer(h)
	e.t.Cleanup(srv.Close)
	e.hostMu.Lock()
	e.hosts[host] = srv.Listener.Addr().String()
	e.hostMu.Unlock()
	return srv
}

// hostIP gives each routed host its own public-looking address.
func hostIP(host string) netip.Addr {
	var n byte
	for _, c := range host {
		n = n*31 + byte(c)
	}
	return netip.AddrFrom4([4]byte{93, 184, 216, 10 + n%200})
}

var sharedKey = func() []byte {
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	return k
}()

func newEnv(t *testing.T) *env {
	t.Helper()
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
	t.Cleanup(pool.Close)
	// every subscription of earlier tests goes, so a round only sends this test's
	if _, err := pool.Exec(ctx, `DELETE FROM webhook_subscriptions`); err != nil {
		t.Fatal(err)
	}
	suffix := uuid.NewString()[:8]
	owner, err := pg.NewUserStore(pool).CreateUser(ctx, pg.CreateUserInput{Username: "wh-" + suffix, PasswordHash: "x"})
	if err != nil {
		t.Fatal(err)
	}
	v, err := pg.NewVaultStore(pool).Create(ctx, domain.Vault{ID: uuid.New(), Slug: "wh-" + suffix, Name: "Wh", CreatedBy: owner.ID,
		OwnerUserID: owner.ID, CreatedAt: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	box, _ := secretbox.New(sharedKey, nil)
	e := &env{t: t, ctx: ctx, pool: pool, store: pg.NewWebhookStore(pool), notes: pg.NewNoteStore(pool),
		access: &fakeAccess{roles: map[uuid.UUID]domain.CapabilitySet{}}, rules: &fakeRules{}, notify: &fakeNotify{},
		recv: &receiver{}, owner: owner, vault: v, box: box}
	e.access.set(owner.ID, domain.SeedRoles()["Admin"])
	e.recv.srv = httptest.NewTLSServer(e.recv)
	t.Cleanup(e.recv.srv.Close)
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM vaults WHERE id = $1`, v.ID)
	})
	e.svc = webhooks.NewService(e.store, box, e.access, e.rules, pg.NewAuditStore(pool),
		webhooks.Config{Enabled: true, RefKey: box.Derive("webhook-file-ref")}, zerolog.Nop())
	e.svc.SetNotifier(e.notify)
	e.hosts = map[string]string{"example.com": e.recv.srv.Listener.Addr().String()}
	e.svc.SetSender(&webhooks.Sender{
		Resolve: func(_ context.Context, host string) ([]netip.Addr, error) {
			e.hostMu.Lock()
			_, ok := e.hosts[host]
			e.hostMu.Unlock()
			if !ok {
				return nil, errors.New("no such host")
			}
			return []netip.Addr{hostIP(host)}, nil
		},
		RootCAs: e.recv.srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs,
		DialTarget: func(ap netip.AddrPort) string {
			e.hostMu.Lock()
			defer e.hostMu.Unlock()
			for h, addr := range e.hosts {
				if hostIP(h) == ap.Addr() {
					return addr
				}
			}
			return "127.0.0.1:1"
		},
	})
	e.svc.SetClock(func() time.Time { return time.Now().Add(e.skew) })
	e.svc.SetShutdownGrace(300 * time.Millisecond)
	return e
}

func (e *env) actor() webhooks.Actor {
	return webhooks.Actor{UserID: e.owner.ID, StepUp: true, IP: "203.0.113.9"}
}

func (e *env) create(in webhooks.CreateInput) webhooks.Created {
	e.t.Helper()
	if in.URL == "" {
		in.URL = "https://example.com/hook"
	}
	c, err := e.svc.Create(e.ctx, e.actor(), e.vault.ID, in)
	if err != nil {
		e.t.Fatalf("create: %v", err)
	}
	return c
}

func (e *env) note(as uuid.UUID, id, path string) {
	e.t.Helper()
	now := time.Now().UTC()
	if _, err := e.notes.Upsert(domain.WithEventActor(e.ctx, as, "user"), domain.Note{ID: id, VaultID: e.vault.ID, Path: path,
		Title: "Título secreto", CreatedAt: now, UpdatedAt: now}); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) round() {
	e.t.Helper()
	if _, err := e.svc.FanOut(e.ctx); err != nil {
		e.t.Fatal(err)
	}
	e.send()
}

// send runs claims until nothing is due, waiting for each claim's sends
// (the dispatcher's loop, made synchronous for the tests).
func (e *env) send() {
	e.t.Helper()
	for i := 0; i < 1000; i++ {
		n, err := e.svc.SendDue(e.ctx)
		if err != nil {
			e.t.Fatal(err)
		}
		e.svc.Drain()
		if n == 0 {
			return
		}
	}
	e.t.Fatal("send never settled")
}

func (e *env) dueNow(subID uuid.UUID) {
	e.t.Helper()
	if _, err := e.pool.Exec(e.ctx, `UPDATE webhook_deliveries SET next_attempt_at = NOW() - interval '1 second'
 WHERE subscription_id = $1 AND state = 'pending'`, subID); err != nil {
		e.t.Fatal(err)
	}
}

func keyOf(t *testing.T, secret string) []byte {
	k, err := events.DecodeSecret(secret)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// ---- tests ----------------------------------------------------------------------------------

// A subscription receives a signed Standard Webhooks delivery for a note
// created after it: exactly the documented headers, a signature that
// verifies with the secret shown once, sub_seq 1, no book seq and no
// title or path.
func TestWebhooks_EndToEndSignedDelivery(t *testing.T) {
	e := newEnv(t)
	c := e.create(webhooks.CreateInput{})
	if !strings.HasPrefix(c.Secret, "whsec_") || c.Subscription.URL != "https://example.com/hook" {
		t.Fatalf("created %+v", c)
	}
	e.note(e.owner.ID, "plano", "Pasta/plano.md")
	e.round()
	got := e.recv.deliveries()
	if len(got) != 1 {
		t.Fatalf("%d deliveries", len(got))
	}
	d := got[0]
	for k := range d.header {
		switch strings.ToLower(k) {
		case "webhook-id", "webhook-timestamp", "webhook-signature", "content-type", "user-agent", "content-length", "accept-encoding", "connection":
		default:
			t.Errorf("unexpected header %s", k)
		}
	}
	if d.header.Get("User-Agent") != webhooks.UserAgent {
		t.Errorf("user-agent %q", d.header.Get("User-Agent"))
	}
	res := events.Verify([][]byte{keyOf(t, c.Secret)}, d.header.Get("webhook-id"), d.header.Get("webhook-timestamp"),
		d.header.Get("webhook-signature"), d.body, time.Now().Unix(), nil)
	if res != events.ResultOK {
		t.Fatalf("signature: %s", res)
	}
	if d.env["type"] != "note.created" || d.env["sub_seq"] != float64(1) || d.env["actor"] != e.owner.ID.String() {
		t.Fatalf("envelope %s", d.body)
	}
	if _, ok := d.env["seq"]; ok || strings.Contains(string(d.body), "Pasta") || strings.Contains(string(d.body), "secreto") {
		t.Fatalf("leak in %s", d.body)
	}
	if d.header.Get("webhook-id") != d.env["id"] {
		t.Fatal("webhook-id is not the event id")
	}
}

// W11: an endpoint that does not echo the challenge is never registered.
func TestWebhooks_VerificationRequired(t *testing.T) {
	e := newEnv(t)
	e.recv.noEcho = true
	_, err := e.svc.Create(e.ctx, e.actor(), e.vault.ID, webhooks.CreateInput{URL: "https://example.com/hook"})
	var coded *domain.CodedError
	if !errors.As(err, &coded) || coded.Code != "endpoint_unverified" {
		t.Fatalf("unverified endpoint: %v", err)
	}
	if subs, _ := e.store.ListSubscriptions(e.ctx, &e.vault.ID, ""); len(subs) != 0 {
		t.Fatal("an unverified subscription was stored")
	}
	// an unresolvable or private destination is destination_blocked, no detail
	_, err = e.svc.Create(e.ctx, e.actor(), e.vault.ID, webhooks.CreateInput{URL: "https://nowhere.example.org/hook"})
	if !errors.As(err, &coded) || coded.Code != "destination_blocked" {
		t.Fatalf("unresolvable: %v", err)
	}
}

// W6: creating a subscription notifies every book Admin and is audited
// with the host (never the URL) and the responsibility notice.
func TestWebhooks_CreateNotifiesAdmins(t *testing.T) {
	e := newEnv(t)
	c := e.create(webhooks.CreateInput{URL: "https://example.com/hook/T0K3N?key=abc"})
	if len(e.notify.admins) != 1 || e.notify.admins[0] != webhooks.NoticeCreated {
		t.Fatalf("notices %v", e.notify.admins)
	}
	var payload string
	if err := e.pool.QueryRow(e.ctx, `SELECT payload::text FROM audit_log WHERE action = 'webhook.create' AND vault_id = $1`, e.vault.ID).Scan(&payload); err != nil {
		t.Fatalf("no audit: %v", err)
	}
	if !strings.Contains(payload, `"responsibility_notice": true`) || !strings.Contains(payload, c.Subscription.ID.String()) ||
		strings.Contains(payload, "T0K3N") || strings.Contains(payload, "key=abc") {
		t.Fatalf("audit payload %s", payload)
	}
}

// W5: sub_seq is gapless among delivered events: activity under a
// restricted folder takes no sub_seq, and a move into the folder reads as
// a hidden delete (the earlier create of that note is never sent once it
// is under the rule).
func TestWebhooks_SubSeqGapless(t *testing.T) {
	e := newEnv(t)
	e.rules.rules = []*folders.Rule{{ID: uuid.New(), Prefix: "RH/", PrefixFold: folders.Fold("RH/")}}
	e.create(webhooks.CreateInput{})
	e.note(e.owner.ID, "a", "Pub/a.md")
	e.note(e.owner.ID, "h1", "RH/h1.md")
	e.note(e.owner.ID, "h2", "RH/h2.md")
	e.note(e.owner.ID, "b", "Pub/b.md")
	e.note(e.owner.ID, "b", "RH/b.md") // move in
	e.round()
	got := e.recv.deliveries()
	sort.Slice(got, func(i, j int) bool { return got[i].env["sub_seq"].(float64) < got[j].env["sub_seq"].(float64) })
	// b's create is checked against its current path (under the rule by
	// the time it is sent), so only the hidden delete of b goes out
	want := []string{"note.created:a", "note.deleted:b"}
	if len(got) != len(want) {
		t.Fatalf("%d deliveries, want %d", len(got), len(want))
	}
	for i, d := range got {
		data := d.env["data"].(map[string]any)
		if d.env["sub_seq"] != float64(i+1) || d.env["type"].(string)+":"+data["note_id"].(string) != want[i] {
			t.Fatalf("delivery %d: %s", i, d.body)
		}
		if strings.Contains(string(d.body), "RH") || strings.Contains(string(d.body), "h1") {
			t.Fatalf("restricted leak: %s", d.body)
		}
	}
	if data := got[1].env["data"].(map[string]any); data["reason"] != "hidden" {
		t.Fatalf("move in: %s", got[1].body)
	}
}

// W4 end to end: nothing under a restricted folder reaches the receiver,
// even with a subscription owner on its allow-list.
func TestWebhooks_RestrictedNeverDeliveredEndToEnd(t *testing.T) {
	e := newEnv(t)
	owner := e.owner.ID
	e.rules.rules = []*folders.Rule{{ID: uuid.New(), Prefix: "RH/", PrefixFold: folders.Fold("RH/"),
		ACL: []folders.ACL{{SubjectKind: folders.SubjectUser, SubjectID: &owner, Level: folders.Write}}}}
	e.create(webhooks.CreateInput{Types: []string{"note.*", "file.*"}})
	e.note(e.owner.ID, "h", "RH/h.md")
	if _, err := e.notes.RecordFile(e.ctx, e.vault.ID, domain.FileChange{Path: "RH/anexo.pdf", Op: domain.FileOpPut, SHA256: "x", Size: 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.notes.Delete(e.ctx, e.vault.ID, "h"); err != nil {
		t.Fatal(err)
	}
	e.round()
	if got := e.recv.deliveries(); len(got) != 0 {
		t.Fatalf("restricted activity delivered: %s", got[0].body)
	}
}

// W13: the owner losing webhook.manage (or note.read) disables the
// subscription at once with owner_lost_access, and pending deliveries
// are dropped, never sent.
func TestWebhooks_OwnerLostAccessDisables(t *testing.T) {
	e := newEnv(t)
	c := e.create(webhooks.CreateInput{})
	e.recv.setStatus(500)
	e.note(e.owner.ID, "a", "a.md")
	e.round() // one failed attempt: pending
	e.access.set(e.owner.ID, domain.SeedRoles()["Viewer"])
	if err := e.svc.CheckOwners(e.ctx, &e.vault.ID); err != nil {
		t.Fatal(err)
	}
	sub, err := e.store.GetSubscription(e.ctx, c.Subscription.ID)
	if err != nil {
		t.Fatal(err)
	}
	if sub.Status != webhooks.StatusDisabled || sub.DisabledReason != webhooks.ReasonOwnerLostAccess {
		t.Fatalf("status %s/%s", sub.Status, sub.DisabledReason)
	}
	var pending, dropped int
	_ = e.pool.QueryRow(e.ctx, `SELECT count(*) FILTER (WHERE state='pending'), count(*) FILTER (WHERE state='dropped')
 FROM webhook_deliveries WHERE subscription_id = $1`, sub.ID).Scan(&pending, &dropped)
	if pending != 0 || dropped != 1 {
		t.Fatalf("pending %d dropped %d", pending, dropped)
	}
	n := len(e.recv.deliveries())
	e.recv.setStatus(204)
	e.dueNow(sub.ID)
	e.note(e.owner.ID, "b", "b.md")
	e.round()
	if len(e.recv.deliveries()) != n {
		t.Fatal("a disabled subscription still sends")
	}
	if len(e.notify.notices) == 0 {
		t.Fatal("the owner was not told")
	}
}

// W17: the payload is rendered at send: a person erased between a
// failed attempt and its retry is gone from the retry, and actor.erased
// follows so receivers can scrub.
func TestWebhooks_RetryAfterErasureScrubbed(t *testing.T) {
	e := newEnv(t)
	c := e.create(webhooks.CreateInput{})
	ana, err := pg.NewUserStore(e.pool).CreateUser(e.ctx, pg.CreateUserInput{Username: "wh-ana-" + uuid.NewString()[:8], PasswordHash: "x"})
	if err != nil {
		t.Fatal(err)
	}
	e.recv.setStatus(503)
	e.note(ana.ID, "a", "a.md")
	e.round()
	first := e.recv.deliveries()
	if len(first) != 1 || first[0].env["actor"] != ana.ID.String() {
		t.Fatalf("first attempt %v", first)
	}
	if err := pg.NewUserStore(e.pool).Delete(e.ctx, ana.ID, false); err != nil {
		t.Fatal(err)
	}
	e.recv.setStatus(204)
	e.dueNow(c.Subscription.ID)
	e.round()
	got := e.recv.deliveries()[1:] // one round sends concurrently: match by type
	if len(got) != 2 {
		t.Fatalf("%d deliveries after the retry", len(got))
	}
	var retry, erased delivered
	for _, d := range got {
		switch d.env["type"] {
		case "note.created":
			retry = d
		case "actor.erased":
			erased = d
		}
	}
	if retry.env == nil || erased.env == nil {
		t.Fatalf("deliveries %v", got)
	}
	if _, ok := retry.env["actor"]; ok || strings.Contains(string(retry.body), ana.ID.String()) {
		t.Fatalf("erased actor in the retry: %s", retry.body)
	}
	if retry.header.Get("webhook-id") != first[0].header.Get("webhook-id") || retry.env["sub_seq"] != float64(1) {
		t.Fatal("a retry must keep webhook-id and sub_seq")
	}
	if erased.env["data"].(map[string]any)["actor_id"] != ana.ID.String() || erased.env["sub_seq"] != float64(2) {
		t.Fatalf("actor.erased: %s", erased.body)
	}
}

// W18: a delivery row is sent only when it, its subscription and its
// event belong to the same book.
func TestWebhooks_CrossBookIsolation(t *testing.T) {
	e := newEnv(t)
	c := e.create(webhooks.CreateInput{})
	other, err := pg.NewVaultStore(e.pool).Create(e.ctx, domain.Vault{ID: uuid.New(), Slug: "wh-o-" + uuid.NewString()[:8], Name: "O",
		CreatedBy: e.owner.ID, OwnerUserID: e.owner.ID, CreatedAt: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = e.pool.Exec(context.Background(), `DELETE FROM vaults WHERE id = $1`, other.ID) })
	if err := e.store.SetEventLog(e.ctx, other.ID, true); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if _, err := e.notes.Upsert(e.ctx, domain.Note{ID: "x", VaultID: other.ID, Path: "x.md", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	var seq int64
	var id string
	if err := e.pool.QueryRow(e.ctx, `SELECT seq, id FROM book_events WHERE vault_id = $1`, other.ID).Scan(&seq, &id); err != nil {
		t.Fatal(err)
	}
	for _, vault := range []uuid.UUID{other.ID, e.vault.ID} {
		if _, err := e.pool.Exec(e.ctx, `INSERT INTO webhook_deliveries (subscription_id, vault_id, event_seq, event_id, event_type, sub_seq, state)
VALUES ($1, $2, $3, $4, 'note.created', (SELECT COALESCE(MAX(sub_seq), 0) + 1 FROM webhook_deliveries WHERE subscription_id = $1), 'pending')`,
			c.Subscription.ID, vault, seq, id); err != nil {
			t.Fatal(err)
		}
	}
	e.send()
	if got := e.recv.deliveries(); len(got) != 0 {
		t.Fatalf("another book's event was sent: %s", got[0].body)
	}
	var dropped int
	_ = e.pool.QueryRow(e.ctx, `SELECT count(*) FROM webhook_deliveries WHERE subscription_id = $1 AND state = 'dropped'`, c.Subscription.ID).Scan(&dropped)
	if dropped != 2 {
		t.Fatalf("dropped %d, want 2", dropped)
	}
}

// W15: the URL is stored sealed and every view shows the host and a
// masked path, never the token in the path or query.
func TestWebhooks_AdminViewMasksURL(t *testing.T) {
	e := newEnv(t)
	e.create(webhooks.CreateInput{URL: "https://example.com/services/T0K3NPATH/more?token=S3CR3T"})
	items, err := e.svc.AdminList(e.ctx, nil, "")
	if err != nil || len(items) != 1 {
		t.Fatalf("list %v %v", items, err)
	}
	b, _ := json.Marshal(items)
	if strings.Contains(string(b), "T0K3NPATH") || strings.Contains(string(b), "S3CR3T") || items[0].Host != "example.com" {
		t.Fatalf("admin view %s", b)
	}
	var enc []byte
	_ = e.pool.QueryRow(e.ctx, `SELECT url_enc FROM webhook_subscriptions WHERE vault_id = $1`, e.vault.ID).Scan(&enc)
	if strings.Contains(string(enc), "S3CR3T") || strings.Contains(string(enc), "example.com") {
		t.Fatal("the URL is stored in clear")
	}
}

// §4: during a rotation's overlap a delivery carries both signatures
// (newest first) and a receiver holding either secret verifies it.
func TestWebhooks_RotationSignsWithBoth(t *testing.T) {
	e := newEnv(t)
	c := e.create(webhooks.CreateInput{})
	r, err := e.svc.Rotate(e.ctx, e.actor(), e.vault.ID, c.Subscription.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !r.Subscription.Rotating || r.Secret == c.Secret {
		t.Fatalf("rotation %+v", r.Subscription)
	}
	e.note(e.owner.ID, "a", "a.md")
	e.round()
	d := e.recv.deliveries()[0]
	sig := d.header.Get("webhook-signature")
	if len(strings.Fields(sig)) != 2 {
		t.Fatalf("signature header %q", sig)
	}
	for _, s := range []string{c.Secret, r.Secret} {
		if res := events.Verify([][]byte{keyOf(t, s)}, d.header.Get("webhook-id"), d.header.Get("webhook-timestamp"), sig, d.body,
			time.Now().Unix(), nil); res != events.ResultOK {
			t.Fatalf("verify with one secret: %s", res)
		}
	}
	// after the overlap the old secret is destroyed and no longer signs
	e.skew = 25 * time.Hour
	if err := e.svc.Prune(e.ctx); err != nil {
		t.Fatal(err)
	}
	sub, _ := e.store.GetSubscription(e.ctx, c.Subscription.ID)
	if sub.SecretPrevEnc != nil {
		t.Fatal("the previous secret outlived its overlap")
	}
}

// §7.1: a 410 disables the subscription (gone); a 5xx schedules a retry
// with backoff; a personal book's webhooks are its owner's only.
func TestWebhooks_GoneAndPersonalBook(t *testing.T) {
	e := newEnv(t)
	c := e.create(webhooks.CreateInput{})
	e.recv.setStatus(410)
	e.note(e.owner.ID, "a", "a.md")
	e.round()
	sub, _ := e.store.GetSubscription(e.ctx, c.Subscription.ID)
	if sub.Status != webhooks.StatusDisabled || sub.DisabledReason != webhooks.ReasonGone {
		t.Fatalf("410: %s/%s", sub.Status, sub.DisabledReason)
	}

	if _, err := e.pool.Exec(e.ctx, `UPDATE vaults SET kind = 'personal' WHERE id = $1`, e.vault.ID); err != nil {
		t.Fatal(err)
	}
	admin := uuid.New()
	e.access.set(admin, domain.SeedRoles()["Admin"])
	_, err := e.svc.Create(e.ctx, webhooks.Actor{UserID: admin, StepUp: true}, e.vault.ID, webhooks.CreateInput{URL: "https://example.com/x"})
	var coded *domain.CodedError
	if !errors.As(err, &coded) || coded.Code != "personal_book" {
		t.Fatalf("an admin subscribed on a personal book: %v", err)
	}
}

// §5: the pull API answers 409 while the log is off, serves the log in
// seq order with `seq` and without restricted events, and 410 below the
// floor once retention pruned it.
func TestEvents_PullAPI(t *testing.T) {
	e := newEnv(t)
	var coded *domain.CodedError
	if _, err := e.svc.Pull(e.ctx, e.vault.ID, 0, 10); !errors.As(err, &coded) || coded.Code != "events_disabled" {
		t.Fatalf("log off: %v", err)
	}
	if _, err := e.svc.SetEventLog(e.ctx, e.actor(), e.vault.ID, true); err != nil {
		t.Fatal(err)
	}
	e.rules.rules = []*folders.Rule{{ID: uuid.New(), Prefix: "RH/", PrefixFold: folders.Fold("RH/")}}
	e.note(e.owner.ID, "a", "a.md")
	e.note(e.owner.ID, "h", "RH/h.md")
	e.note(e.owner.ID, "b", "b.md")
	p, err := e.svc.Pull(e.ctx, e.vault.ID, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Events) != 2 || p.Head != 3 || p.More {
		t.Fatalf("page %+v", p)
	}
	var first map[string]any
	_ = json.Unmarshal(p.Events[0], &first)
	if first["seq"] != float64(1) || first["sub_seq"] != nil {
		t.Fatalf("pull envelope %s", p.Events[0])
	}
	p, _ = e.svc.Pull(e.ctx, e.vault.ID, 0, 1)
	if !p.More || p.Head != 1 {
		t.Fatalf("paged %+v", p)
	}
	// retention: everything is older than the cut
	if _, _, err := e.store.Prune(e.ctx, time.Now().Add(time.Minute), time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	var resync *webhooks.ResyncError
	if _, err := e.svc.Pull(e.ctx, e.vault.ID, 1, 10); !errors.As(err, &resync) || resync.Head != 3 {
		t.Fatalf("below the floor: %v", err)
	}
	if p, err := e.svc.Pull(e.ctx, e.vault.ID, 3, 10); err != nil || len(p.Events) != 0 {
		t.Fatalf("at the floor: %+v %v", p, err)
	}
}
