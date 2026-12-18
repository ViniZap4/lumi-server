package admin

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/webhooks"
)

type fakeWebhooks struct {
	mu      sync.Mutex
	rows    map[uuid.UUID]*webhooks.SubView
	actions []string
}

func (f *fakeWebhooks) AdminList(_ context.Context, vault *uuid.UUID, status string) ([]webhooks.SubView, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []webhooks.SubView
	for _, v := range f.rows {
		if (vault == nil || (v.VaultID != nil && *v.VaultID == *vault)) && (status == "" || v.Status == status) {
			out = append(out, *v)
		}
	}
	return out, nil
}

func (f *fakeWebhooks) AdminAction(_ context.Context, _, _ *uuid.UUID, _ string, id uuid.UUID, action string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.rows[id]
	if !ok {
		return domain.ErrNotFound
	}
	f.actions = append(f.actions, action)
	switch action {
	case "pause":
		v.Status = webhooks.StatusPaused
	case "resume":
		v.Status = webhooks.StatusActive
	case "disable":
		v.Status, v.DisabledReason = webhooks.StatusDisabled, webhooks.ReasonAdmin
	}
	return nil
}

func (f *fakeWebhooks) AdminDelete(_ context.Context, _, _ *uuid.UUID, _ string, id uuid.UUID) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.rows[id]; !ok {
		return domain.ErrNotFound
	}
	delete(f.rows, id)
	return nil
}

func (f *fakeWebhooks) AdminStats(context.Context) (webhooks.Stats, error) {
	return webhooks.Stats{Subscriptions: map[string]int{"active": 1}, Deliveries: map[string]int{"pending": 2}, OldestPendingSeconds: 3}, nil
}

// The admin webhook routes: list (masked URL only), stats, pause, resume,
// disable and delete, each documented in admin-v1.yaml (the samples check
// runs on every response here).
func TestAdminWebhooks_Routes(t *testing.T) {
	h := newHarness(t)
	vault := uuid.New()
	id := uuid.New()
	rate := 0.5
	fw := &fakeWebhooks{rows: map[uuid.UUID]*webhooks.SubView{id: {
		ID: id, VaultID: &vault, OwnerID: uuid.New(), Host: "hooks.example.com", URL: "https://hooks.example.com/abcd…/…?…",
		Types: []string{"note.*"}, Scope: "ids", Status: webhooks.StatusActive, CreatedAt: time.Now().UTC(), SuccessRate24h: &rate,
	}}}
	h.api.Webhooks = fw

	r := h.do(t, http.MethodGet, "/admin/v1/webhooks?vault="+vault.String(), h.token, "")
	if r.status != 200 || !strings.Contains(r.body, `"url_masked":"https://hooks.example.com/abcd…/…?…"`) {
		t.Fatalf("list: %d %s", r.status, r.body)
	}
	if r := h.do(t, http.MethodGet, "/admin/v1/webhooks?status=weird", h.token, ""); r.status != 400 {
		t.Fatalf("bad status filter: %d", r.status)
	}
	if r := h.do(t, http.MethodGet, "/admin/v1/webhooks/stats", h.token, ""); r.status != 200 {
		t.Fatalf("stats: %d %s", r.status, r.body)
	}
	for _, a := range []string{"pause", "resume", "disable"} {
		if r := h.do(t, http.MethodPost, "/admin/v1/webhooks/"+id.String()+"/"+a, h.token, ""); r.status != 204 {
			t.Fatalf("%s: %d %s", a, r.status, r.body)
		}
	}
	if r := h.do(t, http.MethodPost, "/admin/v1/webhooks/"+uuid.NewString()+"/pause", h.token, ""); r.status != 404 {
		t.Fatalf("unknown: %d", r.status)
	}
	if r := h.do(t, http.MethodDelete, "/admin/v1/webhooks/"+id.String(), h.token, ""); r.status != 204 {
		t.Fatalf("delete: %d %s", r.status, r.body)
	}
	if r := h.do(t, http.MethodGet, "/admin/v1/webhooks", "", ""); r.status != 401 {
		t.Fatalf("no token: %d", r.status)
	}
	if strings.Join(fw.actions, ",") != "pause,resume,disable" {
		t.Fatalf("actions %v", fw.actions)
	}
}

// M3 (docs/SPEC-EVENTS.md §9): disabling an account runs the webhook owner
// re-check hook, so its subscriptions stop at once; enabling does not.
func TestAdmin_DisableRunsOwnerCheck(t *testing.T) {
	h := newHarness(t)
	u := h.addUser("ana")
	var got []uuid.UUID
	h.svc.OnUserDisabled = func(id uuid.UUID) { got = append(got, id) }
	if r := h.do(t, http.MethodPost, "/admin/v1/users/"+u.ID.String()+"/disable", h.token, ""); r.status >= 300 {
		t.Fatalf("disable: %d %s", r.status, r.body)
	}
	if r := h.do(t, http.MethodPost, "/admin/v1/users/"+u.ID.String()+"/enable", h.token, ""); r.status >= 300 {
		t.Fatalf("enable: %d %s", r.status, r.body)
	}
	if len(got) != 1 || got[0] != u.ID {
		t.Fatalf("hook calls %v", got)
	}
}
