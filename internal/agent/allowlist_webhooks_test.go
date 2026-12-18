package agent

import (
	"net/http"
	"testing"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// W7 (docs/SPEC-EVENTS.md §6.3, §13): an `lpk_` token never creates,
// changes, rotates, tests or redrives a webhook, nor toggles the event
// log: no such route is on the agent allowlist, and webhook.manage is in
// the hard floor so no scope, role or policy lifts it. The pull API is a
// read an agent may use.
func TestAgent_WebhookRoutesForbidden(t *testing.T) {
	v := "0b4f6a52-6d1c-4d4b-9a59-5d6f3c9b7e10"
	w := "7c1e5d2a-8f3b-4c6e-a1d9-0b2c4e6f8a10"
	base := "/api/vaults/" + v
	for _, m := range []string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		for _, p := range []string{
			base + "/webhooks",
			base + "/webhooks/" + w,
			base + "/webhooks/" + w + "/rotate",
			base + "/webhooks/" + w + "/test",
			base + "/webhooks/" + w + "/deliveries",
			base + "/webhooks/" + w + "/deliveries/12/redeliver",
			base + "/webhooks/" + w + "/redrive",
			base + "/event-log",
		} {
			if _, _, ok := matchRoute(m, p); ok {
				t.Errorf("%s %s is on the agent allowlist", m, p)
			}
		}
	}
	if !domain.InAgentHardFloor(domain.CapWebhookManage) {
		t.Fatal("webhook.manage must be in the agent hard floor")
	}
	if _, _, ok := matchRoute(http.MethodGet, base+"/events"); !ok {
		t.Error("the pull API should be on the allowlist (a read under the token's scope)")
	}
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		if _, _, ok := matchRoute(m, base+"/events"); ok {
			t.Errorf("%s /events is on the allowlist", m)
		}
	}
}
