package agent

import (
	"net/http"
	"testing"
)

// Attachments v1 are session-only (SPEC.md "Files", SPEC-AI §3.4): no
// files route may match the agent allowlist.
func TestAllowlist_NoFilesRoutes(t *testing.T) {
	v := "0b4f6a52-6d1c-4d4b-9a59-5d6f3c9b7e10"
	for _, m := range []string{http.MethodGet, http.MethodHead, http.MethodPut, http.MethodDelete, http.MethodPost} {
		for _, p := range []string{
			"/api/vaults/" + v + "/files",
			"/api/vaults/" + v + "/files/a.png",
			"/api/vaults/" + v + "/files/dir/a.png",
			"/api/vaults/" + v + "/files/notes/content",
		} {
			if _, _, ok := matchRoute(m, p); ok {
				t.Errorf("%s %s is on the agent allowlist", m, p)
			}
		}
	}
}
