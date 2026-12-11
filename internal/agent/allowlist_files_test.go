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

// Batch import (docs/SPEC-LIVROS-SERVIDORES.md §2.4) is session-only.
func TestAllowlist_NoImportRoute(t *testing.T) {
	v := "0b4f6a52-6d1c-4d4b-9a59-5d6f3c9b7e10"
	for _, m := range []string{http.MethodGet, http.MethodPost, http.MethodPut} {
		if _, _, ok := matchRoute(m, "/api/vaults/"+v+"/import"); ok {
			t.Errorf("%s import is on the agent allowlist", m)
		}
	}
}

// The book settings (the `properties:` schema among them, SPEC-PROPRIEDADES
// §2.3) are a person's: no agent route reaches them.
func TestAllowlist_NoBookSettings(t *testing.T) {
	for _, m := range []string{http.MethodGet, http.MethodPatch, http.MethodPut, http.MethodPost} {
		if _, _, ok := matchRoute(m, "/api/vaults/v1/settings"); ok {
			t.Fatalf("%s settings is agent-reachable", m)
		}
	}
}
