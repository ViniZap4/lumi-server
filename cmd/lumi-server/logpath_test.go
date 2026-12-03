package main

import (
	"strings"
	"testing"
)

// The access log never records a calendar feed secret.
func TestLogPathRedactsCalendarTokens(t *testing.T) {
	p := "/api/calendars/lpc_" + strings.Repeat("a", 43) + ".ics"
	if got := logPath(p); strings.Contains(got, "aaaa") {
		t.Fatalf("logPath leaked the token: %q", got)
	}
	if got := logPath("/api/vaults/x/notes"); got != "/api/vaults/x/notes" {
		t.Fatalf("logPath changed an ordinary path: %q", got)
	}
}
