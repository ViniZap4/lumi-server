package domain

import (
	"fmt"
	"strings"
)

// Client kinds a session is issued to (sessions.client, migration 0013).
// The operations executor derives the origin of a headless write from it:
// op:web, op:tui, op:apple or op:cli (docs/SPEC-OPS.md §10.5). The kind is
// declared once at sign-in (`client` in the login, register or device-link
// redeem body) and never read from a write request.
const (
	ClientWeb   = "web"
	ClientTUI   = "tui"
	ClientApple = "apple"
	ClientCLI   = "cli"
	// ClientExchange is a session a trusted backend obtained through the
	// token exchange (docs/SPEC-ENTERPRISE.md §9.12.5). It is never
	// accepted by NormaliseClient: no login, register or redeem body can
	// declare it. Ops origin op:exchange.
	ClientExchange = "exchange"
)

// DefaultClient is the kind of a session whose sign-in did not say (older
// clients, scripts, invite sign-ups): the plain CLI.
const DefaultClient = ClientCLI

// NormaliseClient validates a declared client kind. Empty means
// DefaultClient; anything outside the four kinds is ErrValidation.
func NormaliseClient(raw string) (string, error) {
	c := strings.ToLower(strings.TrimSpace(raw))
	switch c {
	case "":
		return DefaultClient, nil
	case ClientWeb, ClientTUI, ClientApple, ClientCLI:
		return c, nil
	}
	return "", fmt.Errorf("%w: client must be web, tui, apple or cli", ErrValidation)
}

// ClientOf is the kind of a session, DefaultClient when unset.
func (s Session) ClientOf() string {
	if s.Client == "" {
		return DefaultClient
	}
	return s.Client
}
