package deviceflow

import (
	"errors"
	"net"
	"net/url"
	"strings"
)

// MaxVerificationURI bounds LUMI_DEVICE_VERIFICATION_URI (§11.6).
const MaxVerificationURI = 512

// CheckVerificationURI validates LUMI_DEVICE_VERIFICATION_URI at boot
// (docs/SPEC-ENTERPRISE.md §11.6, T35): an absolute https URL (http only
// for localhost, 127.0.0.1 and ::1), no userinfo, no query, at most 512
// bytes, whose origin is one of LUMI_ALLOWED_ORIGINS. A fragment is
// allowed (the web app routes by fragment). The server refuses to start
// when it fails: there is no silent fallback.
func CheckVerificationURI(raw string, allowedOrigins []string) error {
	if raw == "" || len(raw) > MaxVerificationURI {
		return errors.New("must be an absolute URL of at most 512 bytes")
	}
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Host == "" || u.Opaque != "" {
		return errors.New("must be an absolute URL")
	}
	host := u.Hostname()
	switch u.Scheme {
	case "https":
	case "http":
		if host != "localhost" && host != "127.0.0.1" && host != "::1" {
			return errors.New("must be https (http only for localhost)")
		}
	default:
		return errors.New("must be https")
	}
	if u.User != nil || strings.Contains(u.Host, "@") {
		return errors.New("must not carry userinfo")
	}
	if u.RawQuery != "" || u.ForceQuery || strings.Contains(strings.SplitN(raw, "#", 2)[0], "?") {
		return errors.New("must not carry a query string")
	}
	if strings.ContainsAny(raw, " \t\r\n\\") {
		return errors.New("must not contain whitespace or backslashes")
	}
	origin := u.Scheme + "://" + u.Host
	if p := u.Port(); p != "" {
		if _, err := net.LookupPort("tcp", p); err != nil {
			return errors.New("invalid port")
		}
	}
	for _, o := range allowedOrigins {
		if strings.TrimRight(o, "/") == origin {
			return nil
		}
	}
	return errors.New("its origin must be in LUMI_ALLOWED_ORIGINS")
}

// CompleteURI is verification_uri_complete (§11.6): the code goes
// inside the fragment when the URI has one, otherwise as the query.
func CompleteURI(base, userCode string) string {
	return base + "?code=" + url.QueryEscape(userCode)
}
