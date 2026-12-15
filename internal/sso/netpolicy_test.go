package sso

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

// TestSSO_SSRFMetadataIP: the cloud metadata address is refused (T10).
func TestSSO_SSRFMetadataIP(t *testing.T) {
	_, err := getJSON(context.Background(), NetPolicy{}.Client(), "https://169.254.169.254/latest/meta-data", capDocument, nil)
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("metadata IP: %v", err)
	}
	if err := CheckURL("http://idp.example.com/.well-known/openid-configuration"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("plain http accepted: %v", err)
	}
}

// TestSSO_SSRFPrivateCIDR: private and loopback ranges are refused
// unless listed in LUMI_SSO_ALLOWED_CIDRS.
func TestSSO_SSRFPrivateCIDR(t *testing.T) {
	for _, u := range []string{"https://10.0.0.1/x", "https://192.168.1.1/x", "https://127.0.0.1:1/x", "https://[::1]:1/x", "https://100.64.0.1/x"} {
		if _, err := getJSON(context.Background(), NetPolicy{}.Client(), u, capDocument, nil); !errors.Is(err, ErrBlocked) {
			t.Errorf("%s: %v", u, err)
		}
	}
	p := NetPolicy{AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}
	if err := p.checkAddr(netip.MustParseAddr("10.1.2.3")); err != nil {
		t.Fatalf("allow-listed CIDR refused: %v", err)
	}
	if err := p.checkAddr(netip.MustParseAddr("192.168.0.1")); err == nil {
		t.Fatal("unlisted private address allowed")
	}
}

// TestSSO_SSRFRedirectRefused: a 3xx is an error, never followed.
func TestSSO_SSRFRedirectRefused(t *testing.T) {
	followed := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/target" {
			followed = true
			_, _ = w.Write([]byte(`{}`))
			return
		}
		http.Redirect(w, r, "/target", http.StatusFound)
	}))
	defer srv.Close()
	p := NetPolicy{AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, RootCAs: poolOf(srv)}
	_, err := getJSON(context.Background(), p.Client(), srv.URL+"/start", capDocument, nil)
	if !errors.Is(err, ErrBlocked) || followed {
		t.Fatalf("redirect: err=%v followed=%v", err, followed)
	}
}

// TestSSO_SSRFRebindAtDial: the check runs on the address resolved at
// dial time, not on the host name ("localhost" resolves to loopback).
func TestSSO_SSRFRebindAtDial(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{}`)) }))
	defer srv.Close()
	port := netip.MustParseAddrPort(srv.Listener.Addr().String()).Port()
	u := "https://localhost:" + itoa(int(port)) + "/"
	_, err := getJSON(context.Background(), NetPolicy{RootCAs: poolOf(srv)}.Client(), u, capDocument, nil)
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("name resolving to loopback: %v", err)
	}
	// The same server is reachable once its range is allowed.
	p := NetPolicy{AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}, RootCAs: poolOf(srv)}
	if _, err := getJSON(context.Background(), p.Client(), srv.URL+"/", capDocument, nil); err != nil {
		t.Fatalf("allowed: %v", err)
	}
}

func TestSSO_ResponseCap(t *testing.T) {
	big := make([]byte, capJWKS+10)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(big) }))
	defer srv.Close()
	p := NetPolicy{AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, RootCAs: poolOf(srv)}
	if _, err := getJSON(context.Background(), p.Client(), srv.URL, capJWKS, nil); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("oversized body: %v", err)
	}
}
