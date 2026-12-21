package main

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/ViniZap4/lumi-server/internal/sso"
)

func bootCfg() config {
	return config{databaseURL: "postgres://x", root: "/tmp/x", port: 8080, maxFileMB: 25, auditRetentionDays: 30,
		registration: "invite-only", allowedOrigins: []string{"https://lumi.example"}, publicBaseURL: "https://api.lumi.example",
		fedFileMBps: 32, fedFileQuotaMB: 10240}
}

// TestDeviceFlow_InvalidURIRefusesBoot: an invalid
// LUMI_DEVICE_VERIFICATION_URI stops the server at boot (§11.6, T35).
func TestDeviceFlow_InvalidURIRefusesBoot(t *testing.T) {
	c := bootCfg()
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
	c.deviceVerificationURI = "https://lumi.example/#/dispositivo"
	if err := c.validate(); err != nil {
		t.Fatalf("valid URI refused: %v", err)
	}
	for _, bad := range []string{"https://phish.example/#/dispositivo", "http://lumi.example/", "https://lumi.example/?a=1", "lumi://device"} {
		c.deviceVerificationURI = bad
		if err := c.validate(); err == nil || !strings.Contains(err.Error(), "LUMI_DEVICE_VERIFICATION_URI") {
			t.Errorf("%q booted: %v", bad, err)
		}
	}
}

// TestDeviceFlow_VerificationURINotSettableByAdmin: no provider config
// key, policy or admin field carries a verification URI (env only, D3).
func TestDeviceFlow_VerificationURINotSettableByAdmin(t *testing.T) {
	for _, typ := range []reflect.Type{reflect.TypeOf(sso.Config{}), reflect.TypeOf(sso.ProviderInput{})} {
		for i := 0; i < typ.NumField(); i++ {
			if strings.Contains(strings.ToLower(typ.Field(i).Tag.Get("json")), "verification") {
				t.Fatalf("%s.%s", typ.Name(), typ.Field(i).Name)
			}
		}
	}
	// A policy key of that name is refused before anything is read.
	if _, err := (&sso.Service{}).SetPolicy(context.Background(), sso.Actor{}, "device_verification_uri", "https://phish.example/"); err == nil {
		t.Fatal("a policy set the verification URI")
	}
}

// TestExchange_EnvFlagValues: LUMI_TOKEN_EXCHANGE is on or off.
func TestExchange_EnvFlagValues(t *testing.T) {
	c := bootCfg()
	for _, v := range []string{"", "off", "on"} {
		c.tokenExchange = v
		if err := c.validate(); err != nil {
			t.Fatalf("%q: %v", v, err)
		}
	}
	c.tokenExchange = "yes"
	if err := c.validate(); err == nil {
		t.Fatal("LUMI_TOKEN_EXCHANGE=yes accepted")
	}
}
