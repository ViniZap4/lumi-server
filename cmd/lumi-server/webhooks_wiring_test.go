package main

import (
	"testing"
	"time"
)

// The webhook env is read strictly: bad values stop the start instead of
// silently falling back (an allow-list typo would otherwise open or close
// destinations by surprise).
func TestWebhookConfig_Env(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	cfg, co, err := webhookConfig(env(nil))
	if err != nil || cfg.Enabled || cfg.Workers != 8 || cfg.Retention != 30*24*time.Hour || co != 30*time.Second {
		t.Fatalf("defaults: %+v %v %v", cfg, co, err)
	}
	cfg, co, err = webhookConfig(env(map[string]string{"LUMI_WEBHOOKS_ENABLED": "true", "LUMI_WEBHOOK_WORKERS": "12",
		"LUMI_WEBHOOK_ALLOW": "hooks.interno.example, 10.20.0.0/16", "LUMI_EVENTS_RETENTION": "14d", "LUMI_EVENTS_CONTENT_COALESCE": "1m"}))
	if err != nil || !cfg.Enabled || cfg.Workers != 12 || cfg.Retention != 14*24*time.Hour || co != time.Minute ||
		len(cfg.Policy.AllowSuffixes) != 1 || len(cfg.Policy.AllowCIDRs) != 1 {
		t.Fatalf("set: %+v %v %v", cfg, co, err)
	}
	for k, v := range map[string]string{"LUMI_WEBHOOK_WORKERS": "0", "LUMI_WEBHOOK_ALLOW": "10.0.0.0/99",
		"LUMI_EVENTS_RETENTION": "3d", "LUMI_EVENTS_CONTENT_COALESCE": "1s"} {
		if _, _, err := webhookConfig(env(map[string]string{k: v})); err == nil {
			t.Errorf("%s=%s accepted", k, v)
		}
	}
}
