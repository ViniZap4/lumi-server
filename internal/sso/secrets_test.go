package sso

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"
)

func key(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

// TestSecrets_AADBindsRow: a sealed secret only opens for the table, row
// and column it was sealed for (T20).
func TestSecrets_AADBindsRow(t *testing.T) {
	s, _ := NewSecrets(key(t), nil)
	ct, kid, err := s.Seal("identity_providers", "row-1", "client_secret_enc", []byte("s3cret"))
	if err != nil || kid == "" {
		t.Fatal(err)
	}
	if bytes.Contains(ct, []byte("s3cret")) {
		t.Fatal("plaintext in ciphertext")
	}
	if pt, err := s.Open("identity_providers", "row-1", "client_secret_enc", ct); err != nil || string(pt) != "s3cret" {
		t.Fatalf("open: %v %q", err, pt)
	}
	for _, c := range [][3]string{
		{"identity_providers", "row-2", "client_secret_enc"},
		{"identity_providers", "row-1", "other"},
		{"mfa_factors", "row-1", "client_secret_enc"},
	} {
		if _, err := s.Open(c[0], c[1], c[2], ct); !errors.Is(err, ErrSecretOpen) {
			t.Errorf("%v opened: %v", c, err)
		}
	}
}

// TestSecrets_RefuseWithoutKey: no key, no sealing (§9.8).
func TestSecrets_RefuseWithoutKey(t *testing.T) {
	s, _ := NewSecrets(nil, nil)
	if s.Available() {
		t.Fatal("available without key")
	}
	if _, _, err := s.Seal("t", "r", "c", []byte("x")); !errors.Is(err, ErrSecretKeyMissing) {
		t.Fatalf("seal without key: %v", err)
	}
	t.Setenv("LUMI_SECRET_KEY", "")
	t.Setenv("LUMI_SECRET_KEY_FILE", "")
	t.Setenv("LUMI_SECRET_KEY_PREVIOUS", "")
	e, err := SecretsFromEnv()
	if err != nil || e.Available() {
		t.Fatalf("env without key: %v %v", err, e.Available())
	}
	t.Setenv("LUMI_SECRET_KEY", "c2hvcnQ=")
	if _, err := SecretsFromEnv(); err == nil {
		t.Fatal("short key accepted")
	}
}

// TestSecrets_RotationReencrypts: with the previous key configured, old
// values open and Reseal moves them to the new key.
func TestSecrets_RotationReencrypts(t *testing.T) {
	oldK, newK := key(t), key(t)
	old, _ := NewSecrets(oldK, nil)
	ct, oldID, _ := old.Seal("identity_providers", "r", "client_secret_enc", []byte("v"))
	rot, _ := NewSecrets(newK, oldK)
	ct2, newID, err := rot.Reseal("identity_providers", "r", "client_secret_enc", ct)
	if err != nil || newID == oldID {
		t.Fatalf("reseal: %v %s %s", err, newID, oldID)
	}
	only, _ := NewSecrets(newK, nil)
	if pt, err := only.Open("identity_providers", "r", "client_secret_enc", ct2); err != nil || string(pt) != "v" {
		t.Fatalf("new key cannot open: %v", err)
	}
	if _, err := only.Open("identity_providers", "r", "client_secret_enc", ct); err == nil {
		t.Fatal("old ciphertext opened without the previous key")
	}
}
