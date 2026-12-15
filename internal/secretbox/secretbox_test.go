package secretbox

import (
	"bytes"
	"encoding/base64"
	"errors"
	"testing"
)

func rawKey(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func TestSecrets_AADBindsRow(t *testing.T) {
	box, err := New(rawKey(1), nil)
	if err != nil {
		t.Fatal(err)
	}
	where := AAD{"mfa_factors", "row-a", "secret_enc"}
	sealed, kid, err := box.Seal(where, []byte("seed"))
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := box.Open(where, sealed, kid); err != nil || string(pt) != "seed" {
		t.Fatalf("open: %q %v", pt, err)
	}
	for _, other := range []AAD{
		{"mfa_factors", "row-b", "secret_enc"},
		{"identity_providers", "row-a", "secret_enc"},
		{"mfa_factors", "row-a", "other"},
	} {
		if _, err := box.Open(other, sealed, kid); !errors.Is(err, ErrOpen) {
			t.Fatalf("opened under %v: %v", other, err)
		}
	}
	sealed[len(sealed)-1] ^= 1
	if _, err := box.Open(where, sealed, kid); !errors.Is(err, ErrOpen) {
		t.Fatal("tampered ciphertext opened")
	}
}

func TestSecrets_RefuseWithoutKey(t *testing.T) {
	box, err := FromEnv(func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	if box.Enabled() {
		t.Fatal("enabled without a key")
	}
	if _, _, err := box.Seal(AAD{"t", "r", "c"}, []byte("x")); !errors.Is(err, ErrNoKey) {
		t.Fatalf("seal without key: %v", err)
	}
	var nilBox *Box
	if _, err := nilBox.Open(AAD{}, nil, nil); !errors.Is(err, ErrNoKey) {
		t.Fatalf("nil box: %v", err)
	}
	if _, err := FromEnv(func(k string) string {
		if k == "LUMI_SECRET_KEY" {
			return "not-base64-of-32"
		}
		return ""
	}); err == nil {
		t.Fatal("malformed key accepted")
	}
}

func TestSecrets_PreviousKeyOpens(t *testing.T) {
	old, _ := New(rawKey(1), nil)
	where := AAD{"mfa_factors", "r", "secret_enc"}
	sealed, kid, _ := old.Seal(where, []byte("seed"))
	env := map[string]string{
		"LUMI_SECRET_KEY":          base64.StdEncoding.EncodeToString(rawKey(2)),
		"LUMI_SECRET_KEY_PREVIOUS": base64.StdEncoding.EncodeToString(rawKey(1)),
	}
	rot, err := FromEnv(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := rot.Open(where, sealed, kid); err != nil || string(pt) != "seed" {
		t.Fatalf("previous key: %q %v", pt, err)
	}
	if !rot.NeedsRotation(kid) {
		t.Fatal("old key id should need rotation")
	}
}
