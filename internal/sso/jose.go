package sso

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
)

// MaxIDToken is the largest compact JWS accepted (§9.5 step 1).
const MaxIDToken = 64 << 10

// jwk is one JSON Web Key as published in a JWKS.
type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// pubKey is a usable verification key.
type pubKey struct {
	kty string // RSA | EC
	alg string // "" when the JWK does not pin one
	pub crypto.PublicKey
}

// parseJWKS reads a JWKS document into kid → key. Keys that are not RSA
// or EC P-256, have no kid, or are marked for encryption are skipped.
func parseJWKS(b []byte) (map[string]pubKey, error) {
	var doc struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	out := map[string]pubKey{}
	for _, k := range doc.Keys {
		if k.Kid == "" || (k.Use != "" && k.Use != "sig") {
			continue
		}
		switch k.Kty {
		case "RSA":
			n, err1 := b64(k.N)
			e, err2 := b64(k.E)
			if err1 != nil || err2 != nil || len(n) < 256 || len(e) == 0 || len(e) > 4 {
				continue // < 2048-bit RSA is refused
			}
			eb := new(big.Int).SetBytes(e)
			out[k.Kid] = pubKey{kty: "RSA", alg: k.Alg, pub: &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(eb.Int64())}}
		case "EC":
			if k.Crv != "P-256" {
				continue
			}
			x, err1 := b64(k.X)
			y, err2 := b64(k.Y)
			if err1 != nil || err2 != nil || len(x) != 32 || len(y) != 32 {
				continue
			}
			raw := append([]byte{4}, append(x, y...)...)
			pk, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
			if err != nil {
				continue
			}
			out[k.Kid] = pubKey{kty: "EC", alg: k.Alg, pub: pk}
		}
	}
	return out, nil
}

func b64(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

// jws is a parsed compact JWS (signature not yet checked).
type jws struct {
	Alg    string
	Kid    string
	Claims map[string]any
	input  []byte
	sig    []byte
}

var errMalformed = errors.New("malformed")

// parseJWS splits and decodes a compact JWS (§9.5 step 1).
func parseJWS(raw string) (jws, error) {
	if len(raw) == 0 || len(raw) > MaxIDToken {
		return jws{}, errMalformed
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return jws{}, errMalformed
	}
	hb, err := b64(parts[0])
	if err != nil {
		return jws{}, errMalformed
	}
	var hdr struct {
		Alg  string `json:"alg"`
		Kid  string `json:"kid"`
		Crit []any  `json:"crit"`
	}
	if err := json.Unmarshal(hb, &hdr); err != nil || hdr.Crit != nil {
		return jws{}, errMalformed
	}
	pb, err := b64(parts[1])
	if err != nil {
		return jws{}, errMalformed
	}
	var claims map[string]any
	if err := json.Unmarshal(pb, &claims); err != nil || claims == nil {
		return jws{}, errMalformed
	}
	sig, err := b64(parts[2])
	if err != nil {
		return jws{}, errMalformed
	}
	return jws{Alg: hdr.Alg, Kid: hdr.Kid, Claims: claims, input: []byte(parts[0] + "." + parts[1]), sig: sig}, nil
}

// keyFits reports whether k may verify a token signed with alg.
func keyFits(k pubKey, alg string) bool {
	if k.alg != "" && k.alg != alg {
		return false
	}
	switch alg {
	case "RS256":
		return k.kty == "RSA"
	case "ES256":
		return k.kty == "EC"
	}
	return false
}

// verifySig checks the signature for RS256 (PKCS#1 v1.5) or ES256 (raw
// r||s, 64 bytes).
func verifySig(t jws, k pubKey) bool {
	sum := sha256.Sum256(t.input)
	switch t.Alg {
	case "RS256":
		pk, ok := k.pub.(*rsa.PublicKey)
		return ok && rsa.VerifyPKCS1v15(pk, crypto.SHA256, sum[:], t.sig) == nil
	case "ES256":
		pk, ok := k.pub.(*ecdsa.PublicKey)
		if !ok || len(t.sig) != 64 {
			return false
		}
		r := new(big.Int).SetBytes(t.sig[:32])
		s := new(big.Int).SetBytes(t.sig[32:])
		return ecdsa.Verify(pk, sum[:], r, s)
	}
	return false
}
