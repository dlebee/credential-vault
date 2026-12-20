//go:build fakes

package internet

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
)

const jwtKID = "lab"

// signES256 returns a compact JWS (ES256) over claims.
func signES256(key *ecdsa.PrivateKey, claims map[string]any) (string, error) {
	if key == nil {
		return "", fmt.Errorf("internet: sign jwt: nil key")
	}
	header, err := encodeJWTPart(map[string]string{"alg": "ES256", "typ": "JWT", "kid": jwtKID})
	if err != nil {
		return "", fmt.Errorf("internet: sign jwt header: %w", err)
	}
	payload, err := encodeJWTPart(claims)
	if err != nil {
		return "", fmt.Errorf("internet: sign jwt payload: %w", err)
	}
	sum := sha256.Sum256([]byte(header + "." + payload))
	r, s, err := ecdsa.Sign(rand.Reader, key, sum[:])
	if err != nil {
		return "", fmt.Errorf("internet: sign jwt: %w", err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return header + "." + payload + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func encodeJWTPart(v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// jwksDocument is the public half of key as a JWKS.
func jwksDocument(key *ecdsa.PrivateKey) ([]byte, error) {
	if key == nil || key.Curve != elliptic.P256() {
		return nil, fmt.Errorf("internet: jwks: expected a P-256 key")
	}
	body := map[string]any{
		"keys": []map[string]string{{
			"kty": "EC",
			"crv": "P-256",
			"use": "sig",
			"alg": "ES256",
			"kid": jwtKID,
			"x":   base64.RawURLEncoding.EncodeToString(padCoord(key.X)),
			"y":   base64.RawURLEncoding.EncodeToString(padCoord(key.Y)),
		}},
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("internet: jwks: %w", err)
	}
	return raw, nil
}

func padCoord(n *big.Int) []byte {
	b := make([]byte, 32)
	if n != nil {
		n.FillBytes(b)
	}
	return b
}
