package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// macIdentity is what this vault keeps to serve az on the Mac: a
// certificate authority only that az trusts, and the secret that makes the
// vault's placeholders recognisable. Both private parts stay in the vault.
type macIdentity struct {
	caPEM  []byte
	ca     *x509.Certificate
	key    *ecdsa.PrivateKey
	secret []byte

	mu     sync.Mutex
	leaves map[string]*tls.Certificate
}

const (
	placeholderMark = "cv-placeholder-"
	maxLeaves       = 256
	leafLife        = 30 * 24 * time.Hour
)

// openMacIdentity reads the identity kept in dir, or makes it.
func openMacIdentity(dir string) (*macIdentity, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "identity.pem")
	raw, err := os.ReadFile(path)
	if err == nil {
		if id, err := parseMacIdentity(raw); err == nil {
			return id, nil
		}
		// Unreadable or expired: a new one replaces it, and the files on
		// the Mac are written again from it.
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	raw, err = newMacIdentity()
	if err != nil {
		return nil, err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, path); err != nil {
		return nil, err
	}
	return parseMacIdentity(raw)
}

func newMacIdentity() ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := newSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Credential Vault, az on this Mac"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	out := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	out = append(out, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})...)
	return append(out, pem.EncodeToMemory(&pem.Block{Type: "PLACEHOLDER SECRET", Bytes: secret})...), nil
}

func parseMacIdentity(raw []byte) (*macIdentity, error) {
	id := &macIdentity{leaves: map[string]*tls.Certificate{}}
	for {
		var b *pem.Block
		b, raw = pem.Decode(raw)
		if b == nil {
			break
		}
		switch b.Type {
		case "CERTIFICATE":
			c, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				return nil, err
			}
			id.ca, id.caPEM = c, pem.EncodeToMemory(b)
		case "PRIVATE KEY":
			k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
			if err != nil {
				return nil, err
			}
			id.key, _ = k.(*ecdsa.PrivateKey)
		case "PLACEHOLDER SECRET":
			id.secret = b.Bytes
		}
	}
	if id.ca == nil || id.key == nil || len(id.secret) != 32 || !id.key.PublicKey.Equal(id.ca.PublicKey) {
		return nil, errors.New("az on the Mac: the vault's identity file is incomplete")
	}
	if time.Now().Add(leafLife).After(id.ca.NotAfter) {
		return nil, errors.New("az on the Mac: the vault's certificate has expired")
	}
	return id, nil
}

func newSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
}

// leaf is the certificate the proxy shows az for host.
func (m *macIdentity) leaf(host string) (*tls.Certificate, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	if c := m.leaves[host]; c != nil && now.Add(time.Hour).Before(c.Leaf.NotAfter) {
		return c, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := newSerial()
	if err != nil {
		return nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Credential Vault"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(leafLife),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(host); ip != nil {
		tpl.IPAddresses = []net.IP{ip}
	} else {
		tpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, m.ca, &key.PublicKey, m.key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	c := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
	if len(m.leaves) >= maxLeaves {
		clear(m.leaves)
	}
	m.leaves[host] = c
	return c, nil
}

// placeholderClaims is what an access placeholder says about itself.
type placeholderClaims struct {
	Audience string `json:"aud"`
	Tenant   string `json:"tid,omitempty"`
	User     string `json:"upn,omitempty"`
	Issued   int64  `json:"iat"`
	Expires  int64  `json:"exp"`
	Note     string `json:"cv"`
}

func (m *macIdentity) sign(s string) string {
	h := hmac.New(sha256.New, m.secret)
	h.Write([]byte(s))
	return placeholderMark + base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

// refreshPlaceholder stands where az keeps its refresh token.
func (m *macIdentity) refreshPlaceholder() string { return m.sign("refresh") }

func (m *macIdentity) isRefreshPlaceholder(s string) bool {
	return hmac.Equal([]byte(s), []byte(m.refreshPlaceholder()))
}

// accessPlaceholder looks like an access token (az reads its claims) and
// names the audience it stands for. Azure would refuse it.
func (m *macIdentity) accessPlaceholder(c placeholderClaims) (string, error) {
	c.Note = "placeholder: the real token stays in the vault"
	body, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	s := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`)) + "." + base64.RawURLEncoding.EncodeToString(body)
	return s + "." + m.sign(s), nil
}

var errForeignPlaceholder = errors.New("this placeholder was not made by this vault")

// readPlaceholder returns an access placeholder's claims. ok is false for
// anything that is not a placeholder at all; one this vault did not make
// is an error.
func (m *macIdentity) readPlaceholder(tok string) (c placeholderClaims, ok bool, err error) {
	if !strings.Contains(tok, placeholderMark) {
		return c, false, nil
	}
	i := strings.LastIndexByte(tok, '.')
	if i < 0 || !hmac.Equal([]byte(tok[i+1:]), []byte(m.sign(tok[:i]))) {
		return c, true, errForeignPlaceholder
	}
	_, body, _ := strings.Cut(tok[:i], ".")
	raw, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		return c, true, errForeignPlaceholder
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return c, true, fmt.Errorf("%w: %v", errForeignPlaceholder, err)
	}
	return c, true, nil
}
