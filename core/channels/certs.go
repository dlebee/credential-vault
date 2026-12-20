package channels

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

const (
	caCertName     = "ca.pem"
	caKeyName      = "ca.key"
	serverCertName = "server.pem"
	serverKeyName  = "server.key"

	// tenYears is how long a new certificate is valid. Leaf dates are
	// clamped to the vault CA so a leaf never outlives its issuer.
	tenYears = 10 * 365 * 24 * time.Hour
)

type issued struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	der  []byte
}

// prepareTLS loads or creates the vault CA and this channel's certificates.
// caPath, certPath, and keyPath are the client files named in the start map.
func prepareTLS(root, vault, plugin, channel string) (cfg *tls.Config, caPath, certPath, keyPath string, err error) {
	caDir, err := mkdirUnder(root, "channels", vault)
	if err != nil {
		return nil, "", "", "", err
	}
	chDir, err := mkdirUnder(root, "channels", vault, plugin, channel)
	if err != nil {
		return nil, "", "", "", err
	}
	ca, err := loadOrCreateCA(caDir, vault)
	if err != nil {
		return nil, "", "", "", err
	}
	caPath = filepath.Join(chDir, CAFile)
	if err := writeAtomic(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.der})); err != nil {
		return nil, "", "", "", err
	}
	server, err := loadOrCreateLeaf(chDir, serverCertName, serverKeyName, ca, false, "127.0.0.1")
	if err != nil {
		return nil, "", "", "", err
	}
	clientCN := plugin + "-" + channel
	if _, err := loadOrCreateLeaf(chDir, CertFile, KeyFile, ca, true, clientCN); err != nil {
		return nil, "", "", "", err
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	cfg = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{leafTLS(server, ca)},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
	}
	return cfg, caPath, filepath.Join(chDir, CertFile), filepath.Join(chDir, KeyFile), nil
}

func leafTLS(leaf, ca *issued) tls.Certificate {
	return tls.Certificate{
		Certificate: [][]byte{leaf.der, ca.der},
		PrivateKey:  leaf.key,
		Leaf:        leaf.cert,
	}
}

func loadOrCreateCA(dir, vault string) (*issued, error) {
	certPath := filepath.Join(dir, caCertName)
	keyPath := filepath.Join(dir, caKeyName)
	if _, err := os.Lstat(certPath); err == nil {
		got, err := loadIssued(certPath, keyPath)
		if err != nil {
			return nil, err
		}
		if !got.cert.IsCA {
			return nil, fmt.Errorf("channels: %s is not a CA", certPath)
		}
		if time.Now().After(got.cert.NotAfter) {
			return nil, fmt.Errorf("channels: vault CA expired")
		}
		return got, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("channels: stat %s: %w", certPath, err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("channels: ca key: %w", err)
	}
	serial, err := newSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "cv-" + vault},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(tenYears),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("channels: ca certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("channels: ca certificate: %w", err)
	}
	if err := writePair(certPath, keyPath, der, key); err != nil {
		return nil, err
	}
	return &issued{cert: cert, key: key, der: der}, nil
}

func loadOrCreateLeaf(dir, certName, keyName string, ca *issued, client bool, cn string) (*issued, error) {
	certPath := filepath.Join(dir, certName)
	keyPath := filepath.Join(dir, keyName)
	if _, err := os.Lstat(certPath); err == nil {
		got, err := loadIssued(certPath, keyPath)
		if err != nil {
			return nil, err
		}
		if err := got.cert.CheckSignatureFrom(ca.cert); err != nil {
			return nil, fmt.Errorf("channels: %s is not signed by the vault CA: %w", certPath, err)
		}
		if time.Now().After(got.cert.NotAfter) || time.Now().Before(got.cert.NotBefore) {
			return nil, fmt.Errorf("channels: %s is outside its validity", certPath)
		}
		if !client && !hasIP(got.cert, net.IPv4(127, 0, 0, 1)) {
			return nil, fmt.Errorf("channels: %s has no 127.0.0.1 address", certPath)
		}
		return got, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("channels: stat %s: %w", certPath, err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("channels: key: %w", err)
	}
	serial, err := newSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	exp := now.Add(tenYears)
	if !exp.Before(ca.cert.NotAfter) {
		exp = ca.cert.NotAfter
	}
	if !exp.After(now.Add(time.Hour)) {
		return nil, errors.New("channels: vault CA expires too soon to issue a certificate")
	}
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              exp,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		BasicConstraintsValid: true,
	}
	if client {
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	} else {
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tpl.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		return nil, fmt.Errorf("channels: certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("channels: certificate: %w", err)
	}
	if err := writePair(certPath, keyPath, der, key); err != nil {
		return nil, err
	}
	return &issued{cert: cert, key: key, der: der}, nil
}

func writePair(certPath, keyPath string, der []byte, key *ecdsa.PrivateKey) error {
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return fmt.Errorf("channels: marshal key: %w", err)
	}
	if err := writeAtomic(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})); err != nil {
		return err
	}
	if err := writeAtomic(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})); err != nil {
		return err
	}
	return nil
}

func loadIssued(certPath, keyPath string) (*issued, error) {
	certPEM, err := readRegular(certPath, maxCertBytes)
	if err != nil {
		return nil, err
	}
	keyPEM, err := readRegular(keyPath, maxCertBytes)
	if err != nil {
		return nil, err
	}
	cert, der, err := parseCertPEM(certPEM)
	if err != nil {
		return nil, fmt.Errorf("channels: %s: %w", certPath, err)
	}
	key, err := parseKeyPEM(keyPEM)
	if err != nil {
		return nil, fmt.Errorf("channels: %s: %w", keyPath, err)
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) {
		return nil, fmt.Errorf("channels: %s does not match %s", keyPath, certPath)
	}
	return &issued{cert: cert, key: key, der: der}, nil
}

func parseCertPEM(pemBytes []byte) (*x509.Certificate, []byte, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, nil, errors.New("not a certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, nil, err
	}
	return cert, block.Bytes, nil
}

func parseKeyPEM(pemBytes []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("not a private key")
	}
	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	return key, nil
}

func hasIP(cert *x509.Certificate, ip net.IP) bool {
	for _, got := range cert.IPAddresses {
		if got.Equal(ip) {
			return true
		}
	}
	return false
}

func newSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("channels: serial: %w", err)
	}
	if n.Sign() == 0 {
		return big.NewInt(1), nil
	}
	return n, nil
}
