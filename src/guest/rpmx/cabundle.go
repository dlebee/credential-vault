package rpmx

import (
	"bytes"
	"encoding/pem"
	"errors"
	"crypto/x509"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// CABundle does what update-ca-trust's %post would (lab e16, Q6): it reads
// the p11-kit trust sources under root (ca-certificates-shared) and returns
// the PEM bundle of the roots trusted for TLS: marked trusted, not
// distrusted, and, if the source restricts extended key usage, allowed for
// server auth. n is the number of certificates.
func CABundle(root string) (pemBytes []byte, n int, err error) {
	files, _ := filepath.Glob(filepath.Join(root, "usr/share/pki/ca-trust-source/*.p11-kit"))
	if len(files) == 0 {
		return nil, 0, errors.New("no p11-kit trust source")
	}
	serverAuth := []byte{0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01}
	eku := map[string][]byte{} // SPKI DER -> EKU value
	var certs []*x509.Certificate
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, 0, err
		}
		for _, obj := range strings.Split(string(b), "[p11-kit-object-v1]")[1:] {
			attrs := map[string]string{}
			for _, l := range strings.Split(obj, "\n") {
				if k, v, ok := strings.Cut(l, ": "); ok && !strings.HasPrefix(l, "-") {
					attrs[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"`)
				}
			}
			i := strings.Index(obj, "-----BEGIN")
			if i < 0 {
				continue
			}
			blk, _ := pem.Decode([]byte(obj[i:]))
			if blk == nil {
				continue
			}
			class := attrs["class"]
			if class == "" && blk.Type == "CERTIFICATE" {
				class = "certificate" // the p11-kit files leave it out for certificates
			}
			switch class {
			case "x-certificate-extension":
				if attrs["object-id"] == "2.5.29.37" && blk.Type == "PUBLIC KEY" {
					eku[string(blk.Bytes)] = unpct(attrs["value"])
				}
			case "certificate":
				if attrs["trusted"] != "true" || attrs["x-distrusted"] == "true" || blk.Type != "CERTIFICATE" {
					continue
				}
				c, err := x509.ParseCertificate(blk.Bytes)
				if err != nil {
					continue
				}
				certs = append(certs, c)
			}
		}
	}
	var out bytes.Buffer
	for _, c := range certs {
		if v, ok := eku[string(c.RawSubjectPublicKeyInfo)]; ok && !bytes.Contains(v, serverAuth) {
			continue
		}
		pem.Encode(&out, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
		n++
	}
	if n == 0 {
		return nil, 0, errors.New("no trusted TLS roots in the trust source")
	}
	return out.Bytes(), n, nil
}

// WriteCABundle writes the bundle where ca-certificates-shared's symlinks
// (/etc/pki/tls/certs/ca-bundle.crt, /etc/ssl/certs/...) point.
func WriteCABundle(root string) (int, error) {
	b, n, err := CABundle(root)
	if err != nil {
		return 0, err
	}
	for _, p := range []string{"etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", "etc/pki/ca-trust/extracted/openssl/ca-bundle.trust.crt"} {
		full := filepath.Join(root, p)
		os.MkdirAll(filepath.Dir(full), 0o755)
		if err := os.WriteFile(full, b, 0o644); err != nil {
			return 0, err
		}
	}
	return n, nil
}

func unpct(s string) []byte {
	var b []byte
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b = append(b, byte(v))
				i += 2
				continue
			}
		}
		b = append(b, s[i])
	}
	return b
}
