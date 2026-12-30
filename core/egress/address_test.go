package egress

import (
	"context"
	"crypto/tls"
	"net"
	"testing"

	"github.com/dlebee/credential-vault/spec/manifest"
)

const addressManifest = `manifest: 1
id: kevaso
name: Kevaso
version: "0.1.0"
protocol: cv.plugin.v1
author: credential-vault
repository: github.com/dlebee/credential-vault
daemons:
  kvod: {}
networkRules:
  dynamic: true
assets:
  plugin.wasm: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  kvod-linux-arm64: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
`

// A rule for an address reaches that address only, private or not, without a
// lookup, and only with a hello that names no other server.
func TestAddressRule(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	m, err := manifest.Parse([]byte(addressManifest))
	if err != nil {
		t.Fatal(err)
	}
	if err := h.store.ApplyInstall("prod", m, nil); err != nil {
		t.Fatal(err)
	}
	h.id = Identity{Vault: "prod", Plugin: "kevaso", Daemon: "kvod"}
	hosts := []string{"192.168.1.20:6443", "100.64.1.2:6443", "8.8.4.4:6443"}
	if _, err := h.store.AskAddresses(context.Background(), "prod", "kevaso", "kvod", hosts, "test"); err != nil {
		t.Fatal(err)
	}
	for _, target := range hosts {
		if code, body := h.roundTrip(t, target, false); code != 200 || h.lastDial() != target {
			t.Fatalf("%s: %d %s, dialed %s", target, code, body, h.lastDial())
		}
	}
	if n := h.resolver.calls.Load(); n != 0 {
		t.Fatalf("%d lookups", n)
	}
	before := h.dials.Load()
	for target, reason := range map[string]string{
		"192.168.1.21:6443":          "private address",
		"192.168.1.20:443":           "private address",
		"8.8.8.8:6443":               "IP addresses never match a name rule",
		"[::ffff:192.168.1.20]:6443": "private address",
		"192.168.276:6443":           "private address",
	} {
		code, body := h.roundTrip(t, target, false)
		if code != 403 || decodeRefuse(t, body).Reason != reason {
			t.Fatalf("%s: %d %s", target, code, body)
		}
	}
	if h.dials.Load() != before {
		t.Fatal("a refused address was dialed")
	}
}

func TestAddressServerName(t *testing.T) {
	t.Parallel()
	const host = "192.168.1.20"
	ext := func(id byte, data ...byte) []byte {
		return append([]byte{0, id, 0, byte(len(data))}, data...)
	}
	ech := []byte{0xfe, 0x0d, 0, 1, 0}
	for name, c := range map[string]struct {
		rec  []byte
		host string
		want error
	}{
		"no name":              {clientHello(""), host, nil},
		"another name":         {clientHello("evil.example"), host, errSNIMismatch},
		"hidden name":          {clientHello("", ech), host, errECH},
		"empty name, then ECH": {clientHello("", ext(0, 0, 3, 1, 0, 0), ech), host, errEmptySNI},
		"a name rule":          {clientHello(""), "example.com", errNoSNI},
	} {
		if err := checkServerName(c.rec, c.host); err != c.want {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	// What Go's own client sends for an address.
	a, b := net.Pipe()
	defer a.Close()
	go func() { _ = tls.Client(a, &tls.Config{ServerName: host}).Handshake() }()
	buf := make([]byte, 16<<10)
	n, err := b.Read(buf)
	b.Close()
	if err != nil || checkServerName(buf[:n], host) != nil {
		t.Fatalf("Go's hello for an address: %v %v", err, checkServerName(buf[:n], host))
	}
}
