package egress

import (
	"net"
	"testing"
)

func TestClassify(t *testing.T) {
	t.Parallel()
	tests := []struct {
		ip      string
		private bool
		allow   bool
		reason  string
	}{
		{ip: "1.2.3.4", allow: true},
		{ip: "8.8.8.8", allow: true},
		{ip: "127.0.0.1", reason: "loopback address"},
		{ip: "127.0.0.2", reason: "loopback address"},
		{ip: "::1", reason: "loopback address"},
		{ip: "169.254.169.254", reason: "link-local address"},
		{ip: "169.254.1.1", reason: "link-local address"},
		{ip: "fe80::1", reason: "link-local address"},
		{ip: "0.0.0.0", reason: "unspecified address"},
		{ip: "0.1.2.3", reason: "unspecified address"},
		{ip: "0.255.255.255", reason: "unspecified address"},
		{ip: "::", reason: "unspecified address"},
		{ip: "::ffff:0.1.2.3", reason: "unspecified address"},
		{ip: "224.0.0.1", reason: "multicast address"},
		{ip: "ff02::1", reason: "multicast address"},
		{ip: "255.255.255.255", reason: "broadcast address"},
		{ip: "10.0.0.1", reason: "private address"},
		{ip: "172.16.0.1", reason: "private address"},
		{ip: "192.168.1.1", reason: "private address"},
		{ip: "10.0.0.1", private: true, allow: true},
		{ip: "100.64.0.1", reason: "carrier-grade NAT address"},
		{ip: "100.127.0.1", reason: "carrier-grade NAT address"},
		{ip: "100.64.0.1", private: true, allow: true},
		{ip: "100.63.0.1", allow: true},
		{ip: "fd00::1", reason: "unique local address"},
		{ip: "fc00::1", reason: "unique local address"},
		{ip: "fd00::1", private: true, allow: true},
		{ip: "::ffff:127.0.0.1", reason: "loopback address"},
		{ip: "::ffff:10.0.0.1", reason: "private address"},
		{ip: "::ffff:10.0.0.1", private: true, allow: true},
		{ip: "::ffff:8.8.8.8", allow: true},
		{ip: "::ffff:169.254.169.254", reason: "link-local address"},
		{ip: "64:ff9b::7f00:1", reason: "NAT64 loopback address"},
		{ip: "64:ff9b::a00:1", reason: "NAT64 private address"},
		{ip: "64:ff9b::a00:1", private: true, allow: true},
		{ip: "64:ff9b::808:808", allow: true},
		{ip: "64:ff9b::a9fe:a9fe", reason: "NAT64 link-local address"},
		{ip: "::7f00:1", reason: "IPv4-compatible loopback address"},
		{ip: "2002:7f00:1::1", reason: "6to4 loopback address"},
		{ip: "2002:a9fe:a9fe::", reason: "6to4 link-local address"},
		{ip: "2002:a00:1::", reason: "6to4 private address"},
		{ip: "2002:a00:1::", private: true, allow: true},
		{ip: "2002:808:808::", allow: true},
		{ip: "2002:1:203::", reason: "6to4 unspecified address"},
		{ip: "2001:0:808:808::80ff:fffe", reason: "Teredo loopback address"},
		{ip: "2001:0:7f00:1::f7f7:f7f7", reason: "Teredo loopback address"},
		{ip: "2001:0:808:808::f7f7:f7f7", allow: true},
		{ip: "2001:db8::1", allow: true},
	}
	for _, tt := range tests {
		t.Run(tt.ip, func(t *testing.T) {
			ip := net.ParseIP(tt.ip)
			if ip == nil {
				t.Fatalf("parse %s", tt.ip)
			}
			bad, why := screen([]net.IP{ip}, tt.private)
			if tt.allow {
				if why != "" {
					t.Fatalf("refused %s: %s", tt.ip, why)
				}
				return
			}
			if why != tt.reason {
				t.Fatalf("reason %q, want %q (bad %v)", why, tt.reason, bad)
			}
		})
	}
}

func TestScreenRefusesMixedAnswers(t *testing.T) {
	t.Parallel()
	ips := []net.IP{net.ParseIP("1.2.3.4"), net.ParseIP("169.254.169.254")}
	bad, why := screen(ips, false)
	if why != "link-local address" {
		t.Fatalf("reason %q", why)
	}
	if formatIP(bad) != "169.254.169.254" {
		t.Fatalf("bad ip %s", formatIP(bad))
	}
}

func TestParseLiteral(t *testing.T) {
	t.Parallel()
	tests := []struct {
		host string
		ip   string
		ok   bool
	}{
		{host: "127.0.0.1", ip: "127.0.0.1", ok: true},
		{host: "127.1", ip: "127.0.0.1", ok: true},
		{host: "0177.0.0.1", ip: "127.0.0.1", ok: true},
		{host: "0x7f.0x0.0x0.0x1", ip: "127.0.0.1", ok: true},
		{host: "2130706433", ip: "127.0.0.1", ok: true},
		{host: "10.0.0.010", ip: "10.0.0.8", ok: true},
		{host: "::1", ip: "::1", ok: true},
		{host: "::ffff:10.0.0.1", ip: "10.0.0.1", ok: true},
		{host: "example.com", ok: false},
		{host: "1.2.3.4.5", ok: false},
		{host: "localhost", ok: false},
	}
	for _, tt := range tests {
		t.Run(tt.host, func(t *testing.T) {
			ip, ok := parseLiteral(tt.host)
			if ok != tt.ok {
				t.Fatalf("ok %v, want %v", ok, tt.ok)
			}
			if !tt.ok {
				return
			}
			if formatIP(ip) != tt.ip && ip.String() != tt.ip {
				t.Fatalf("ip %s, want %s", formatIP(ip), tt.ip)
			}
		})
	}
}

func TestExactHost(t *testing.T) {
	t.Parallel()
	if !exactHost("db.internal:443", "db.internal") {
		t.Fatal("exact rule should match")
	}
	if exactHost("*.internal:443", "db.internal") {
		t.Fatal("wildcard is not an exact host")
	}
	if exactHost("other.internal:443", "db.internal") {
		t.Fatal("different host")
	}
}
