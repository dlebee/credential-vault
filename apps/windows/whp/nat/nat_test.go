package nat

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestAllowed(t *testing.T) {
	for _, a := range []string{"127.0.0.1", "0.0.0.0", "0.1.2.3", "169.254.169.254", "224.0.0.1", "255.255.255.255", "240.0.0.1", "192.168.127.1", "192.168.127.9", "::1"} {
		if a == "::1" {
			continue // the router only speaks IPv4
		}
		if allowed(netip.MustParseAddr(a)) {
			t.Errorf("%s is allowed", a)
		}
	}
	for _, a := range []string{"1.1.1.1", "93.184.216.34", "10.1.2.3"} {
		if !allowed(netip.MustParseAddr(a)) {
			t.Errorf("%s is refused", a)
		}
	}
	own, _ := net.InterfaceAddrs()
	for _, o := range own {
		if a := netip.MustParsePrefix(o.String()).Addr(); a.Is4() && allowed(a) {
			t.Errorf("this PC's %s is allowed", a)
		}
	}
}

func TestNames(t *testing.T) {
	n, err := New(func([]byte) {})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	n.Lookup = func(_ context.Context, name string) ([]netip.Addr, error) {
		if name != "a.example." {
			return nil, &net.DNSError{IsNotFound: true}
		}
		return []netip.Addr{netip.MustParseAddr("1.2.3.4")}, nil
	}
	ask := func(name string, typ dnsmessage.Type) dnsmessage.Message {
		q := dnsmessage.Message{Header: dnsmessage.Header{ID: 7, RecursionDesired: true},
			Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET}}}
		b, _ := q.Pack()
		var m dnsmessage.Message
		if err := m.Unpack(n.answer(b)); err != nil || m.ID != 7 || !m.Response {
			t.Fatal(name, err, m)
		}
		return m
	}
	if m := ask("a.example.", dnsmessage.TypeA); len(m.Answers) != 1 || m.Answers[0].Body.(*dnsmessage.AResource).A != [4]byte{1, 2, 3, 4} {
		t.Error(m)
	}
	if m := ask("a.example.", dnsmessage.TypeAAAA); len(m.Answers) != 0 || m.RCode != dnsmessage.RCodeSuccess {
		t.Error(m)
	}
	if m := ask("b.example.", dnsmessage.TypeA); m.RCode != dnsmessage.RCodeNameError {
		t.Error(m)
	}
	for _, junk := range [][]byte{nil, {1}, bytes.Repeat([]byte{0xff}, 40)} {
		_ = n.answer(junk)
	}
}

func TestDHCP(t *testing.T) {
	f := make([]byte, 14+20+8+240)
	f[12], f[14], f[14+9], f[14+23] = 8, 0x45, 17, 67
	b := f[42:]
	b[0] = 1
	copy(b[4:], "abcd")
	copy(b[236:], []byte{0x63, 0x82, 0x53, 0x63})
	if r := dhcp(append(f, 53, 1, 1, 255)); r == nil || !bytes.Equal(r[42+16:42+20], guest[:]) || string(r[46:50]) != "abcd" || r[42+242] != 2 {
		t.Errorf("% x", r)
	}
	if r := dhcp(append(f, 53, 1, 3, 255)); r == nil || r[42+242] != 5 {
		t.Errorf("% x", r)
	}
	for _, junk := range [][]byte{append(f, 53), append(f, 1, 200, 3, 4), append(f, 0, 0, 0, 0), f[:50]} {
		if dhcp(junk) != nil {
			t.Error("junk was answered")
		}
	}
}
