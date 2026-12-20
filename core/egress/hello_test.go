package egress

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func TestParseClientHello(t *testing.T) {
	t.Parallel()
	rec := clientHello("API.Example.COM")
	sni, err := parseClientHello(rec)
	if err != nil {
		t.Fatal(err)
	}
	if sni != "API.Example.COM" {
		t.Fatalf("sni %q", sni)
	}
	if !sniMatch(sni, "api.example.com") {
		t.Fatal("SNI match should ignore case")
	}
	if sniMatch(sni, "other.example.com") {
		t.Fatal("different host matched")
	}

	noSNI := clientHello("")
	if _, err := parseClientHello(noSNI); err != errNoSNI {
		t.Fatalf("missing SNI: %v", err)
	}

	if _, err := parseClientHello(rec[:8]); err == nil {
		t.Fatal("truncated hello accepted")
	}
}

func TestParseRealClientHello(t *testing.T) {
	t.Parallel()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c := tls.Client(a, &tls.Config{ServerName: "example.com", InsecureSkipVerify: true})
		_ = c.Handshake()
	}()
	br := bufio.NewReader(b)
	rec, err := peekHello(br, b, "example.com", false, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rec) < 5 || rec[0] != 22 {
		t.Fatalf("record %x", rec)
	}
	_ = b.Close()
	<-done
}

func TestPeekHelloRejects(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		plain bool
		host  string
		send  []byte
		want  error
	}{
		{name: "mismatch", host: "example.com", send: clientHello("evil.example"), want: errSNIMismatch},
		{name: "missing sni", host: "example.com", send: clientHello(""), want: errNoSNI},
		{name: "not tls", host: "example.com", send: []byte("hello"), want: errNotTLS},
		{name: "plain allowed", host: "example.com", plain: true, send: []byte("hello")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			go func() { _, _ = a.Write(tt.send) }()
			br := bufio.NewReader(b)
			_, err := peekHello(br, b, tt.host, tt.plain, 0)
			if tt.want == nil {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err != tt.want {
				t.Fatalf("err %v, want %v", err, tt.want)
			}
		})
	}
}

func TestPeekHelloTimeout(t *testing.T) {
	t.Parallel()
	client, server := pipePair(t)
	br := bufio.NewReader(server)
	_, err := peekHello(br, server, "example.com", false, 40*time.Millisecond)
	if err == nil {
		t.Fatal("expected timeout")
	}
	_ = client.Close()
}

// clientHello builds one TLS record containing a ClientHello.
// An empty sni omits the server_name extension.
func clientHello(sni string) []byte {
	var exts bytes.Buffer
	if sni != "" {
		name := []byte(sni)
		var list bytes.Buffer
		list.WriteByte(0)
		_ = binary.Write(&list, binary.BigEndian, uint16(len(name)))
		list.Write(name)
		var data bytes.Buffer
		_ = binary.Write(&data, binary.BigEndian, uint16(list.Len()))
		data.Write(list.Bytes())
		_ = binary.Write(&exts, binary.BigEndian, uint16(0))
		_ = binary.Write(&exts, binary.BigEndian, uint16(data.Len()))
		exts.Write(data.Bytes())
	}
	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, uint16(0x0303))
	body.Write(make([]byte, 32))
	body.WriteByte(0)
	_ = binary.Write(&body, binary.BigEndian, uint16(2))
	_ = binary.Write(&body, binary.BigEndian, uint16(0x1301))
	body.WriteByte(1)
	body.WriteByte(0)
	if exts.Len() > 0 {
		_ = binary.Write(&body, binary.BigEndian, uint16(exts.Len()))
		body.Write(exts.Bytes())
	}
	var hs bytes.Buffer
	hs.WriteByte(1)
	n := body.Len()
	hs.Write([]byte{byte(n >> 16), byte(n >> 8), byte(n)})
	hs.Write(body.Bytes())
	var rec bytes.Buffer
	rec.WriteByte(22)
	_ = binary.Write(&rec, binary.BigEndian, uint16(0x0301))
	_ = binary.Write(&rec, binary.BigEndian, uint16(hs.Len()))
	rec.Write(hs.Bytes())
	return rec.Bytes()
}

func pipePair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	return client, server
}

// Ensure the helper compiles against io in case a later test needs it.
var _ = io.EOF
