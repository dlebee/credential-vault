package egress

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/rules"
	"github.com/dlebee/credential-vault/spec/manifest"
)

func TestServeDecisions(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.install(t, "git", "proxy", "example.com:443", "*.wild.example:443", "blocked.example:443")
	if err := h.store.Block("prod", "blocked.example:443"); err != nil {
		t.Fatal(err)
	}
	h.gen.Store(4)

	tests := []struct {
		name   string
		target string
		code   int
		reason string
		rule   string
		dial   bool
	}{
		{name: "allowed", target: "example.com:443", code: 200, dial: true},
		{name: "case", target: "Example.COM:443", code: 200, dial: true},
		{name: "wildcard", target: "a.wild.example:443", code: 200, dial: true},
		{name: "wildcard deeper", target: "a.b.wild.example:443", code: 200, dial: true},
		{name: "wildcard apex", target: "wild.example:443", code: 403, reason: "no matching rule"},
		{name: "no rule", target: "other.example:443", code: 403, reason: "no matching rule"},
		{name: "blocked", target: "blocked.example:443", code: 403, reason: "blocked by blocked.example:443", rule: "blocked.example:443"},
		{name: "wrong port", target: "example.com:80", code: 403, reason: "no matching rule"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before := h.dials.Load()
			code, body := h.roundTrip(t, tt.target, tt.code == 200)
			if code != tt.code {
				t.Fatalf("status %d, want %d body %s", code, tt.code, body)
			}
			if tt.code == 403 {
				got := decodeRefuse(t, body)
				if got.Error != "refused" || got.Reason != tt.reason || got.Host != tt.target || got.Rule != tt.rule {
					t.Fatalf("body %+v", got)
				}
			}
			if tt.dial && h.dials.Load() == before {
				t.Fatal("allowed host was not dialed")
			}
			if !tt.dial && h.dials.Load() != before {
				t.Fatal("refused host was dialed")
			}
		})
	}

	if err := h.proxy.Flush(); err != nil {
		t.Fatal(err)
	}
	// Refusals are still inside the window. Advance and flush.
	h.clock.add(time.Minute)
	if err := h.proxy.Flush(); err != nil {
		t.Fatal(err)
	}
	rows, err := h.log.Query(audit.Filter{Kind: EventRefused}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 {
		t.Fatal("no refused audit entries")
	}
	for _, row := range rows {
		checkFields(t, row, "refused")
		if row.Fields["rules_generation"] != "4" {
			t.Fatalf("generation %q", row.Fields["rules_generation"])
		}
	}
	allowed, err := h.log.Query(audit.Filter{Kind: EventAllowed}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(allowed) == 0 {
		t.Fatal("no allowed audit entries")
	}
	checkFields(t, allowed[0], "allowed")
	if allowed[0].Fields["actor"] != "prod/git/proxy" {
		t.Fatalf("actor %q", allowed[0].Fields["actor"])
	}
	if allowed[0].Fields["dst_ip"] != "1.2.3.4" {
		t.Fatalf("dst_ip %q", allowed[0].Fields["dst_ip"])
	}
}

func TestPlainHTTPRefused(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.install(t, "git", "proxy", "example.com:443")
	client, server := pipePair(t)
	errc := make(chan error, 1)
	go func() {
		errc <- h.proxy.Serve(context.Background(), server, h.id)
	}()
	if _, err := io.WriteString(client, "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	code, _ := readHead(t, client)
	if code != 405 {
		t.Fatalf("status %d", code)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	if h.dials.Load() != 0 {
		t.Fatal("plain HTTP was dialed")
	}
}

func TestPrivateAndLiteralAddresses(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.install(t, "git", "proxy", "db.internal:443", "*.zone.internal:443", "localhost:443")
	h.resolver.set("db.internal", "10.1.2.3")
	h.resolver.set("a.zone.internal", "10.9.8.7")
	h.resolver.set("localhost", "127.0.0.1")

	tests := []struct {
		name   string
		target string
		opts   *Options
		rule   string
		reason string
		allow  bool
	}{
		{name: "private refused", target: "db.internal:443", rule: "db.internal:443", reason: "private address"},
		{name: "private allowed", target: "db.internal:443", opts: &Options{Private: true, Plain: true}, rule: "db.internal:443", allow: true},
		{name: "wildcard private", target: "a.zone.internal:443", opts: &Options{Private: true, Plain: true}, rule: "*.zone.internal:443", reason: "private address"},
		{name: "loopback name", target: "localhost:443", opts: &Options{Private: true, Plain: true}, rule: "localhost:443", reason: "loopback address"},
		{name: "literal loopback", target: "127.0.0.1:443", reason: "loopback address"},
		{name: "short loopback", target: "127.1:443", reason: "loopback address"},
		{name: "metadata", target: "169.254.169.254:443", reason: "link-local address"},
		{name: "mapped loopback", target: "[::ffff:127.0.0.1]:443", reason: "loopback address"},
		{name: "nat64 loopback", target: "[64:ff9b::7f00:1]:443", reason: "NAT64 loopback address"},
		{name: "cgnat literal", target: "100.64.1.2:443", reason: "carrier-grade NAT address"},
		{name: "ula literal", target: "[fd12::1]:443", reason: "unique local address"},
		{name: "unspecified", target: "0.0.0.0:443", reason: "unspecified address"},
		{name: "this network", target: "0.1.2.3:443", reason: "unspecified address"},
		{name: "6to4 loopback", target: "[2002:7f00:1::1]:443", reason: "6to4 loopback address"},
		{name: "teredo loopback", target: "[2001:0:808:808::80ff:fffe]:443", reason: "Teredo loopback address"},
		{name: "multicast", target: "224.0.0.1:443", reason: "multicast address"},
		{name: "broadcast", target: "255.255.255.255:443", reason: "broadcast address"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.opts != nil && tt.rule != "" {
				if err := h.proxy.SetOptions("prod", tt.rule, *tt.opts); err != nil {
					t.Fatal(err)
				}
			}
			before := h.dials.Load()
			code, body := h.roundTrip(t, tt.target, tt.allow)
			if tt.allow {
				if code != 200 {
					t.Fatalf("status %d body %s", code, body)
				}
				if h.dials.Load() == before {
					t.Fatal("not dialed")
				}
				return
			}
			if code != 403 {
				t.Fatalf("status %d body %s", code, body)
			}
			got := decodeRefuse(t, body)
			if got.Reason != tt.reason {
				t.Fatalf("reason %q, want %q", got.Reason, tt.reason)
			}
			if h.dials.Load() != before {
				t.Fatal("refused address was dialed")
			}
		})
	}
}

func TestResolveOnce(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.install(t, "git", "proxy", "example.com:443")
	code, _ := h.roundTrip(t, "example.com:443", true)
	if code != 200 {
		t.Fatalf("status %d", code)
	}
	if h.resolver.calls.Load() != 1 {
		t.Fatalf("lookups %d", h.resolver.calls.Load())
	}
	if got := h.lastDial(); got != "1.2.3.4:443" {
		t.Fatalf("dialed %q, want the pinned IP", got)
	}
}

func TestSNIThroughServe(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.install(t, "git", "proxy", "example.com:443")
	if err := h.proxy.SetOptions("prod", "example.com:443", Options{}); err != nil {
		t.Fatal(err)
	}
	// Plain is off, so a non-TLS stream is refused after the 200.
	client, server := pipePair(t)
	errc := make(chan error, 1)
	go func() { errc <- h.proxy.Serve(context.Background(), server, h.id) }()
	writeConnect(t, client, "example.com:443")
	code, _ := readHead(t, client)
	if code != 200 {
		t.Fatalf("status %d", code)
	}
	if _, err := client.Write([]byte("not tls")); err != nil {
		t.Fatal(err)
	}
	waitServe(t, errc)
	buf := make([]byte, 8)
	if _, err := client.Read(buf); err == nil {
		t.Fatal("connection stayed open")
	}
	h.clock.add(time.Minute)
	if err := h.proxy.Flush(); err != nil {
		t.Fatal(err)
	}
	rows, err := h.log.Query(audit.Filter{Kind: EventRefused}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Fields["status_detail"] != "stream is not TLS" {
		t.Fatalf("audit %+v", rows)
	}

	// Matching SNI is forwarded. Mismatch is not.
	h2 := newHarness(t)
	h2.install(t, "git", "proxy", "example.com:443")
	got := h2.forwardHello(t, clientHello("example.com"))
	if len(got) == 0 {
		t.Fatal("matching SNI was not forwarded")
	}
	h3 := newHarness(t)
	h3.install(t, "git", "proxy", "example.com:443")
	got = h3.forwardHello(t, clientHello("evil.example"))
	if len(got) != 0 {
		t.Fatalf("mismatched SNI forwarded %d bytes", len(got))
	}
}

func TestRecheckClosesTunnel(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.install(t, "git", "proxy", "keep.example:443", "drop.example:443")
	if err := h.proxy.SetOptions("prod", "keep.example:443", Options{Plain: true}); err != nil {
		t.Fatal(err)
	}
	if err := h.proxy.SetOptions("prod", "drop.example:443", Options{Plain: true}); err != nil {
		t.Fatal(err)
	}
	h.resolver.set("keep.example", "1.2.3.4")
	h.resolver.set("drop.example", "1.2.3.4")

	keepClient, keepDone := h.openPlain(t, "keep.example:443")
	dropClient, dropDone := h.openPlain(t, "drop.example:443")

	if err := h.store.Block("prod", "drop.example:443"); err != nil {
		t.Fatal(err)
	}
	h.gen.Add(1)
	if err := h.proxy.Recheck("prod"); err != nil {
		t.Fatal(err)
	}
	<-dropDone
	_ = dropClient.Close()

	// The other tunnel still matches.
	if _, err := keepClient.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(keepClient, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ping" {
		t.Fatalf("echo %q", buf)
	}
	_ = keepClient.Close()
	<-keepDone

	rows, err := h.log.Query(audit.Filter{Kind: EventRefused}, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, row := range rows {
		if strings.Contains(row.Fields["status_detail"], "blocked by drop.example:443") {
			found = true
			if row.Fields["rules_generation"] != "2" {
				t.Fatalf("cut generation %q", row.Fields["rules_generation"])
			}
		}
	}
	if !found {
		t.Fatalf("cut was not audited: %+v", rows)
	}

	code, body := h.roundTrip(t, "drop.example:443", false)
	if code != 403 {
		t.Fatalf("new connection status %d body %s", code, body)
	}
}

func TestFailClosed(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.install(t, "git", "proxy", "example.com:443")
	path := filepath.Join(h.rulesDir, "prod.json")
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, body := h.roundTrip(t, "example.com:443", false)
	if code != 403 {
		t.Fatalf("status %d", code)
	}
	got := decodeRefuse(t, body)
	if !strings.Contains(got.Reason, "rules: load") {
		t.Fatalf("reason %q", got.Reason)
	}
	if h.dials.Load() != 0 {
		t.Fatal("dialed while rules were invalid")
	}
	rows, err := h.log.Query(audit.Filter{Kind: EventRefused}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || !strings.Contains(rows[0].Fields["status_detail"], "rules: load") {
		t.Fatalf("audit %+v", rows)
	}
	checkFields(t, rows[0], "refused")

	h2 := newHarness(t)
	h2.install(t, "git", "proxy", "example.com:443")
	h2.proxy.gen = func(string) (uint64, error) {
		return 0, errors.New("generation unavailable")
	}
	code, body = h2.roundTrip(t, "example.com:443", false)
	if code != 403 {
		t.Fatalf("generation status %d", code)
	}
	got = decodeRefuse(t, body)
	if !strings.Contains(got.Reason, "generation unavailable") {
		t.Fatalf("reason %q", got.Reason)
	}
	if h2.dials.Load() != 0 {
		t.Fatal("dialed without a generation")
	}
}

func TestCoalesceRefusals(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.install(t, "git", "proxy", "example.com:443")
	for i := 0; i < 3; i++ {
		code, _ := h.roundTrip(t, "other.example:443", false)
		if code != 403 {
			t.Fatalf("status %d", code)
		}
	}
	rows, err := h.log.Query(audit.Filter{Kind: EventRefused}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("refusal written before the window closed: %d", len(rows))
	}
	snap, err := h.proxy.Snapshot("prod", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Refused) != 1 || snap.Refused[0].Count != 3 {
		t.Fatalf("snapshot refused %+v", snap.Refused)
	}

	h.clock.add(time.Minute)
	if err := h.proxy.Flush(); err != nil {
		t.Fatal(err)
	}
	rows, err = h.log.Query(audit.Filter{Kind: EventRefused}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Fields["count"] != "3" {
		t.Fatalf("coalesced %+v", rows)
	}
	checkFields(t, rows[0], "refused")

	// A different destination is its own entry, even inside a new window.
	code, _ := h.roundTrip(t, "third.example:443", false)
	if code != 403 {
		t.Fatalf("status %d", code)
	}
	h.clock.add(time.Minute)
	if err := h.proxy.Flush(); err != nil {
		t.Fatal(err)
	}
	rows, err = h.log.Query(audit.Filter{Kind: EventRefused}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("entries %d", len(rows))
	}
}

func TestRefusalWrittenWhenWindowEnds(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.install(t, "git", "proxy", "example.com:443")
	code, _ := h.roundTrip(t, "other.example:443", false)
	if code != 403 {
		t.Fatalf("status %d", code)
	}
	rows, err := h.log.Query(audit.Filter{Kind: EventRefused}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("refusal written before the window closed: %d", len(rows))
	}
	// No Serve, Recheck, Snapshot, or Flush. Advancing the clock ends the window.
	h.clock.add(time.Minute)
	rows, err = h.log.Query(audit.Filter{Kind: EventRefused}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Fields["count"] != "1" {
		t.Fatalf("timer flush %+v", rows)
	}
	checkFields(t, rows[0], "refused")
}

func TestCloseWritesPendingRefusals(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.install(t, "git", "proxy", "example.com:443")
	for i := 0; i < 3; i++ {
		code, _ := h.roundTrip(t, "other.example:443", false)
		if code != 403 {
			t.Fatalf("status %d", code)
		}
	}
	rows, err := h.log.Query(audit.Filter{Kind: EventRefused}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("refusal written before Close: %d", len(rows))
	}
	if err := h.proxy.Close(); err != nil {
		t.Fatal(err)
	}
	rows, err = h.log.Query(audit.Filter{Kind: EventRefused}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Fields["count"] != "3" {
		t.Fatalf("close flush %+v", rows)
	}
	checkFields(t, rows[0], "refused")
	if err := h.proxy.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestPlainServerFirst(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.install(t, "git", "proxy", "smtp.example:443")
	if err := h.proxy.SetOptions("prod", "smtp.example:443", Options{Plain: true}); err != nil {
		t.Fatal(err)
	}
	h.resolver.set("smtp.example", "1.2.3.4")
	h.dialHook = func(up net.Conn) {
		go func() {
			if _, err := up.Write([]byte("220 hello\r\n")); err != nil {
				return
			}
			buf := make([]byte, 16)
			n, err := up.Read(buf)
			if err != nil {
				_ = up.Close()
				return
			}
			_, _ = up.Write(buf[:n])
			_ = up.Close()
		}()
	}
	client, server := pipePair(t)
	errc := make(chan error, 1)
	go func() { errc <- h.proxy.Serve(context.Background(), server, h.id) }()
	writeConnect(t, client, "smtp.example:443")
	br := bufio.NewReader(client)
	code, err := readStatus(br)
	if err != nil {
		t.Fatal(err)
	}
	if code != 200 {
		t.Fatalf("status %d", code)
	}
	banner := make([]byte, len("220 hello\r\n"))
	if _, err := io.ReadFull(br, banner); err != nil {
		t.Fatalf("banner: %v", err)
	}
	if string(banner) != "220 hello\r\n" {
		t.Fatalf("banner %q", banner)
	}
	if _, err := client.Write([]byte("EHLO")); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, 4)
	if _, err := io.ReadFull(br, echo); err != nil {
		t.Fatal(err)
	}
	if string(echo) != "EHLO" {
		t.Fatalf("echo %q", echo)
	}
	_ = client.Close()
	waitServe(t, errc)
	snap, err := h.proxy.Snapshot("prod", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Rules) != 1 {
		t.Fatalf("snapshot %+v", snap.Rules)
	}
	if snap.Rules[0].BytesIn < int64(len(banner)) {
		t.Fatalf("bytes in %d", snap.Rules[0].BytesIn)
	}
	if snap.Rules[0].BytesOut < 4 {
		t.Fatalf("bytes out %d", snap.Rules[0].BytesOut)
	}
}

func TestPlainShortClientFirst(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.install(t, "git", "proxy", "example.com:443")
	if err := h.proxy.SetOptions("prod", "example.com:443", Options{Plain: true}); err != nil {
		t.Fatal(err)
	}
	// A long peek timeout: a short client-first plain stream must not wait for it.
	h.proxy.peek = 5 * time.Second
	client, server := pipePair(t)
	errc := make(chan error, 1)
	go func() { errc <- h.proxy.Serve(context.Background(), server, h.id) }()
	writeConnect(t, client, "example.com:443")
	code, body := readHead(t, client)
	if code != 200 {
		t.Fatalf("status %d %s", code, body)
	}
	start := time.Now()
	if _, err := client.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(client, buf); err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(start)
	if string(buf) != "ok" {
		t.Fatalf("echo %q", buf)
	}
	if elapsed >= time.Second {
		t.Fatalf("short plain stream waited %s for the %s peek timeout", elapsed, h.proxy.peek)
	}
	_ = client.Close()
	waitServe(t, errc)
}

func TestPlainMismatchedSNI(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.install(t, "git", "proxy", "example.com:443")
	if err := h.proxy.SetOptions("prod", "example.com:443", Options{Plain: true}); err != nil {
		t.Fatal(err)
	}
	got := h.forwardHello(t, clientHello("evil.example"))
	if len(got) != 0 {
		t.Fatalf("mismatched SNI forwarded %d bytes", len(got))
	}
	h.clock.add(time.Minute)
	rows, err := h.log.Query(audit.Filter{Kind: EventRefused}, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, row := range rows {
		if row.Fields["status_detail"] == "SNI does not match the host" {
			found = true
		}
	}
	if !found {
		t.Fatalf("mismatch was not audited: %+v", rows)
	}
}

func TestActivitySnapshot(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.install(t, "git", "proxy", "example.com:443")
	if err := h.proxy.SetOptions("prod", "example.com:443", Options{Plain: true}); err != nil {
		t.Fatal(err)
	}
	h.proxy.ring = 2
	for i := 0; i < 3; i++ {
		code, body := h.echo(t, "example.com:443", "abcd")
		if code != 200 || body != "abcd" {
			t.Fatalf("echo %d %q", code, body)
		}
	}
	snap, err := h.proxy.Snapshot("prod", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Rules) != 1 {
		t.Fatalf("rules %+v", snap.Rules)
	}
	st := snap.Rules[0]
	if st.Rule != "example.com:443" || st.Connections != 3 {
		t.Fatalf("stat %+v", st)
	}
	if st.BytesIn < 12 || st.BytesOut < 12 {
		t.Fatalf("bytes in %d out %d", st.BytesIn, st.BytesOut)
	}
	if len(st.Records) != 2 {
		t.Fatalf("ring %d", len(st.Records))
	}
	if st.Records[0].Result != ResultClosed || st.Records[0].Host != "example.com:443" {
		t.Fatalf("record %+v", st.Records[0])
	}
	future, err := h.proxy.Snapshot("prod", h.clock.now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(future.Rules) != 1 || len(future.Rules[0].Records) != 0 {
		t.Fatalf("since filter %+v", future.Rules)
	}
	if future.Rules[0].Connections != 3 {
		t.Fatal("counters should stay cumulative")
	}
}

func TestConcurrency(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.install(t, "git", "proxy", "example.com:443")
	if err := h.proxy.SetOptions("prod", "example.com:443", Options{Plain: true}); err != nil {
		t.Fatal(err)
	}
	const n = 16
	var wg sync.WaitGroup
	errc := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			code, body, err := h.echoErr("example.com:443", "xyz")
			if err != nil {
				errc <- err
				return
			}
			if code != 200 || body != "xyz" {
				errc <- fmt.Errorf("echo %d %q", code, body)
			}
		}()
	}
	wg.Wait()
	close(errc)
	for err := range errc {
		t.Fatal(err)
	}
	snap, err := h.proxy.Snapshot("prod", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Rules) != 1 || snap.Rules[0].Connections != n {
		t.Fatalf("connections %+v", snap.Rules)
	}
	if snap.Rules[0].BytesOut != n*3 || snap.Rules[0].BytesIn != n*3 {
		t.Fatalf("bytes %+v", snap.Rules[0])
	}
	for _, rec := range snap.Rules[0].Records {
		if rec.Result != ResultClosed {
			t.Fatalf("record still %s: %+v", rec.Result, rec)
		}
		if rec.BytesIn != 3 || rec.BytesOut != 3 {
			t.Fatalf("record bytes %+v", rec)
		}
	}
}

func TestSlowAndClosedUpstream(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.install(t, "git", "proxy", "example.com:443")
	if err := h.proxy.SetOptions("prod", "example.com:443", Options{Plain: true}); err != nil {
		t.Fatal(err)
	}
	got := make(chan []byte, 1)
	release := make(chan struct{})
	h.dialHook = func(up net.Conn) {
		go func() {
			buf := make([]byte, 16)
			n, err := up.Read(buf)
			if err != nil {
				got <- nil
				return
			}
			got <- append([]byte(nil), buf[:n]...)
			<-release
			_, _ = up.Write(buf[:n])
			_ = up.Close()
		}()
	}
	client, server := pipePair(t)
	errc := make(chan error, 1)
	go func() { errc <- h.proxy.Serve(context.Background(), server, h.id) }()
	writeConnect(t, client, "example.com:443")
	code, body := readHead(t, client)
	if code != 200 {
		t.Fatalf("status %d %s", code, body)
	}
	if _, err := client.Write([]byte("slow")); err != nil {
		t.Fatal(err)
	}
	payload := <-got
	if string(payload) != "slow" {
		t.Fatalf("upstream read %q", payload)
	}
	close(release)
	buf := make([]byte, 4)
	if _, err := io.ReadFull(client, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "slow" {
		t.Fatalf("echo %q", buf)
	}
	_ = client.Close()
	waitServe(t, errc)
}

type refuseBody struct {
	Error  string `json:"error"`
	Reason string `json:"reason"`
	Host   string `json:"host"`
	Rule   string `json:"rule"`
}

func decodeRefuse(t *testing.T, body []byte) refuseBody {
	t.Helper()
	var got refuseBody
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("json %s: %v", body, err)
	}
	return got
}

func checkFields(t *testing.T, row audit.Entry, disposition string) {
	t.Helper()
	for _, k := range []string{"actor", "dst_host", "dst_ip", "dst_port", "rule", "rules_generation", "disposition", "status_detail", "request_id"} {
		if _, ok := row.Fields[k]; !ok {
			t.Errorf("missing field %s in %+v", k, row.Fields)
		}
	}
	if row.Fields["disposition"] != disposition {
		t.Errorf("disposition %q", row.Fields["disposition"])
	}
	if row.Fields["request_id"] == "" {
		t.Error("empty request_id")
	}
}

type harness struct {
	proxy    *Proxy
	store    *rules.Store
	log      *audit.Log
	rulesDir string
	clock    *testClock
	gen      atomic.Uint64
	resolver *mapResolver
	dials    atomic.Int64
	dialMu   sync.Mutex
	dialAddr string
	dialHook func(net.Conn)
	id       Identity
}

type testClock struct {
	mu     sync.Mutex
	t      time.Time
	timers []*testTimer
}

type testTimer struct {
	at      time.Time
	fn      func()
	stopped bool
}

func (c *testClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	now := c.t
	var run []func()
	for _, tm := range c.timers {
		if tm == nil || tm.stopped || tm.at.After(now) {
			continue
		}
		tm.stopped = true
		run = append(run, tm.fn)
	}
	c.mu.Unlock()
	for _, fn := range run {
		fn()
	}
}

func (c *testClock) after(d time.Duration, f func()) func() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if d < 0 {
		d = 0
	}
	tm := &testTimer{at: c.t.Add(d), fn: f}
	c.timers = append(c.timers, tm)
	return func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		if tm.stopped {
			return false
		}
		tm.stopped = true
		return true
	}
}

type mapResolver struct {
	mu    sync.Mutex
	m     map[string][]net.IP
	calls atomic.Int64
}

func (r *mapResolver) set(host, ip string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.m[strings.ToLower(host)] = []net.IP{net.ParseIP(ip)}
}

func (r *mapResolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	r.calls.Add(1)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	ips, ok := r.m[strings.ToLower(host)]
	if !ok {
		return nil, fmt.Errorf("no such host %s", host)
	}
	out := make([]net.IPAddr, len(ips))
	for i, ip := range ips {
		out[i] = net.IPAddr{IP: append(net.IP(nil), ip...)}
	}
	return out, nil
}

type yesApprover struct{}

func (yesApprover) Approve(context.Context, biometric.Request) (biometric.Result, error) {
	return biometric.Approved, nil
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	dir := t.TempDir()
	h := &harness{
		rulesDir: filepath.Join(dir, "rules"),
		clock:    &testClock{t: time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)},
		resolver: &mapResolver{m: map[string][]net.IP{}},
		id:       Identity{Vault: "prod", Plugin: "git", Daemon: "proxy"},
	}
	h.gen.Store(1)
	lg, err := audit.Open(filepath.Join(dir, "audit"), audit.WithClock(h.clock.now))
	if err != nil {
		t.Fatal(err)
	}
	h.log = lg
	store, err := rules.Open(h.rulesDir, yesApprover{}, func(string) (*audit.Log, error) {
		return h.log, nil
	}, rules.WithClock(h.clock.now))
	if err != nil {
		t.Fatal(err)
	}
	h.store = store
	proxy, err := New(store, func(string) (*audit.Log, error) { return h.log, nil },
		WithClock(h.clock.now),
		WithResolver(h.resolver),
		WithGeneration(func(string) (uint64, error) { return h.gen.Load(), nil }),
		WithDialContext(h.dial),
		WithPeekTimeout(time.Hour),
		WithAfterFunc(h.clock.after),
	)
	if err != nil {
		t.Fatal(err)
	}
	h.proxy = proxy
	t.Cleanup(func() { _ = proxy.Close() })
	return h
}

func (h *harness) install(t *testing.T, plugin, daemon string, hosts ...string) {
	t.Helper()
	var b strings.Builder
	b.WriteString("manifest: 1\n")
	fmt.Fprintf(&b, "id: %s\nname: Test\nversion: \"0.1.0\"\nprotocol: cv.plugin.v1\n", plugin)
	b.WriteString("author: Test\nrepository: github.com/acme/plugins\n")
	fmt.Fprintf(&b, "daemons:\n  %s: {}\n", daemon)
	b.WriteString("networkRules:\n  static:\n")
	for _, host := range hosts {
		fmt.Fprintf(&b, "    - %q\n", host)
	}
	b.WriteString("assets:\n")
	b.WriteString("  plugin.wasm: \"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\n")
	fmt.Fprintf(&b, "  %s-linux-arm64: \"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\n", daemon)
	m, err := manifest.Parse([]byte(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	if err := h.store.ApplyInstall("prod", m, nil); err != nil {
		t.Fatal(err)
	}
	for _, host := range hosts {
		name, _, _ := strings.Cut(host, ":")
		if strings.HasPrefix(name, "*.") {
			continue
		}
		if _, ok := h.resolver.m[name]; !ok {
			h.resolver.set(name, "1.2.3.4")
		}
	}
	// Wildcard destinations used by the decision table.
	h.resolver.set("a.wild.example", "1.2.3.4")
	h.resolver.set("a.b.wild.example", "1.2.3.4")
	if err := h.proxy.SetOptions("prod", hosts[0], Options{Plain: true}); err != nil {
		t.Fatal(err)
	}
	for _, host := range hosts {
		if err := h.proxy.SetOptions("prod", host, Options{Plain: true}); err != nil {
			t.Fatal(err)
		}
	}
}

func (h *harness) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	h.dials.Add(1)
	h.dialMu.Lock()
	h.dialAddr = addr
	hook := h.dialHook
	h.dialMu.Unlock()
	if _, ok := DialHost(ctx); !ok {
		return nil, errors.New("dial context has no host")
	}
	if len(PinnedIPs(ctx)) == 0 {
		return nil, errors.New("dial context has no pinned addresses")
	}
	client, up := net.Pipe()
	if hook != nil {
		hook(up)
		return client, nil
	}
	go func() {
		_, _ = io.Copy(up, up)
		_ = up.Close()
	}()
	return client, nil
}

func (h *harness) lastDial() string {
	h.dialMu.Lock()
	defer h.dialMu.Unlock()
	return h.dialAddr
}

func (h *harness) roundTrip(t *testing.T, target string, plain bool) (int, []byte) {
	t.Helper()
	client, server := pipePair(t)
	errc := make(chan error, 1)
	go func() { errc <- h.proxy.Serve(context.Background(), server, h.id) }()
	writeConnect(t, client, target)
	code, body := readHead(t, client)
	if code == 200 && plain {
		if _, err := client.Write([]byte("ok")); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 2)
		if _, err := io.ReadFull(client, buf); err != nil {
			t.Fatal(err)
		}
	}
	_ = client.Close()
	waitServe(t, errc)
	return code, body
}

func (h *harness) echo(t *testing.T, target, payload string) (int, string) {
	t.Helper()
	code, body, err := h.echoErr(target, payload)
	if err != nil {
		t.Fatal(err)
	}
	return code, body
}

func (h *harness) echoErr(target, payload string) (int, string, error) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	errc := make(chan error, 1)
	go func() { errc <- h.proxy.Serve(context.Background(), server, h.id) }()
	if err := writeConnectErr(client, target); err != nil {
		_ = client.Close()
		<-errc
		return 0, "", err
	}
	code, body, err := readHeadErr(client)
	if err != nil {
		_ = client.Close()
		<-errc
		return 0, "", err
	}
	if code != 200 {
		_ = client.Close()
		<-errc
		return code, string(body), nil
	}
	if _, err := client.Write([]byte(payload)); err != nil {
		_ = client.Close()
		<-errc
		return code, "", err
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(client, buf); err != nil {
		_ = client.Close()
		<-errc
		return code, "", err
	}
	_ = client.Close()
	if err := <-errc; err != nil {
		return code, string(buf), err
	}
	return code, string(buf), nil
}

func (h *harness) openPlain(t *testing.T, target string) (net.Conn, <-chan struct{}) {
	t.Helper()
	client, server := pipePair(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = h.proxy.Serve(context.Background(), server, h.id)
	}()
	writeConnect(t, client, target)
	code, body := readHead(t, client)
	if code != 200 {
		t.Fatalf("open %s: %d %s", target, code, body)
	}
	// Send one byte so the plain peek completes and the tunnel is registered.
	if _, err := client.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1)
	if _, err := io.ReadFull(client, buf); err != nil {
		t.Fatal(err)
	}
	return client, done
}

func (h *harness) forwardHello(t *testing.T, hello []byte) []byte {
	t.Helper()
	got := make(chan []byte, 1)
	h.dialHook = func(up net.Conn) {
		go func() {
			buf := make([]byte, 4096)
			n, err := up.Read(buf)
			if err != nil && n == 0 {
				got <- nil
				_ = up.Close()
				return
			}
			got <- append([]byte(nil), buf[:n]...)
			_ = up.Close()
		}()
	}
	defer func() { h.dialHook = nil }()
	client, server := pipePair(t)
	errc := make(chan error, 1)
	go func() { errc <- h.proxy.Serve(context.Background(), server, h.id) }()
	writeConnect(t, client, "example.com:443")
	code, _ := readHead(t, client)
	if code != 200 {
		t.Fatalf("status %d", code)
	}
	if _, err := client.Write(hello); err != nil {
		t.Fatal(err)
	}
	forwarded := <-got
	_ = client.Close()
	waitServe(t, errc)
	return forwarded
}

func waitServe(t *testing.T, errc <-chan error) {
	t.Helper()
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
}

func writeConnect(t *testing.T, c net.Conn, target string) {
	t.Helper()
	if err := writeConnectErr(c, target); err != nil {
		t.Fatal(err)
	}
}

func writeConnectErr(c net.Conn, target string) error {
	_, err := fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	return err
}

func readStatus(br *bufio.Reader) (int, error) {
	status, err := br.ReadString('\n')
	if err != nil {
		return 0, err
	}
	var code int
	if _, err := fmt.Sscanf(status, "HTTP/1.1 %d", &code); err != nil {
		return 0, err
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return 0, err
		}
		if line == "\r\n" || line == "\n" {
			return code, nil
		}
	}
}

func readHead(t *testing.T, c net.Conn) (int, []byte) {
	t.Helper()
	code, body, err := readHeadErr(c)
	if err != nil {
		t.Fatal(err)
	}
	return code, body
}

func readHeadErr(c net.Conn) (int, []byte, error) {
	br := bufio.NewReader(c)
	status, err := br.ReadString('\n')
	if err != nil {
		return 0, nil, err
	}
	var code int
	if _, err := fmt.Sscanf(status, "HTTP/1.1 %d", &code); err != nil {
		return 0, nil, fmt.Errorf("status line %q", status)
	}
	length := 0
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return 0, nil, err
		}
		if line == "\r\n" || line == "\n" {
			break
		}
		if strings.HasPrefix(strings.ToLower(line), "content-length:") {
			fmt.Sscanf(line, "Content-Length: %d", &length)
			if length == 0 {
				fmt.Sscanf(line, "content-length: %d", &length)
			}
		}
	}
	var body []byte
	if length > 0 {
		body = make([]byte, length)
		if _, err := io.ReadFull(br, body); err != nil {
			return 0, nil, err
		}
	}
	if br.Buffered() > 0 && code == 200 {
		return 0, nil, errors.New("response reader buffered tunnel bytes")
	}
	return code, body, nil
}

// A hello with Encrypted Client Hello is not forwarded, and the refusal
// says why.
func TestEncryptedClientHelloNotForwarded(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.install(t, "git", "proxy", "example.com:443")
	if got := h.forwardHello(t, clientHello("example.com", echExtension())); len(got) != 0 {
		t.Fatalf("a hello with Encrypted Client Hello was forwarded: %d bytes", len(got))
	}
	h.clock.add(time.Minute)
	if err := h.proxy.Flush(); err != nil {
		t.Fatal(err)
	}
	rows, err := h.log.Query(audit.Filter{Kind: EventRefused}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || !strings.Contains(rows[0].Fields["status_detail"], "Encrypted Client Hello") {
		t.Fatalf("audit %+v", rows)
	}
	snap, err := h.proxy.Snapshot("prod", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Refused) != 1 || !strings.Contains(snap.Refused[0].Reason, "Encrypted Client Hello") {
		t.Fatalf("activity %+v", snap.Refused)
	}
}

// send writes one request head as id and returns the status.
func (h *harness) send(t *testing.T, id Identity, head string) int {
	t.Helper()
	client, server := pipePair(t)
	errc := make(chan error, 1)
	go func() { errc <- h.proxy.Serve(context.Background(), server, id) }()
	if _, err := io.WriteString(client, head); err != nil {
		t.Fatal(err)
	}
	code, _ := readHead(t, client)
	waitServe(t, errc)
	return code
}

// Requests refused before any rule is looked at (not CONNECT, a target
// that is not host:port, a name that is no plugin's) are one audit entry a
// minute each, however many are sent and whatever they say, and none of
// the vault's own text is recorded at length.
func TestMalformedRequestsAreOneEntryEach(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.install(t, "git", "proxy", "example.com:443")
	long := strings.Repeat("x", 4000)
	for i := 0; i < 20; i++ {
		if code := h.send(t, h.id, fmt.Sprintf("GET http://%d.%s/ HTTP/1.1\r\n\r\n", i, long)); code != 405 {
			t.Fatalf("status %d", code)
		}
		if code := h.send(t, h.id, fmt.Sprintf("CONNECT %d-%s HTTP/1.1\r\n\r\n", i, long)); code != 400 {
			t.Fatalf("status %d", code)
		}
		odd := Identity{Vault: "prod", Plugin: fmt.Sprintf("%d%s", i, strings.Repeat("a", 400)), Daemon: "Not A Daemon\x1b[2J"}
		if code := h.send(t, odd, "CONNECT example.com:443 HTTP/1.1\r\n\r\n"); code != 403 {
			t.Fatalf("status %d", code)
		}
	}
	if h.dials.Load() != 0 {
		t.Fatal("a refused request was dialed")
	}
	rows, err := h.log.Query(audit.Filter{Kind: EventRefused}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("%d refusals written before the window closed", len(rows))
	}
	h.clock.add(time.Minute)
	if err := h.proxy.Flush(); err != nil {
		t.Fatal(err)
	}
	rows, err = h.log.Query(audit.Filter{Kind: EventRefused}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 {
		t.Fatalf("%d audit entries, want one per kind of refusal: %+v", len(rows), rows)
	}
	for _, row := range rows {
		if row.Fields["count"] != "20" {
			t.Fatalf("count %q, want 20: %+v", row.Fields["count"], row)
		}
		if row.Plugin != "" && row.Plugin != "git" {
			t.Fatalf("entry names plugin %q", row.Plugin)
		}
		size := len(row.Plugin)
		for k, v := range row.Fields {
			size += len(k) + len(v)
			if strings.ContainsAny(v, "\x1b\r\n") {
				t.Fatalf("field %s carries control characters: %q", k, v)
			}
		}
		if size > 600 {
			t.Fatalf("entry is %d bytes: %+v", size, row)
		}
	}
}

// Refusals of more destinations than maxPendingRefusals within a minute
// are listed up to that number; the rest are one entry.
func TestManyRefusedDestinationsAreCapped(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.install(t, "git", "proxy", "example.com:443")
	extra := 10
	for i := 0; i < maxPendingRefusals+extra; i++ {
		if code, _ := h.roundTrip(t, fmt.Sprintf("h%d.example:443", i), false); code != 403 {
			t.Fatalf("status %d", code)
		}
	}
	h.clock.add(time.Minute)
	if err := h.proxy.Flush(); err != nil {
		t.Fatal(err)
	}
	rows, err := h.log.Query(audit.Filter{Kind: EventRefused}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != maxPendingRefusals+1 {
		t.Fatalf("%d audit entries, want %d", len(rows), maxPendingRefusals+1)
	}
	rest := 0
	for _, row := range rows {
		if row.Fields["status_detail"] == reasonManyRefusals {
			rest++
			if row.Fields["count"] != fmt.Sprint(extra) || row.Fields["dst_host"] != "" {
				t.Fatalf("entry for the rest: %+v", row)
			}
		}
	}
	if rest != 1 {
		t.Fatalf("%d entries for the rest, want 1", rest)
	}
}

// The entry for the rest names the first few destinations it stands for,
// so a burst of junk at the start of a minute does not hide where the
// vault tried to connect afterwards.
func TestRestOfRefusalsKeepsSampleDestinations(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.install(t, "git", "proxy", "example.com:443")
	for i := 0; i < maxPendingRefusals; i++ {
		if code, _ := h.roundTrip(t, fmt.Sprintf("junk%d.example:443", i), false); code != 403 {
			t.Fatalf("status %d", code)
		}
	}
	later := maxRefusalSample + 4
	for i := 0; i < later; i++ {
		for range 2 { // a repeat is not a new sample
			if code, _ := h.roundTrip(t, fmt.Sprintf("real%d.example:443", i), false); code != 403 {
				t.Fatalf("status %d", code)
			}
		}
	}
	h.clock.add(time.Minute)
	if err := h.proxy.Flush(); err != nil {
		t.Fatal(err)
	}
	rows, err := h.log.Query(audit.Filter{Kind: EventRefused}, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, row := range rows {
		if row.Fields["status_detail"] != reasonManyRefusals {
			continue
		}
		found = true
		var want []string
		for i := 0; i < maxRefusalSample; i++ {
			want = append(want, fmt.Sprintf("real%d.example:443", i))
		}
		if got := row.Fields["sample"]; got != strings.Join(want, ", ") {
			t.Fatalf("sample %q, want %q", got, strings.Join(want, ", "))
		}
		if row.Fields["count"] != fmt.Sprint(2*later) || row.Fields["dst_host"] != "" {
			t.Fatalf("entry for the rest: %+v", row)
		}
	}
	if !found {
		t.Fatal("no entry for the rest")
	}
}
