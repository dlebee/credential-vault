//go:build fakes

package channels_test

import (
	"bufio"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/channels"
	"github.com/dlebee/credential-vault/spec/manifest"
)

// An http channel answers 503 naming the vault while it is locked, so a
// client such as gh can say why; it carries traffic again after unlock.
func TestHTTP503(t *testing.T) {
	sup := &supervisor{}
	env := newEnv(t, sup)
	m := oneDaemon("cli", "api", manifest.ChannelUnix, false)
	ch := m.Daemons["cli"].Channels["api"]
	ch.HTTP = true
	m.Daemons["cli"].Channels["api"] = ch
	got := env.start(m)

	if err := env.svc.SetLocked("v", true); err != nil {
		t.Fatal(err)
	}
	c := dialRaw(t, got["api"])
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(c, "GET /user HTTP/1.1\r\nHost: api.github.com\r\nAuthorization: token cv-vault-placeholder\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(body), "vault v is locked") {
		t.Fatalf("status %d body %s", resp.StatusCode, body)
	}
	if ev := env.wait(channels.KindRefuse); ev.Fields[channels.FieldReason] != channels.ReasonLocked {
		t.Fatalf("reason %q", ev.Fields[channels.FieldReason])
	}
	if n := len(sup.snapshot().opens); n != 0 {
		t.Fatalf("locked request reached the vault: opens = %d", n)
	}

	// A proxied context of kvo is told in its own terms.
	k := dialRaw(t, got["api"])
	defer k.Close()
	_ = k.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = io.WriteString(k, "GET /clusters/home/apis HTTP/1.1\r\nHost: kevaso-proxy\r\n\r\n")
	if resp, err := http.ReadResponse(bufio.NewReader(k), nil); err != nil {
		t.Fatal(err)
	} else if body, _ := io.ReadAll(resp.Body); resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(body), `"reason":"ProxyLocked"`) || !strings.Contains(string(body), `"code":503`) || resp.Header.Get("Kevaso-Proxy-Answer") != "ProxyLocked" {
		t.Fatalf("kvo: status %d body %s", resp.StatusCode, body)
	}

	if err := env.svc.SetLocked("v", false); err != nil {
		t.Fatal(err)
	}
	again := dialRaw(t, got["api"])
	defer again.Close()
	roundTrip(t, again, payload)
}
