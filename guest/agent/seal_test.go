package agent

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/guest/supervisor"
	"github.com/dlebee/credential-vault/spec/sealbox"
)

// A token sealed in the login box reaches the daemon's channel, once.
func TestUnsealDeliversOnce(t *testing.T) {
	dir := t.TempDir()
	ready := filepath.Join(dir, "ready")
	got := filepath.Join(dir, "secret")
	st := boot(t, dir, []supervisor.Daemon{{
		Plugin:   "digitalocean",
		Name:     "doctld",
		Path:     os.Args[0],
		Args:     []string{"--cv-daemon", "--id=doctld", "--ready=" + ready, "--secret-file=" + got},
		Channels: []string{"token"},
	}}, &memDisk{})
	waitReady(t, ready)

	ask := func(fields map[string]any) (string, *bufio.Reader) {
		hdr, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		c := dial(t, st.ln)
		if _, err := c.Write(append(hdr, '\n')); err != nil {
			t.Fatal(err)
		}
		br := bufio.NewReader(c)
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		return line, br
	}
	newKey := func(label string) string {
		line, br := ask(map[string]any{"op": "seal-key", "plugin": "digitalocean", "daemon": "doctld", "channel": "token", "label": label})
		if line != "ok\n" {
			t.Fatalf("seal-key %q", line)
		}
		var out struct{ Key string }
		if err := json.NewDecoder(br).Decode(&out); err != nil || out.Key == "" {
			t.Fatalf("key %v %q", err, out.Key)
		}
		return out.Key
	}
	seal := func(key, label, token string) string {
		vp, _ := base64.StdEncoding.DecodeString(key)
		m, err := sealbox.Seal(vp, label, []byte(token))
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(m)
		return string(b)
	}

	key := newKey("DigitalOcean token")
	msg := seal(key, "DigitalOcean token", "example-token")
	if line, _ := ask(map[string]any{"op": "unseal", "key": key, "sealed": msg}); line != "ok\n" {
		t.Fatalf("unseal %q", line)
	}
	if b, _ := os.ReadFile(got); string(b) != "example-token" {
		t.Fatalf("daemon got %q", b)
	}
	// The key is used up.
	if line, _ := ask(map[string]any{"op": "unseal", "key": key, "sealed": msg}); !strings.Contains(line, "unknown sealing key") {
		t.Fatalf("replay %q", line)
	}

	// A message sealed for another label does not open, and the key is
	// spent anyway.
	key2 := newKey("DigitalOcean token")
	if line, _ := ask(map[string]any{"op": "unseal", "key": key2, "sealed": seal(key2, "Linode token", "x")}); !strings.Contains(line, "did not open") {
		t.Fatalf("wrong label %q", line)
	}
	if line, _ := ask(map[string]any{"op": "unseal", "key": key2, "sealed": seal(key2, "DigitalOcean token", "x")}); !strings.Contains(line, "unknown sealing key") {
		t.Fatalf("after a failed open %q", line)
	}

	// seal-drop forgets a key.
	key3 := newKey("DigitalOcean token")
	if line, _ := ask(map[string]any{"op": "seal-drop", "key": key3}); line != "ok\n" {
		t.Fatalf("drop %q", line)
	}
	if line, _ := ask(map[string]any{"op": "unseal", "key": key3, "sealed": seal(key3, "DigitalOcean token", "x")}); !strings.Contains(line, "unknown sealing key") {
		t.Fatalf("after drop %q", line)
	}

	// No key for a channel that does not exist, and at most four keys.
	if line, _ := ask(map[string]any{"op": "seal-key", "plugin": "digitalocean", "daemon": "doctld", "channel": "nope", "label": "x"}); line == "ok\n" {
		t.Fatal("a key for an unknown channel")
	}
	if line, _ := ask(map[string]any{"op": "seal-key", "plugin": "digitalocean", "daemon": "doctld", "channel": "token", "label": "a\nb"}); line == "ok\n" {
		t.Fatal("a label with a newline")
	}
	for i := 0; i < maxSealKeys; i++ {
		newKey("x")
	}
	if line, _ := ask(map[string]any{"op": "seal-key", "plugin": "digitalocean", "daemon": "doctld", "channel": "token", "label": "x"}); !strings.Contains(line, "too many") {
		t.Fatalf("fifth key %q", line)
	}
}
