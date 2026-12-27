//go:build windows && vmtest && fakes

package host_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/dlebee/credential-vault/core/appsock"
)

// What another program could do to the app's files and sockets, against real
// VMs. On an installed app Windows keeps other programs away from the files;
// these tests are about what holds when that does not.

// attacked is a set-up app with vaults prod (open, with the hello plugin and a
// rule for example.com) and dev.
func attacked(t *testing.T) (w *world, p *page, root string) {
	if installed {
		t.Skip("changes the service's files")
	}
	w = newWorld(t, "hello")
	p = w.open()
	w.setUp(p)
	for _, v := range []string{"prod", "dev"} {
		p.do("vault.create", map[string]any{"name": v, "unlockFor": "1h", "memoryMB": 512, "cpus": 1})
	}
	p.do("vault.unlock", map[string]any{"vault": "prod"})
	p.install("prod", "hello")
	p.do("rules.add", map[string]any{"vault": "prod", "host": "example.com:443", "minutes": 0})
	// A dev build repairs plugins from its bundled ones; a release has none.
	dist, _ := filepath.Glob(filepath.Join(filepath.Dir(w.home), "*", "plugins"))
	if len(dist) != 1 {
		t.Fatalf("bundled plugins: %q", dist)
	}
	if err := os.RemoveAll(dist[0]); err != nil {
		t.Fatal(err)
	}
	return w, p, p.root()
}

func (w *world) quit(p *page) {
	w.t.Helper()
	if err := p.w.Quit(context.Background()); err != nil {
		w.t.Fatal(err)
	}
	for end := time.Now().Add(20 * time.Second); vmProcesses(w.t) != 0; time.Sleep(200 * time.Millisecond) {
		if time.Now().After(end) {
			w.t.Fatal("processes left after quitting")
		}
	}
}

func (w *world) decline(no bool) { w.who.Declines = no }

// files is every file under root but the disks and the running app's lock.
func files(t *testing.T, root string) map[string][]byte {
	t.Helper()
	m := map[string][]byte{}
	err := filepath.WalkDir(root, func(f string, d os.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() || strings.HasSuffix(f, "disk.img") || d.Name() == "app.lock" {
			return err
		}
		m[f], err = os.ReadFile(f)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func putBack(t *testing.T, root string, m map[string][]byte) {
	t.Helper()
	for f := range files(t, root) {
		if _, ok := m[f]; !ok {
			if err := os.Remove(f); err != nil {
				t.Fatal(err)
			}
		}
	}
	for f, b := range m {
		if now, err := os.ReadFile(f); err == nil && bytes.Equal(now, b) {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// A change is made with the app closed. It fails the test when it changes
// nothing.
type change func(t *testing.T, root string)

func edit(file, re, to string) change {
	return func(t *testing.T, root string) {
		f := filepath.Join(root, file)
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		n := regexp.MustCompile(re).ReplaceAll(b, []byte(to))
		if bytes.Equal(n, b) {
			t.Fatalf("%s has no %s", file, re)
		}
		if err := os.WriteFile(f, n, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// overwrite inverts n bytes at at, or zeroes them.
func overwrite(file string, at, n int64, zero bool) change {
	return func(t *testing.T, root string) {
		f, err := os.OpenFile(filepath.Join(root, file), os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		b := make([]byte, n)
		if _, err := f.ReadAt(b, at); err != nil {
			t.Fatal(err)
		}
		for i := range b {
			b[i] ^= 0xff
		}
		if zero {
			clear(b)
		}
		if _, err := f.WriteAt(b, at); err != nil {
			t.Fatal(err)
		}
	}
}

func flip(file string, at int64) change { return overwrite(file, at, 1, false) }

func remove(names ...string) change {
	return func(t *testing.T, root string) {
		for _, n := range names {
			if _, err := os.Stat(filepath.Join(root, n)); err != nil {
				t.Fatal(err)
			}
			if err := os.RemoveAll(filepath.Join(root, n)); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func both(a, b change) change {
	return func(t *testing.T, root string) { a(t, root); b(t, root) }
}

const trustQuestion = "Trust the vault settings"

func TestChangedFiles(t *testing.T) {
	w, p, root := attacked(t)
	w.quit(p)
	good := files(t, root)
	const vault, rules, list, hello = `vaults\prod\vault.json`, `rules\prod.json`, `plugins\prod\installed.json`, `plugins\prod\hello\0.1.0\`
	noMark := edit(`identity.json`, `(?s)"stateMark": "\w+",\s*`, ``)
	for _, a := range []struct {
		name   string
		do     change
		locked string // the vault stays locked, and the answer says this
		plugin string // the vault opens, and this file keeps its plugin from running
		asks   bool   // the trust question is asked, and declined
	}{
		{name: "nothing", do: func(*testing.T, string) {}},
		{name: "longer window", do: edit(vault, `1h0m0s`, `2h0m0s`), locked: "vault.json was changed outside"},
		{name: "window without its MAC", do: edit(vault, `(?s),\s*"windowMac": "\w+"`, ``), locked: "vault.json has no integrity check"},
		{name: "shells switched on", do: edit(vault, `"cpus": 1,`, `"cpus": 1, "shells": true,`), locked: "vault.json (shells) has no integrity check"},
		{name: "another vault's disk key", do: func(t *testing.T, root string) {
			var dev struct{ DiskKey string }
			if err := json.Unmarshal(good[filepath.Join(root, `vaults\dev\vault.json`)], &dev); err != nil || dev.DiskKey == "" {
				t.Fatal("no disk key", err)
			}
			edit(vault, `"diskKey": "[^"]+"`, `"diskKey": "`+dev.DiskKey+`"`)(t, root)
		}, locked: "sealed data rejected"},
		{name: "another allowed host", do: edit(rules, `example\.com`, `evil.example`), locked: "rules/prod.json was changed outside"},
		{name: "rules without their MAC", do: edit(rules, `(?s),\s*"mac": "\w+"`, ``), locked: "rules/prod.json has no integrity check"},
		{name: "plugin list", do: edit(list, `"arch": "amd64"`, `"arch": "arm64"`), locked: "installed.json was changed outside"},
		{name: "plugin.wasm", do: flip(hello+"plugin.wasm", 2_000_000), plugin: "plugin.wasm"},
		{name: "daemon", do: flip(hello+"hellod-linux-amd64", 5_000_000), plugin: "hellod-linux-amd64"},
		{name: "manifest", do: edit(hello+"cvplugin.yaml", `dynamic: false`, `dynamic: true`), plugin: "cvplugin.yaml"},
		{name: "daemon and its checksum", do: both(flip(hello+"hellod-linux-amd64", 5_000_000), edit(hello+"SHA256SUMS", `^\w{4}`, `0000`)), plugin: "SHA256SUMS"},
		{name: "adopted mark and a host", do: both(noMark, edit(rules, `example\.com`, `evil.example`)), asks: true},
	} {
		t.Logf("== %s", a.name)
		a.do(t, root)
		p := w.open()
		before := len(w.who.Reasons())
		w.who.Refuses = trustQuestion
		_, err := p.try("vault.unlock", map[string]any{"vault": "prod"})
		asked := strings.Join(w.who.Reasons()[before:], "\n")
		if q := strings.Contains(asked, trustQuestion); q != a.asks {
			t.Errorf("asked %q", asked)
		}
		wantLocked := a.locked != "" || a.asks
		if state := p.state("prod"); (state != "open") != wantLocked {
			t.Errorf("the vault is %s: %v", state, err)
		}
		if a.locked != "" && (err == nil || !strings.Contains(err.Error(), a.locked)) {
			t.Errorf("answer: %v", err)
		}
		if !wantLocked {
			want := `pong from prod`
			if a.plugin != "" {
				want = a.plugin + " was changed outside"
			}
			view := func() string {
				return string(p.do("plugin.view", map[string]any{"vault": "prod", "plugin": "hello"}))
			}
			for end := time.Now().Add(15 * time.Second); !strings.Contains(view(), want); time.Sleep(100 * time.Millisecond) {
				if time.Now().After(end) {
					t.Errorf("the plugin does not say %q: %s", want, view())
					break
				}
			}
		}
		w.quit(p)
		putBack(t, root, good)
	}
}

func TestDamagedDisk(t *testing.T) {
	w, p, root := attacked(t)
	w.quit(p)
	const name = `vaults\prod\disk.img`
	disk := filepath.Join(root, name)
	head := make([]byte, 16<<20)
	f, err := os.Open(disk)
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.ReadFull(f, head)
	_ = f.Close()
	if err != nil {
		t.Fatal(err)
	}
	const settings, second = 4200, 16384 // the header's JSON, and its second copy
	away := func(t *testing.T, _ string) {
		if err := os.Rename(disk, disk+".keep"); err != nil {
			t.Fatal(err)
		}
	}
	const wiped, gone = "no LUKS2 header", "missing or empty"
	for _, a := range []struct {
		name string
		do   change
		want string // empty: opens
	}{
		{"one header copy", flip(name, settings), ""},
		{"both header copies", both(flip(name, settings), flip(name, second+settings)), "header is refused"},
		{"wiped", overwrite(name, 0, 16<<20, true), wiped},
		{"wiped, and marked new", both(overwrite(name, 0, 16<<20, true), func(t *testing.T, _ string) {
			if err := os.WriteFile(disk+".new", nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}), wiped},
		{"deleted", away, gone},
		{"emptied", both(away, func(t *testing.T, _ string) {
			if err := os.WriteFile(disk, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}), gone},
		{"put back", func(*testing.T, string) {}, ""},
	} {
		t.Logf("== %s", a.name)
		a.do(t, root)
		p := w.open()
		_, err := p.try("vault.unlock", map[string]any{"vault": "prod"})
		if a.want == "" && err != nil || a.want != "" && (err == nil || !strings.Contains(err.Error(), a.want)) {
			t.Errorf("answer: %v", err)
		}
		if state := p.state("prod"); (state == "open") != (a.want == "") {
			t.Errorf("the vault is %s", state)
		}
		w.quit(p)
		if _, err := os.Stat(disk + ".keep"); err == nil {
			_ = os.Remove(disk)
			if err := os.Rename(disk+".keep", disk); err != nil {
				t.Fatal(err)
			}
		}
		f, err := os.OpenFile(disk, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		_, err = f.WriteAt(head, 0)
		_ = f.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	// A vault whose disk is gone can still be destroyed and made again.
	if err := os.Remove(disk); err != nil {
		t.Fatal(err)
	}
	p = w.open()
	p.do("vault.destroy", map[string]any{"vault": "prod"})
	p.do("vault.create", map[string]any{"name": "prod", "unlockFor": "1h", "memoryMB": 512, "cpus": 1})
	p.do("vault.unlock", map[string]any{"vault": "prod"})
}

func TestDamagedLog(t *testing.T) {
	w, p, root := attacked(t)
	older := files(t, root)
	p.do("vault.lock", map[string]any{"vault": "prod"})
	p.do("vault.unlock", map[string]any{"vault": "prod"})
	w.quit(p)
	good := files(t, root)
	const entries, head = `audit\prod\000001.jsonl`, `audit\prod\head.json`
	for _, a := range []struct {
		name string
		do   change
	}{
		{"entry edited", edit(entries, `example\.com`, `innocent.com`)},
		{"last entry cut off", edit(entries, `[^\n]+\n$`, ``)},
		{"log deleted", remove(`audit\prod`)},
		{"head deleted", remove(head)},
		{"older log put back", func(t *testing.T, root string) {
			for _, n := range []string{entries, head} {
				if err := os.WriteFile(filepath.Join(root, n), older[filepath.Join(root, n)], 0o600); err != nil {
					t.Fatal(err)
				}
			}
		}},
	} {
		t.Logf("== %s", a.name)
		a.do(t, root)
		p := w.open()
		prod := map[string]any{"vault": "prod"}
		damaged := func() string {
			var got struct {
				Damaged string `json:"damaged"`
			}
			if err := json.Unmarshal(p.do("activity.audit", prod), &got); err != nil {
				t.Fatal(err)
			}
			return got.Damaged
		}
		if _, err := p.try("vault.unlock", prod); err == nil || p.state("prod") == "open" {
			t.Errorf("unlocked with a damaged log: %v", err)
		}
		if damaged() == "" {
			t.Error("the page is not told")
		}
		w.decline(true)
		if _, err := p.try("activity.restartLog", prod); err == nil {
			t.Error("started over although it was declined")
		}
		w.decline(false)
		p.do("activity.restartLog", prod)
		p.do("vault.unlock", prod)
		if why := damaged(); why != "" {
			t.Errorf("still damaged: %s", why)
		}
		w.quit(p)
		putBack(t, root, good)
	}
}

// steal binds addr the way a program does that wants a port already in use.
func steal(addr string) (net.Listener, error) {
	c := net.ListenConfig{Control: func(_, _ string, rc syscall.RawConn) error {
		var err error
		if e := rc.Control(func(fd uintptr) {
			err = windows.SetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_REUSEADDR, 1)
		}); e != nil {
			return e
		}
		return err
	}}
	return c.Listen(context.Background(), "tcp", addr)
}

// flood opens n connections that say nothing.
func flood(t *testing.T, network, addr string, n int) (stop func()) {
	t.Helper()
	var cs []net.Conn
	for range n {
		if c, err := net.DialTimeout(network, addr, time.Second); err == nil {
			cs = append(cs, c)
		}
	}
	if len(cs) < n/2 {
		t.Fatalf("only %d of %d connections", len(cs), n)
	}
	return func() {
		for _, c := range cs {
			_ = c.Close()
		}
	}
}

func TestFloodsAndRefusals(t *testing.T) {
	w, p, root := attacked(t)
	var m []string
	curl := regexp.MustCompile(`curl --cacert (\S+) --cert (\S+) --key (\S+) (https://\S+?)/?(\\n|")`)
	works := func(when string) {
		t.Helper()
		err := io.EOF
		for end := time.Now().Add(15 * time.Second); err != nil && time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
			view := p.do("plugin.view", map[string]any{"vault": "prod", "plugin": "hello"})
			if m = curl.FindStringSubmatch(strings.ReplaceAll(string(view), `\\`, `\`)); m != nil {
				err = fetch(m[1], m[2], m[3], m[4])
			}
		}
		if err != nil {
			t.Fatalf("%s: the plugin's channel: %v", when, err)
		}
	}
	works("at first")
	addr := strings.TrimPrefix(m[4], "https://")
	stop := flood(t, "tcp", addr, 400)
	works("during a flood")
	stop()

	sock := filepath.Join(root, "run", "app.sock")
	c, err := appsock.Dial(sock)
	if err != nil {
		t.Fatal(err)
	}
	stop = flood(t, "unix", sock, 400)
	if st, err := c.Status(context.Background()); err != nil || len(st.Vaults) != 2 {
		t.Errorf("status during a flood: %+v, %v", st, err)
	}
	stop()

	// Pairing codes: past twenty wrong ones each answer is late, and the
	// right code is not.
	p.do("mcp.setEnabled", map[string]any{"enabled": true})
	p.do("mcp.pair", map[string]any{"name": "tester"})
	pair := func(code string) (served bool, took time.Duration) {
		t0 := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		x, err := c.MCP(ctx, code)
		if err != nil {
			t.Fatal(err)
		}
		defer x.Close()
		defer time.AfterFunc(15*time.Second, func() { _ = x.Close() }).Stop()
		_, _ = io.WriteString(x, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`+"\n")
		b := make([]byte, 4096)
		n, _ := x.Read(b)
		return strings.Contains(string(b[:n]), `"result"`), time.Since(t0)
	}
	for i := range 21 {
		served, took := pair("wrong-code-000000000000")
		if served {
			t.Fatal("a wrong code was served")
		}
		if i == 20 && took < 2*time.Second {
			t.Errorf("wrong code %d was answered in %v", i+1, took)
		}
	}
	if served, took := pair(w.who.Pairing); !served || took > 2*time.Second {
		t.Errorf("the right code: served %v in %v", served, took)
	}

	// Shells nobody approves: three questions, then none.
	shell := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		x, err := c.Shell(ctx, "prod", 80, 24)
		if err == nil {
			_ = x.Close()
		}
		return err
	}
	if err := shell(); err == nil {
		t.Error("a shell opened while shells are off")
	}
	p.do("vault.setShells", map[string]any{"vault": "prod", "allow": true})
	w.decline(true)
	before := len(w.who.Reasons())
	for range 5 {
		if err := shell(); err == nil {
			t.Error("a declined shell opened")
		}
	}
	w.decline(false)
	if n := len(w.who.Reasons()) - before; n != 3 {
		t.Errorf("asked %d times", n)
	}

	// A locked vault's port answers nothing and is nobody else's.
	p.do("vault.lock", map[string]any{"vault": "prod"})
	for _, listen := range []func(string) (net.Listener, error){steal, func(a string) (net.Listener, error) { return net.Listen("tcp", a) }} {
		if l, err := listen(addr); err == nil {
			_ = l.Close()
			t.Error("another program took a locked vault's port")
		}
	}
	if fetch(m[1], m[2], m[3], m[4]) == nil {
		t.Error("a locked vault answers")
	}
	stop = flood(t, "tcp", addr, 400)
	defer stop()
	p.do("vault.unlock", map[string]any{"vault": "prod"})
	works("unlocked during a flood")
}
