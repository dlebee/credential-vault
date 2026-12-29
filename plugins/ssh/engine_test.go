//go:build fakes && !windows

package ssh_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/engine"
	biofake "github.com/dlebee/credential-vault/core/fakes/biometric"
	promptfake "github.com/dlebee/credential-vault/core/fakes/prompt"
	sealfake "github.com/dlebee/credential-vault/core/fakes/sealer"
	"github.com/dlebee/credential-vault/core/fakes/sshd"
	vmfake "github.com/dlebee/credential-vault/core/fakes/vm"
	"github.com/dlebee/credential-vault/core/installer"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/ports/releases"
	"github.com/dlebee/credential-vault/core/ports/sealer"
	"github.com/dlebee/credential-vault/core/ports/secretbridge"
	"github.com/dlebee/credential-vault/core/ports/toolsrc"
	"github.com/dlebee/credential-vault/core/vaults"
	vmagent "github.com/dlebee/credential-vault/guest/agent"
	"github.com/dlebee/credential-vault/guest/supervisor"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// The real ssh and git log in to a real sshd through the app, with the config
// the app wrote.
func TestEngineFlow(t *testing.T) {
	requireWasip1(t)
	srv, err := sshd.Start()
	if errors.Is(err, sshd.ErrMissing) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	h := newEngineHarness(t) // it builds, so before HOME changes
	home := t.TempDir()
	t.Setenv("HOME", home)
	config := filepath.Join(home, ".ssh", "config")
	mine := srv.Aliases(home, "one", "two", "other") + "\nHost *\n\tForwardAgent yes\n"
	if err := os.MkdirAll(filepath.Dir(config), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config, []byte(mine), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	h.install(ctx)
	unlock := func() {
		t.Helper()
		h.approve(1)
		if err := h.eng.Unlock(ctx, "prod", "unlock prod", 0); err != nil {
			t.Fatal(err)
		}
	}

	var secrets []string
	event := func(ev protocol.UIParams) string {
		t.Helper()
		v, err := h.eng.PluginEvent(ctx, "prod", "ssh", ev)
		if err != nil {
			t.Fatal(err)
		}
		h.noSecret(v, secrets)
		return string(v)
	}
	ok := func(v string) string {
		t.Helper()
		if strings.Contains(v, `"level":"error"`) {
			t.Fatalf("the tab says: %s", v)
		}
		return v
	}
	click := func(id string) string { return event(protocol.UIParams{Kind: protocol.UIClick, ID: id}) }
	choose := func(table, row string) string {
		return event(protocol.UIParams{Kind: protocol.UISelect, ID: table, Rows: []string{row}})
	}
	toggle := func(on bool) string {
		return event(protocol.UIParams{Kind: protocol.UIToggle, ID: "ssh-terminal", On: &on})
	}
	submit := func(id string, values map[string]string) string {
		vs := map[string]protocol.UIValue{}
		for k, s := range values {
			v, err := protocol.NewStringValue(s)
			if err != nil {
				t.Fatal(err)
			}
			vs[k] = v
		}
		return event(protocol.UIParams{Kind: protocol.UISubmit, ID: id, Values: vs})
	}
	answers := func(in ...string) {
		t.Helper()
		var as []promptfake.Answer
		for _, s := range in {
			as = append(as, promptfake.Answer{Value: []byte(s)})
		}
		if err := h.prompt.Script(as...); err != nil {
			t.Fatal(err)
		}
	}
	login := func(host string) (string, error) { return srv.Run(home, nil, "ssh", host, "echo in") }
	in := func(host string) {
		t.Helper()
		if out, err := login(host); err != nil || out != "in\n" {
			t.Fatalf("ssh %s: %v %s", host, err, out)
		}
	}
	notIn := func(host, when string) {
		t.Helper()
		start := time.Now()
		if out, err := login(host); err == nil {
			t.Fatalf("%s: ssh %s logged in: %s", when, host, out)
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Fatalf("%s: ssh %s took %s to fail", when, host, d)
		}
	}

	// A key with a passphrase, brought in through the app's prompt.
	pub, private, _ := ed25519.GenerateKey(rand.Reader)
	block, err := ssh.MarshalPrivateKeyWithPassphrase(private, "me", []byte("open sesame"))
	if err != nil {
		t.Fatal(err)
	}
	pasted := string(pem.EncodeToMemory(block))
	secrets = []string{"open sesame", "OPENSSH PRIVATE", strings.Split(pasted, "\n")[3]}
	answers("not a key")
	if v := submit("ssh-bring", map[string]string{"ssh-bring-name": "work"}); !strings.Contains(v, "not a private key") {
		t.Fatalf("junk: %s", v)
	}
	answers(strings.ReplaceAll(pasted, "\n", " "), "wrong", "open sesame")
	ok(submit("ssh-bring", map[string]string{"ssh-bring-name": "work"}))
	sshPub, _ := ssh.NewPublicKey(pub)
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	if v := ok(submit("ssh-make", map[string]string{"ssh-make-name": "New-"})); !strings.Contains(v, line[12:40]) && !strings.Contains(v, "made here") {
		t.Fatalf("keys: %s", v)
	}
	v := choose("ssh-keys", "k-new")
	i := strings.Index(v, `"value":"ssh-ed25519 `)
	if i < 0 {
		t.Fatalf("no public key: %s", v)
	}
	made, _, _ := strings.Cut(v[i+9:], `"`)
	if err := srv.Authorize(line, made); err != nil {
		t.Fatal(err)
	}
	ok(submit("ssh-add-host", map[string]string{"ssh-host-name": "me@one", "ssh-host-key": "work"}))
	ok(submit("ssh-add-host", map[string]string{"ssh-host-name": "two", "ssh-host-key": "new"}))
	notIn("one", "before the switch")

	h.approve(1)
	if v := ok(toggle(true)); !strings.Contains(v, `"value":true`) {
		t.Fatalf("switched on: %s", v)
	}
	in("one")
	in("two")
	notIn("other", "a server that was not chosen")
	// Each server is offered its own key.
	_ = srv.Authorize(line)
	in("one")
	notIn("two", "with the other server's key")
	_ = srv.Authorize(line, made)

	if out, err := srv.Run(home, nil, "git", "init", "-q", "--bare", "repo.git"); err != nil {
		t.Fatalf("git init: %v %s", err, out)
	}
	if out, err := srv.Run(home, nil, "git", "clone", "-q", "one:"+home+"/repo.git", "copy"); err != nil {
		t.Fatalf("git clone: %v %s", err, out)
	}
	if out, err := srv.Run(home, nil, "scp", config, "two:"+home+"/copied"); err != nil {
		t.Fatalf("scp: %v %s", err, out)
	}
	// Forwarded to a server, the agent has nothing for it.
	if out, _ := srv.Run(home, nil, "ssh", "-A", "one", "ssh-add -l"); !strings.Contains(out, "no identities") {
		t.Fatalf("through a forwarded agent: %s", out)
	}
	// A file is not signed.
	sock := filepath.Join(h.root, "sockets", "prod", "ssh", "agent.sock")
	key := filepath.Join(h.root, "ssh", "keys", "prod", "work.pub")
	if out, err := srv.Run(home, []string{"SSH_AUTH_SOCK=" + sock}, "ssh-keygen", "-Y", "sign", "-n", "git", "-f", key, config); err == nil {
		t.Fatalf("signed a file: %s", out)
	}
	// Programs without ssh's config use the agent itself.
	list := func() int {
		c, err := net.Dial("unix", sock)
		if err != nil {
			return -1
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		keys, err := agent.NewClient(c).List()
		if err != nil {
			return -1
		}
		return len(keys)
	}
	if n := list(); n != 2 {
		t.Fatalf("the agent has %d keys", n)
	}

	if err := h.eng.Lock("prod"); err != nil {
		t.Fatal(err)
	}
	notIn("one", "locked")
	if n := list(); n != -1 {
		t.Fatalf("locked, the agent has %d keys", n)
	}
	unlock()
	in("one") // at once: a login waits for the switch
	entries, err := h.eng.Audit("prod", audit.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(entries)
	for _, want := range []string{"ssh login", "ssh refused", "not an SSH login", "mac.hookup.on", "key brought in"} {
		if !strings.Contains(string(raw), want) && !strings.Contains(string(raw), strings.ReplaceAll(want, " ", "-")) && !strings.Contains(string(raw), strings.ReplaceAll(want, " ", "_")) {
			t.Errorf("the activity log has no %q", want)
		}
	}

	// Only the app turns the switch on.
	ok(toggle(false))
	notIn("one", "switched off")
	if n := list(); n != -1 {
		t.Fatalf("switched off, the agent has %d keys", n)
	}
	if got, _ := os.ReadFile(config); string(got) != mine {
		t.Fatalf("the person's config after off:\n%s", got)
	}
	if err := os.WriteFile(filepath.Join(h.root, "ssh", "prod.json"), []byte(`{"hosts":[]}`), 0o600); err == nil {
		event(protocol.UIParams{Kind: protocol.UIOpen})
		if n := list(); n != -1 {
			t.Fatal("a record another program wrote switched it on")
		}
	}

	h.approve(1)
	ok(toggle(true))
	choose("ssh-hosts", "h-1")
	ok(click("ssh-host-drop"))
	notIn("two", "after it was taken out")
	choose("ssh-keys", "k-work")
	if v := click("ssh-remove-open"); !strings.Contains(v, "These servers go with it: one") {
		t.Fatalf("remove: %s", v)
	}
	ok(click("ssh-remove-now"))
	notIn("one", "after its key was removed")
	ok(submit("ssh-add-host", map[string]string{"ssh-host-name": "two", "ssh-host-key": "new"}))
	in("two")

	h.approve(1)
	if err := h.eng.Remove(ctx, "prod", "ssh", "Remove SSH."); err != nil {
		t.Fatal(err)
	}
	notIn("two", "after removal")
	if got, _ := os.ReadFile(config); string(got) != mine {
		t.Fatalf("the person's config after removal:\n%s", got)
	}
	var left []string
	for _, root := range []string{filepath.Join(h.root, "ssh"), filepath.Join(h.root, "sockets", "prod", "ssh"), h.disks, filepath.Dir(config)} {
		_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() && p != config {
				left = append(left, p)
			}
			return nil
		})
	}
	if len(left) != 0 {
		t.Fatalf("left behind: %v", left)
	}
}

// Git for Windows does not use the agent by itself, so on Windows neither the
// tab nor the approval says that git does, and the tab has the setting.
func TestTabOnWindows(t *testing.T) {
	requireWasip1(t)
	h := newEngineHarness(t)
	t.Setenv("HOME", t.TempDir())
	_ = h.eng.Close()
	h.pipe, h.ssh = func(string, string, bool) error { return nil }, "D:/Windows/System32/OpenSSH/ssh.exe"
	h.start()
	ctx := context.Background()
	h.install(ctx)
	event := func(ev protocol.UIParams) string {
		t.Helper()
		v, err := h.eng.PluginEvent(ctx, "prod", "ssh", ev)
		if err != nil || strings.Contains(string(v), `"level":"error"`) {
			t.Fatalf("%v: %s", err, v)
		}
		return string(v)
	}
	name, err := protocol.NewStringValue("work")
	if err != nil {
		t.Fatal(err)
	}
	off, on := event(protocol.UIParams{Kind: protocol.UISubmit, ID: "ssh-make", Values: map[string]protocol.UIValue{"ssh-make-name": name}}), true
	h.approve(1)
	for _, v := range []string{off, event(protocol.UIParams{Kind: protocol.UIToggle, ID: "ssh-terminal", On: &on})} {
		if strings.Contains(v, "ssh, git") || !strings.Contains(v, "ssh and scp") || !strings.Contains(v, "git config --global core.sshCommand D:/Windows/System32/OpenSSH/ssh.exe") {
			t.Fatalf("the tab: %s", v)
		}
	}
	for _, r := range h.bio.Requests() {
		if strings.Contains(r.Reason, "git") {
			t.Fatalf("the approval: %s", r.Reason)
		}
	}
}

type engineHarness struct {
	t      *testing.T
	root   string
	eng    *engine.Engine
	bio    *biofake.Approver
	prompt *promptfake.Prompter
	hyper  *vmfake.Hypervisor
	dist   string
	daemon string
	start  func()
	pipe   func(name, socket string, open bool) error // Windows, for start
	ssh    string                                     // the same
	refs   secretbridge.Bridge                        // a password manager, for start
	disks  string                                     // each vault's disk outlives a lock
}

// install makes and opens the vault prod and adds the plugin to it.
func (h *engineHarness) install(ctx context.Context) {
	t := h.t
	t.Helper()
	h.approve(1)
	if err := h.eng.Setup(ctx); err != nil {
		t.Fatal(err)
	}
	h.approve(1)
	if _, err := h.eng.CreateVault(ctx, "prod", vaults.Options{UnlockFor: 15 * time.Minute}); err != nil {
		t.Fatal(err)
	}
	h.approve(1)
	if err := h.eng.Unlock(ctx, "prod", "unlock prod", 0); err != nil {
		t.Fatal(err)
	}
	plan, err := h.eng.Plan(ctx, installer.Source{
		Repo:   releases.Repo{Owner: "dlebee", Name: "credential-vault", Path: "plugins/ssh"},
		Folder: &releases.LocalFolder{Dir: h.dist},
	}, "prod", nil)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	h.approve(1)
	if err := h.eng.Install(ctx, plan, installer.Choices{}, "Add SSH to vault prod."); err != nil {
		t.Fatalf("install: %v", err)
	}
}

// noSecret looks for the key in what the app shows and keeps.
func (h *engineHarness) noSecret(view json.RawMessage, secrets []string) {
	h.t.Helper()
	text := string(view)
	for _, line := range h.eng.Logs() {
		text += line.Message
	}
	entries, err := h.eng.Audit("prod", audit.Filter{})
	if err != nil {
		h.t.Fatal(err)
	}
	raw, _ := json.Marshal(entries)
	text += string(raw)
	for _, s := range secrets {
		if strings.Contains(text, s) {
			h.t.Fatal("a private key or its passphrase in a view, the log or the activity log")
		}
	}
}

type bridge struct{ a biometric.Approver }

func (b bridge) Approve(ctx context.Context, req sealer.Request) (sealer.Result, error) {
	res, err := b.a.Approve(ctx, biometric.Request{Vault: req.Vault, Reason: req.Reason})
	if err != nil {
		return sealer.Result{}, err
	}
	switch res {
	case biometric.Approved:
		return sealer.Result{Decision: sealer.Approved}, nil
	case biometric.TimedOut:
		return sealer.Result{Decision: sealer.TimedOut}, nil
	default:
		return sealer.Result{Decision: sealer.Cancelled}, nil
	}
}

type pubDNS struct{}

func (pubDNS) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	return []net.IPAddr{{IP: net.ParseIP("1.2.3.4")}}, nil
}

type nopUnlock struct{}

func (nopUnlock) Unlock(context.Context, []byte) error { return nil }

func newEngineHarness(t *testing.T) *engineHarness {
	t.Helper()
	rootDir := pluginRoot(t)
	dist := t.TempDir()
	runMakeDist(t, rootDir, dist)

	daemon := filepath.Join(t.TempDir(), "agent")
	build := exec.Command("go", "build", "-trimpath", "-tags", "fakes", "-o", daemon, "./agent")
	build.Dir = rootDir
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build agent: %v\n%s", err, b)
	}

	root, err := os.MkdirTemp("/tmp", "cvsh")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })

	bio := biofake.New()
	pr := promptfake.New()
	enc := sealfake.New(bridge{a: bio})
	hyper := vmfake.New()

	h := &engineHarness{t: t, root: root, bio: bio, prompt: pr, hyper: hyper, dist: dist, daemon: daemon, disks: t.TempDir()}
	if err := hyper.SetGuest(h.guest); err != nil {
		t.Fatal(err)
	}
	h.start = func() {
		t.Helper()
		eng, err := engine.New(engine.Config{
			Root:         root,
			Approver:     bio,
			Sealer:       enc,
			Hypervisor:   hyper,
			Prompt:       pr,
			DialContext:  h.dial,
			AgentPipe:    h.pipe,
			SystemSSH:    h.ssh,
			SecretBridge: h.refs,
			Resolver:     pubDNS{},
			Arch:         runtime.GOARCH,
			Sources:      &toolsrc.Resolver{GitHubAPI: "http://127.0.0.1:1"}, // no tools, no downloads
			DaemonFile: func(plugin, daemonName, installed string) (string, error) {
				if plugin == "ssh" && daemonName == "agent" {
					return daemon, nil
				}
				return installed, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = eng.Close() })
		h.eng = eng
	}
	h.start()
	return h
}

// dial is the way out of the app: this plugin has none.
func (h *engineHarness) dial(_ context.Context, _, address string) (net.Conn, error) {
	h.t.Errorf("the vault went to %s", address)
	return nil, errors.New("nowhere to go")
}

func (h *engineHarness) guest(g vmfake.GuestEnv) {
	dir, err := os.MkdirTemp("", "cvg")
	if err != nil {
		return
	}
	defer os.RemoveAll(dir)
	sup, err := supervisor.New(supervisor.Config{
		Vault:      g.Vault(),
		Dir:        filepath.Join(dir, "run"),
		DataDir:    filepath.Join(h.disks, g.Vault(), "data"),
		KillWait:   200 * time.Millisecond,
		ListenWait: 3 * time.Second,
	})
	if err != nil {
		return
	}
	ag, err := vmagent.New(vmagent.Config{
		Vault:      g.Vault(),
		ToolsDir:   filepath.Join(dir, "tools"),
		DaemonsDir: filepath.Join(dir, "daemons"),
		Supervisor: sup,
		Unlocker:   nopUnlock{},
		DialHost:   func() (net.Conn, error) { return g.DialHost(3128) },
	})
	if err != nil {
		return
	}
	ln, err := g.ListenVsock(vmagent.DefaultVsockPort)
	if err != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = ag.Serve(ctx, ln) }()
	<-g.Stopping()
	cancel()
	_ = ln.Close()
	shut, done := context.WithTimeout(context.Background(), 2*time.Second)
	_ = sup.Shutdown(shut)
	done()
}

func (h *engineHarness) approve(n int) {
	h.t.Helper()
	seq := make([]biometric.Result, n)
	for i := range seq {
		seq[i] = biometric.Approved
	}
	if err := h.bio.Script(seq...); err != nil {
		h.t.Fatal(err)
	}
}

func pluginRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(1)
	if !ok {
		t.Fatal("runtime.Caller")
	}
	return filepath.Dir(file)
}
