package main

import (
	"strings"
	"testing"
)

func TestRuntimeOrder(t *testing.T) {
	cases := map[string]string{
		"git":                "libc,shell,git", // git builds on shell, shell on libc
		"certs,python,libc":  "certs,libc,python",
		"python,libc,certs":  "certs,libc,python", // the same whatever the order asked
		"shell,libc":         "libc,shell",
		"":                   "",
		"certs":              "certs",
		"git,python,certs":   "certs,libc,shell,git,python",
		"tzdata,shell,certs": "certs,libc,shell,tzdata",
	}
	for in, want := range cases {
		var names []string
		if in != "" {
			names = strings.Split(in, ",")
		}
		got, err := runtimeOrder(names)
		if err != nil || strings.Join(got, ",") != want {
			t.Errorf("runtimeOrder(%s) = %v %v, want %s", in, got, err, want)
		}
	}
	if _, err := runtimeOrder([]string{"perl"}); err == nil {
		t.Error("an unknown runtime was accepted")
	}
}

func TestNeededRuntimesAndRemovalOrder(t *testing.T) {
	if got := strings.Join(neededRuntimes([]string{"kube-context", "github-cli", "git"}), ","); got != "certs" {
		t.Fatalf("static Go tools need only certs, got %s", got)
	}
	if got := strings.Join(neededRuntimes([]string{"git"}), ","); got != "" {
		t.Fatalf("the Git plugin installs nothing, got %s", got)
	}
	if got := strings.Join(neededRuntimes([]string{"shell", "shell-git", "azure-cli"}), ","); got != "certs,libc,shell,git,python" {
		t.Fatalf("got %s", got)
	}
	have := map[string]installedRuntime{
		"certs": {Version: "x"}, "libc": {Version: "x"}, "python": {Version: "x", Deps: []string{"libc"}},
		"shell": {Version: "x", Deps: []string{"libc"}}, "git": {Version: "x", Deps: []string{"libc", "shell"}},
	}
	// Only Azure CLI is left: git and shell go, git before shell.
	if got := strings.Join(runtimesToRemove(neededRuntimes([]string{"azure-cli"}), have), ","); got != "git,shell" {
		t.Fatalf("removal with Azure CLI left: %s", got)
	}
	// Nothing left: dependents before what they depend on.
	got := runtimesToRemove(nil, have)
	pos := map[string]int{}
	for i, n := range got {
		pos[n] = i
	}
	if len(got) != 5 || pos["git"] > pos["shell"] || pos["shell"] > pos["libc"] || pos["python"] > pos["libc"] {
		t.Fatalf("removal order: %v", got)
	}
	// Installs: missing ones and ones at another version, in install order.
	have["libc"] = installedRuntime{Version: runtimePins["libc"].Version}
	if got := strings.Join(runtimesToInstall([]string{"certs", "libc", "python"}, have), ","); got != "certs,python" {
		t.Fatalf("to install: %s", got)
	}
}

// Plugins bring their runtimes under one Touch ID, and a runtime goes when
// the last plugin needing it goes.
func TestPluginRuntimesRefcounted(t *testing.T) {
	s := ready(t)
	s.runner.stream = func(op string, body []byte) (string, error) {
		if op != "install" {
			return "error op " + op + "\n", nil
		}
		return "ok installed\n", nil
	}
	s.runner.admin = func(op string) (string, error) {
		switch {
		case op == "tools":
			return "{}\n", nil
		case strings.HasPrefix(op, "remove\n"):
			return `ok {"tools":[],"state":[]}` + "\n", nil
		}
		return "ok\n", nil
	}
	useManifest(t, runtimeOnlyPins())
	events := func() string {
		s.runner.mu.Lock()
		defer s.runner.mu.Unlock()
		e := strings.Join(s.runner.rtEvents, ",")
		s.runner.rtEvents = nil
		return e
	}
	add := func(id string) response {
		t.Helper()
		return s.do(request{Op: "plugin-add", Vault: "dev", Provider: id})
	}
	remove := func(id string) {
		t.Helper()
		if r := s.do(request{Op: "plugin-remove", Vault: "dev", Provider: id}); !r.OK {
			t.Fatalf("remove %s: %+v", id, r)
		}
	}
	if r := add("azure-cli"); !r.OK {
		t.Fatalf("add azure-cli: %+v", r)
	}
	if e := events(); e != "install certs,install libc,install python" {
		t.Fatalf("azure-cli brought: %s", e)
	}
	if r := add("linode"); !r.OK || events() != "" {
		t.Fatalf("linode reuses libc, python and certs: %+v", r)
	}
	if r := add("shell-git"); r.OK || !strings.Contains(r.Error, "add Shell first") {
		t.Fatalf("git in the shell without the Shell: %+v", r)
	}
	if r := add("shell"); !r.OK || events() != "install shell" {
		t.Fatalf("shell: %+v", r)
	}
	if r := add("shell-git"); !r.OK || events() != "install git" {
		t.Fatalf("shell-git: %+v", r)
	}
	remove("azure-cli")
	if e := events(); e != "" {
		t.Fatalf("python is still needed by Linode, got %s", e)
	}
	remove("linode")
	// Shell still needs libc; nothing left needs python or certs.
	if e := events(); e != "remove python,remove certs" {
		t.Fatalf("after the last Python plugin: %s", e)
	}
	// Removing Shell takes its git extra with it, then git, shell and libc.
	remove("shell")
	if e := events(); e != "remove git,remove shell,remove libc" {
		t.Fatalf("after Shell: %s", e)
	}
	if p, _ := providersOf("dev"); len(p) != 0 {
		t.Fatalf("plugins left: %v", p)
	}
	// The Touch ID prompts listed the runtimes each install brought.
	var prompts []string
	for _, e := range s.do(request{Op: "audit"}).Audit {
		if e.Event == "vault.plugin" && e.Detail["event"] == "runtime install" {
			prompts = append(prompts, e.Detail["runtime"]+"@"+e.Detail["for"])
		}
	}
	if strings.Join(prompts, " ") != "certs@azure-cli libc@azure-cli python@azure-cli shell@shell git@shell-git" {
		t.Fatalf("runtime installs audited: %v", prompts)
	}
}

func TestTouchReasonListsRuntimes(t *testing.T) {
	p := pluginPin{Version: "2.94.1"}
	r := touchReason("add", "dev", "azure-cli", &p, []string{"certs", "libc", "python"}, []string{"login.microsoftonline.com"})
	if !strings.Contains(r, "with runtimes certs, libc, python") || !strings.Contains(r, "it may reach login.microsoftonline.com") {
		t.Fatal(r)
	}
	if r := touchReason("add", "dev", "shell-git", &p, []string{"git"}, nil); !strings.Contains(r, "with runtime git in vault \u201cdev\u201d") {
		t.Fatal(r)
	}
}

// runtimeOnlyPins: the real runtimes each plugin declares, no files to fetch.
func runtimeOnlyPins() map[string]pluginPin {
	m := map[string]pluginPin{}
	for id, p := range manifest {
		q := p
		q.Artifacts, q.Check = nil, nil
		m[id] = q
	}
	return m
}

// The shell port refuses a vault without the Shell plugin, before Touch ID.
func TestShellNeedsTheShellPlugin(t *testing.T) {
	s, fs := start(t)
	r := s.do(request{Op: "init-begin"})
	s.do(request{Op: "init-confirm", Answers: []string{r.Words[r.Check[0]-1], r.Words[r.Check[1]-1]}})
	s.do(request{Op: "create", Vault: "dev", Providers: []string{"azure-cli"}})
	n := len(fs.Prompts)
	if msg := shellGate("dev"); !strings.HasPrefix(msg, "no shell: vault dev has no Shell plugin") {
		t.Fatalf("shell without the plugin: %q", msg)
	}
	if len(fs.Prompts) != n {
		t.Fatal("asked for Touch ID before refusing")
	}
	if r := s.do(request{Op: "set-providers", Vault: "dev", Providers: []string{"azure-cli", "shell"}}); !r.OK {
		t.Fatal(r.Error)
	}
	if msg := shellGate("dev"); msg != "" {
		t.Fatalf("shell with the plugin: %q", msg)
	}
}
