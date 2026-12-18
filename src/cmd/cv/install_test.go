package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

// fileServer serves plugin files and counts requests.
type fileServer struct {
	*httptest.Server
	files map[string][]byte
	hits  atomic.Int32
}

func newFileServer(t *testing.T, files map[string][]byte) *fileServer {
	fs := &fileServer{files: files}
	fs.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fs.hits.Add(1)
		b, ok := fs.files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(b)
	}))
	t.Cleanup(fs.Close)
	old := downloadClient
	c := fs.Client()
	c.CheckRedirect = old.CheckRedirect
	downloadClient = c // trusts only the test server's certificate
	t.Cleanup(func() { downloadClient = old })
	return fs
}

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// useManifest swaps the pinned manifest for the test.
func useManifest(t *testing.T, m map[string]pluginPin) {
	old := manifest
	manifest = m
	t.Cleanup(func() { manifest = old })
}

// installed is what the fake vault received in one install.
type installed struct {
	Header struct {
		Plugin    string          `json:"plugin"`
		Version   string          `json:"version"`
		Artifacts []guestArtifact `json:"artifacts"`
		Check     [][]string      `json:"check"`
	}
	Files [][]byte
}

func parseInstall(t *testing.T, body []byte) installed {
	t.Helper()
	br := bufio.NewReader(bytes.NewReader(body))
	line, err := br.ReadBytes('\n')
	if err != nil {
		t.Fatalf("no header: %v", err)
	}
	var in installed
	if err := json.Unmarshal(line, &in.Header); err != nil {
		t.Fatal(err)
	}
	for _, a := range in.Header.Artifacts {
		b := make([]byte, a.Size)
		if _, err := br.Read(b); err != nil && a.Size > 0 {
			t.Fatal(err)
		}
		in.Files = append(in.Files, b)
	}
	if rest, _ := br.ReadByte(); rest != 0 {
		t.Fatal("bytes after the announced files")
	}
	return in
}

func pinsFor(srv string, v string, files map[string][]byte) map[string]pluginPin {
	ghFile := files["/gh-"+v+".tar.gz"]
	return map[string]pluginPin{
		"github-cli": {Name: "GitHub CLI", Version: v, State: []string{".config/gh"}, Check: [][]string{{"gh", "--version"}},
			Artifacts: []artifact{{URL: srv + "/gh-" + v + ".tar.gz", SHA256: sum(ghFile), Size: int64(len(ghFile)), Kind: "tar.gz", Member: "gh", Bin: "gh"}}},
		"kube-context": {Name: "Kubernetes", Version: v, State: []string{".kube"}, Check: [][]string{{"kubectl", "version", "--client"}},
			Artifacts: []artifact{{URL: srv + "/kubectl", SHA256: sum(files["/kubectl"]), Size: int64(len(files["/kubectl"])), Kind: "binary", Bin: "kubectl"}}},
		"azure-cli": {Name: "Azure CLI", Version: v, State: []string{".azure"},
			Artifacts: []artifact{{URL: srv + "/az.rpm", SHA256: sum(files["/az.rpm"]), Size: int64(len(files["/az.rpm"])), Kind: "rpm", Member: "usr/bin/az", Bin: "az"}}},
	}
}

func downloadsLeft(t *testing.T) int {
	es, err := os.ReadDir(downloadsDir())
	if err != nil {
		return 0
	}
	return len(es)
}

func TestPluginAddDownloadsOnTheMacAndStreams(t *testing.T) {
	files := map[string][]byte{"/gh-1.0.tar.gz": []byte("pretend gh archive"), "/kubectl": []byte("kubectl bytes"), "/az.rpm": []byte("rpm")}
	srv := newFileServer(t, files)
	useManifest(t, pinsFor(srv.URL, "1.0", files))
	s := ready(t)
	var got []installed
	s.runner.stream = func(op string, body []byte) (string, error) {
		if op != "install" {
			return "error op " + op, nil
		}
		got = append(got, parseInstall(t, body))
		return "ok installed github-cli 1.0 (1 MB on the data disk)\n", nil
	}
	r := s.do(request{Op: "plugin-add", Vault: "dev", Provider: "github-cli"})
	if !r.OK {
		t.Fatalf("plugin-add: %+v", r)
	}
	if len(got) != 1 || got[0].Header.Plugin != "github-cli" || got[0].Header.Version != "1.0" ||
		string(got[0].Files[0]) != "pretend gh archive" || got[0].Header.Artifacts[0].SHA256 != sum(files["/gh-1.0.tar.gz"]) ||
		got[0].Header.Artifacts[0].Name != "gh-1.0.tar.gz" || got[0].Header.Check[0][0] != "gh" {
		t.Fatalf("what the vault got: %+v", got)
	}
	v := s.do(request{Op: "status"}).Vaults[0]
	if len(v.Providers) != 1 || v.Providers[0] != "github-cli" || len(v.Rules) != 2 {
		t.Fatalf("after add: %+v", v)
	}
	// The download hosts never joined the vault's rules; only gh's working ones did.
	last := s.runner.allowed[len(s.runner.allowed)-1]
	if strings.Join(last, ",") != "github.com:443,api.github.com:443" {
		t.Fatalf("rules sent to the vault: %v", last)
	}
	for _, a := range s.runner.allowed {
		for _, h := range a {
			if strings.HasPrefix(h, "127.0.0.1") {
				t.Fatalf("the download server reached the vault's rules: %v", a)
			}
		}
	}
	if n := downloadsLeft(t); n != 0 {
		t.Fatalf("%d downloads left in ~/.cv/downloads", n)
	}
	var events []string
	for _, e := range s.do(request{Op: "audit"}).Audit {
		if e.Event == "vault.plugin" {
			events = append(events, e.Detail["event"]+":"+e.Result+":"+e.Detail["version"])
		}
	}
	if strings.Join(events, ",") != "install:ok:1.0" {
		t.Fatalf("audit: %v", events)
	}
}

func TestPluginAddRefusesTamperedDownload(t *testing.T) {
	files := map[string][]byte{"/gh-1.0.tar.gz": []byte("pretend gh archive"), "/kubectl": []byte("k"), "/az.rpm": []byte("r")}
	srv := newFileServer(t, files)
	useManifest(t, pinsFor(srv.URL, "1.0", files))
	files["/gh-1.0.tar.gz"] = []byte("pretend gh archivX") // same size, one byte changed
	s := ready(t)
	streamed := false
	s.runner.stream = func(string, []byte) (string, error) { streamed = true; return "ok\n", nil }
	r := s.do(request{Op: "plugin-add", Vault: "dev", Provider: "github-cli"})
	if r.OK || !strings.Contains(r.Error, "checksum mismatch") {
		t.Fatalf("tampered file accepted: %+v", r)
	}
	if streamed {
		t.Fatal("a file that failed its checksum was sent to the vault")
	}
	if v := s.do(request{Op: "status"}).Vaults[0]; len(v.Providers) != 0 || len(v.Rules) != 0 {
		t.Fatalf("plugin added after a refused download: %+v", v)
	}
	if n := downloadsLeft(t); n != 0 {
		t.Fatalf("%d downloads left behind", n)
	}
	// A file bigger than its pin is cut off, not stored.
	files["/gh-1.0.tar.gz"] = append([]byte("pretend gh archive"), bytes.Repeat([]byte("x"), 1<<20)...)
	r = s.do(request{Op: "plugin-add", Vault: "dev", Provider: "github-cli"})
	if r.OK || (!strings.Contains(r.Error, "more than the pinned") && !strings.Contains(r.Error, "pinned 18")) {
		t.Fatalf("oversized file: %+v", r)
	}
	found := false
	for _, e := range s.do(request{Op: "audit"}).Audit {
		if e.Event == "vault.plugin" && e.Result == "error" && strings.Contains(e.Detail["error"], "checksum mismatch") {
			found = true
		}
	}
	if !found {
		t.Fatal("refused install not in the audit log")
	}
}

func TestPluginAddNeedsTouchIDBeforeDownloading(t *testing.T) {
	files := map[string][]byte{"/gh-1.0.tar.gz": []byte("gh"), "/kubectl": []byte("k"), "/az.rpm": []byte("r")}
	srv := newFileServer(t, files)
	useManifest(t, pinsFor(srv.URL, "1.0", files))
	s, fs := start(t)
	r := s.do(request{Op: "init-begin"})
	s.do(request{Op: "init-confirm", Answers: []string{r.Words[r.Check[0]-1], r.Words[r.Check[1]-1]}})
	s.do(request{Op: "create", Vault: "dev"})
	if r := s.do(request{Op: "plugin-add", Vault: "dev", Provider: "github-cli"}); r.Kind != "locked" {
		t.Fatalf("install into a locked vault: %+v", r)
	}
	s.do(request{Op: "unlock", Vault: "dev"})
	fs.Deny = true
	if r := s.do(request{Op: "plugin-add", Vault: "dev", Provider: "github-cli"}); r.Kind != "denied" {
		t.Fatalf("install without Touch ID: %+v", r)
	}
	if srv.hits.Load() != 0 {
		t.Fatal("downloaded before Touch ID")
	}
	fs.Deny = false
	if reason := fs.Prompts[len(fs.Prompts)-1]; !strings.Contains(reason, "GitHub CLI 1.0") || !strings.Contains(reason, "github.com, api.github.com") {
		t.Fatalf("Touch ID prompt doesn't say what's installed and reached: %q", reason)
	}
}

func TestPluginUpdateKeepsOldVersionOnFailure(t *testing.T) {
	files := map[string][]byte{"/gh-2.0.tar.gz": []byte("gh two"), "/kubectl": []byte("k"), "/az.rpm": []byte("r")}
	srv := newFileServer(t, files)
	useManifest(t, pinsFor(srv.URL, "2.0", files))
	s := ready(t, "github-cli")
	s.runner.admin = func(op string) (string, error) {
		if op == "tools" {
			return `{"github-cli":"1.0"}`, nil
		}
		return "ok\n", nil
	}
	if r := s.do(request{Op: "plugins", Vault: "dev"}); !r.OK || len(r.Plugins) != 1 || !r.Plugins[0].Update || r.Plugins[0].Installed != "1.0" || r.Plugins[0].Pinned != "2.0" {
		t.Fatalf("plugins: %+v", r)
	}
	s.runner.stream = func(string, []byte) (string, error) {
		return "error gh --version does not run after the switch, so 1.0 was put back: exit status 1\n", nil
	}
	r := s.do(request{Op: "plugin-update", Vault: "dev", Provider: "github-cli"})
	if r.OK || !strings.Contains(r.Error, "put back") || !strings.Contains(r.Error, "keeps GitHub CLI 1.0") {
		t.Fatalf("failed update: %+v", r)
	}
	if v := s.do(request{Op: "status"}).Vaults[0]; len(v.Providers) != 1 {
		t.Fatalf("a failed update removed the plugin: %+v", v)
	}
	s.runner.stream = func(string, []byte) (string, error) { return "ok installed github-cli 2.0\n", nil }
	if r := s.do(request{Op: "plugin-update", Vault: "dev", Provider: "github-cli"}); !r.OK {
		t.Fatalf("update: %+v", r)
	}
}

func TestReinstallNeededWhenToolsAreMissing(t *testing.T) {
	s := ready(t, "azure-cli", "git", "kube-context")
	r := s.do(request{Op: "plugins", Vault: "dev"})
	if !r.OK || len(r.Plugins) != 3 {
		t.Fatalf("plugins: %+v", r)
	}
	for _, p := range r.Plugins {
		want := p.ID != "git" // the Git plugin installs nothing into the vault
		if p.Reinstall != want {
			t.Fatalf("%s reinstall=%v", p.ID, p.Reinstall)
		}
	}
	n := 0
	s.do(request{Op: "plugins", Vault: "dev"}) // asking again isn't audited again
	for _, e := range s.do(request{Op: "audit"}).Audit {
		if e.Event == "vault.plugin" && strings.Contains(e.Detail["event"], "reinstall needed") {
			n++
			if e.Detail["plugins"] != "azure-cli,kube-context" {
				t.Fatalf("audit: %v", e.Detail)
			}
		}
	}
	if n != 1 {
		t.Fatalf("reinstall-needed audits: %d", n)
	}
}

func TestPluginRemoveDeletesToolsAndSignIn(t *testing.T) {
	s := ready(t, "azure-cli", "kube-context", "digitalocean")
	var ops []string
	s.runner.admin = func(op string) (string, error) {
		ops = append(ops, op)
		return `ok {"tools":["az","kubelogin"],"state":["~/.azure"]}` + "\n", nil
	}
	if r := s.do(request{Op: "approve-hosts", Vault: "dev", Hosts: []string{"c1.example:443"}}); !r.OK {
		t.Fatal(r.Error)
	}
	if r := s.do(request{Op: "plugin-remove", Vault: "dev", Provider: "azure-cli"}); !r.OK {
		t.Fatalf("remove: %+v", r)
	}
	if len(ops) != 1 || ops[0] != `remove`+"\n"+`{"plugin":"azure-cli","state":[".azure"]}` {
		t.Fatalf("admin ops: %q", ops)
	}
	v := s.do(request{Op: "status"}).Vaults[0]
	if strings.Join(v.Providers, ",") != "kube-context,digitalocean" {
		t.Fatalf("providers: %v", v.Providers)
	}
	for _, r := range v.Rules {
		if r.From == "Azure CLI" {
			t.Fatalf("Azure rule left: %+v", r)
		}
	}
	// Kubernetes without the confirm keeps the kubeconfig and its clusters.
	ops = nil
	s.do(request{Op: "plugin-remove", Vault: "dev", Provider: "kube-context"})
	if ops[0] != "remove\n"+`{"plugin":"kube-context","state":[]}` {
		t.Fatalf("kube remove without confirm: %q", ops)
	}
	if v := s.do(request{Op: "status"}).Vaults[0]; len(v.Rules) != 3 {
		t.Fatalf("rules: %+v", v.Rules)
	}
	// With the confirm it deletes ~/.kube and drops the clusters' addresses.
	s.do(request{Op: "plugin-add", Vault: "dev", Provider: "git"})
	s.do(request{Op: "set-providers", Vault: "dev", Providers: []string{"digitalocean", "kube-context"}})
	ops = nil
	if r := s.do(request{Op: "plugin-remove", Vault: "dev", Provider: "kube-context", Confirm: true}); !r.OK {
		t.Fatal(r.Error)
	}
	if ops[0] != "remove\n"+`{"plugin":"kube-context","state":[".kube"]}` {
		t.Fatalf("kube remove with confirm: %q", ops)
	}
	v = s.do(request{Op: "status"}).Vaults[0]
	if len(v.Rules) != 2 || v.Rules[0].Host != "api.digitalocean.com:443" || v.Rules[1].Host != "cloud.digitalocean.com:443" {
		t.Fatalf("rules after removing Kubernetes: %+v", v.Rules)
	}
	found := false
	for _, e := range s.do(request{Op: "audit"}).Audit {
		if e.Event == "vault.plugin" && e.Detail["event"] == "remove" && e.Detail["plugin"] == "azure-cli" && e.Detail["sign-in deleted"] == "~/.azure" {
			found = true
		}
	}
	if !found {
		t.Fatal("remove not audited")
	}
}

func TestManifestPins(t *testing.T) {
	want := map[string]string{"kube-context": "1.38.0", "azure-cli": "2.94.1", "github-cli": "2.108.0", "digitalocean": "2.19.0", "linode": "5.71.0"}
	for id, v := range want {
		p, ok := manifest[id]
		if !ok || p.Version != v {
			t.Fatalf("%s: %+v", id, p)
		}
	}
	if len(manifest["linode"].Artifacts) != 20 || manifest["linode"].Entry != "linode-cli=linodecli" {
		t.Fatal("linode-cli lock")
	}
	if _, ok := manifest["git"]; ok {
		t.Fatal("the Git plugin installs nothing into the vault")
	}
	need := map[string]string{"azure-cli": "libc,python,certs", "linode": "libc,python,certs", "kube-context": "certs", "github-cli": "certs",
		"digitalocean": "certs", "shell": "libc,shell", "shell-git": "git"}
	for id, w := range need {
		if got := strings.Join(manifest[id].Runtimes, ","); got != w {
			t.Fatalf("%s needs %s, want %s", id, got, w)
		}
	}
	if manifest["shell-git"].Parent != "shell" || len(manifest["shell"].Artifacts) != 0 || manifest["azure-cli"].Launcher == nil {
		t.Fatal("shell, its git extra, az launcher")
	}
	for id, p := range manifest {
		for _, a := range p.Artifacts {
			if !strings.HasPrefix(a.URL, "https://") || len(a.SHA256) != 64 || a.Size <= 0 {
				t.Fatalf("%s: %+v", id, a)
			}
		}
	}
}
