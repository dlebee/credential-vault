package main

// Plugin tools are downloaded on the Mac, never by the vault (lab e14,
// decided 2026-12-18). The engine fetches each pinned file with Go's
// net/http (TLS verified, size capped) into a temporary folder under
// ~/.cv/downloads, checks its SHA-256 against the manifest compiled into
// this binary, and streams it into the vault over the admin port. The vault
// checks the SHA-256 again, unpacks it onto its encrypted disk and switches
// it in only if it runs (src/guest/agent/plugins.go). The vault never gets a
// download host in its network rules.

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dlebee/credential-vault/src/core/runner"
	"github.com/dlebee/credential-vault/src/core/vault"
)

//go:embed manifest/plugins.json
var manifestJSON []byte

type artifact struct {
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	Kind   string `json:"kind"` // binary, tar.gz, zip, rpm, wheel
	Member string `json:"member,omitempty"`
	Bin    string `json:"bin,omitempty"`
}

type pluginPin struct {
	Name      string     `json:"name"`
	Version   string     `json:"version"`
	State     []string   `json:"state"`           // under /root: its sign-in, deleted on Remove
	Entry     string     `json:"entry,omitempty"` // wheels: "<tool>=<module>"
	Check     [][]string `json:"check"`
	Artifacts []artifact `json:"artifacts"`
	// Runtimes the tools need (runtimes.go); installed first, removed when
	// no plugin needs them any more. A plugin may be runtimes only (Shell).
	Runtimes []string  `json:"runtimes,omitempty"`
	Launcher *launcher `json:"launcher,omitempty"` // rpm: start the tool without its shell script
	// Parent: an extra offered inside another plugin's tab (Shell's git);
	// not in the catalog, and removed with its parent.
	Parent string `json:"parent,omitempty"`
}

// launcher runs an RPM's tool through the vault's cvexec (lab e16): env
// lines ($ROOT is the unpacked package) and the command, found on PATH.
type launcher struct {
	Env  []string `json:"env"`
	Exec []string `json:"exec"`
}

func (p pluginPin) size() int64 {
	var n int64
	for _, a := range p.Artifacts {
		n += a.Size
	}
	return n
}

// maxArtifact caps any single download, whatever the manifest says.
const maxArtifact = 256 << 20

var manifest = mustManifest(manifestJSON)

func mustManifest(b []byte) map[string]pluginPin {
	var m struct {
		Plugins map[string]pluginPin `json:"plugins"`
	}
	if err := json.Unmarshal(b, &m); err != nil {
		panic("plugin manifest: " + err.Error())
	}
	for id, p := range m.Plugins {
		if err := p.valid(); err != nil {
			panic("plugin manifest: " + id + ": " + err.Error())
		}
	}
	return m.Plugins
}

func (p pluginPin) valid() error {
	if p.Version == "" || (len(p.Artifacts) == 0 && len(p.Runtimes) == 0) {
		return errors.New("no version, files or runtimes")
	}
	for _, a := range p.Artifacts {
		if err := a.valid(); err != nil {
			return err
		}
	}
	if _, err := runtimeOrder(p.Runtimes); err != nil {
		return err
	}
	return nil
}

func (a artifact) valid() error {
	u, err := url.Parse(a.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("%s: not an https URL", a.URL)
	}
	if len(a.SHA256) != 64 {
		return fmt.Errorf("%s: no SHA-256", a.URL)
	}
	if a.Size <= 0 || a.Size > maxArtifact {
		return fmt.Errorf("%s: size %d", a.URL, a.Size)
	}
	return nil
}

// pinFor is the manifest entry for a plugin (tests may swap the manifest).
func pinFor(id string) (pluginPin, bool) {
	p, ok := manifest[id]
	return p, ok
}

// downloadClient fetches plugin files: TLS verified, https only, also
// across redirects (GitHub sends release files to another host).
var downloadClient = &http.Client{
	Timeout: 15 * time.Minute,
	CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		if r.URL.Scheme != "https" {
			return errors.New("refused a redirect away from https")
		}
		return nil
	},
}

func downloadsDir() string { return filepath.Join(vault.Home(), "downloads") }

// fileName is the artifact's file name in the vault.
func (a artifact) fileName() string {
	u, _ := url.Parse(a.URL)
	n := path.Base(u.Path)
	if n == "" || n == "/" || n == "." {
		n = "download"
	}
	return n
}

// download fetches one artifact into dir and checks its size and SHA-256.
func download(ctx context.Context, a artifact, dir string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", a.URL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "credential-vault")
	resp, err := downloadClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("download %s: %w", a.fileName(), err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("download %s: HTTP %d", a.fileName(), resp.StatusCode)
	}
	if resp.ContentLength > a.Size {
		return "", fmt.Errorf("download %s: %d bytes, more than the pinned %d", a.fileName(), resp.ContentLength, a.Size)
	}
	f, err := os.CreateTemp(dir, "dl-*")
	if err != nil {
		return "", err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, a.Size+1))
	f.Close()
	if err != nil {
		os.Remove(f.Name())
		return "", fmt.Errorf("download %s: %w", a.fileName(), err)
	}
	if n != a.Size {
		os.Remove(f.Name())
		return "", fmt.Errorf("download %s: got %d bytes, pinned %d", a.fileName(), n, a.Size)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != a.SHA256 {
		os.Remove(f.Name())
		return "", fmt.Errorf("checksum mismatch for %s: got %s, pinned %s; nothing was installed", a.fileName(), got, a.SHA256)
	}
	return f.Name(), nil
}

// guestArtifact is what the vault's installer gets for each file.
type guestArtifact struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	Kind   string `json:"kind"`
	Member string `json:"member,omitempty"`
	Bin    string `json:"bin,omitempty"`
}

// installTools downloads a plugin's pinned files on the Mac and installs
// them into the running vault. On any failure the vault keeps what it had.
func (e *engine) installTools(name string, v runner.Vault, id string, p pluginPin) (string, error) {
	if err := os.MkdirAll(downloadsDir(), 0o700); err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp(downloadsDir(), id+"-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()

	files := make([]string, len(p.Artifacts))
	errs := make([]error, len(p.Artifacts))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	for i, a := range p.Artifacts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			files[i], errs[i] = download(ctx, a, dir)
		}()
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return "", err
	}

	hdr := struct {
		Plugin    string          `json:"plugin"`
		Version   string          `json:"version"`
		Artifacts []guestArtifact `json:"artifacts"`
		Entry     string          `json:"entry,omitempty"`
		Check     [][]string      `json:"check,omitempty"`
		Runtimes  []string        `json:"runtimes"`
		Launcher  *launcher       `json:"launcher,omitempty"`
	}{Plugin: id, Version: p.Version, Entry: p.Entry, Check: p.Check, Runtimes: append([]string{}, p.Runtimes...), Launcher: p.Launcher}
	readers := []io.Reader{}
	seen := map[string]bool{}
	for i, a := range p.Artifacts {
		n := a.fileName()
		if seen[n] {
			return "", fmt.Errorf("two files named %s in the manifest", n)
		}
		seen[n] = true
		hdr.Artifacts = append(hdr.Artifacts, guestArtifact{Name: n, SHA256: a.SHA256, Size: a.Size, Kind: a.Kind, Member: a.Member, Bin: a.Bin})
		f, err := os.Open(files[i])
		if err != nil {
			return "", err
		}
		defer f.Close()
		readers = append(readers, f)
	}
	hb, _ := json.Marshal(hdr)
	body := io.MultiReader(append([]io.Reader{bytes.NewReader(append(hb, '\n'))}, readers...)...)
	out, err := v.AdminStream("install", body, 15*time.Minute)
	if err != nil {
		return "", err
	}
	out = strings.TrimSpace(out)
	if msg, ok := strings.CutPrefix(out, "ok "); ok {
		return msg, nil
	}
	return "", errors.New(strings.TrimPrefix(out, "error "))
}

// toolsIn asks the vault which plugin versions are on its disk.
func toolsIn(v runner.Vault) (map[string]string, error) {
	out, err := v.Admin("tools")
	if err != nil {
		return nil, err
	}
	m := map[string]string{}
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &m); err != nil {
		return nil, fmt.Errorf("the vault answered %q", strings.TrimSpace(out))
	}
	return m, nil
}

// pluginState is one installed plugin as the app's tab sees it.
type pluginState struct {
	ID        string   `json:"id"`
	Installed string   `json:"installed,omitempty"` // version on the vault's disk
	Pinned    string   `json:"pinned,omitempty"`    // version this app installs
	Reinstall bool     `json:"reinstall,omitempty"` // in the vault, but its tools are missing
	Update    bool     `json:"update,omitempty"`    // a different version is pinned (tools or runtimes)
	Size      int64    `json:"size,omitempty"`      // download size of the pin
	Runtimes  []string `json:"runtimes,omitempty"`  // what it needs, with their dependencies
	Parent    string   `json:"parent,omitempty"`    // an extra shown in its parent's tab
}

// runtimeState is one runtime in a vault, for the app.
type runtimeState struct {
	Name      string   `json:"name"`
	Installed string   `json:"installed"`
	Pinned    string   `json:"pinned,omitempty"`
	UsedBy    []string `json:"usedBy,omitempty"`
}

func (e *engine) pluginStates(name string, v runner.Vault, providers []string) ([]pluginState, error) {
	have, err := toolsIn(v)
	if err != nil {
		return nil, err
	}
	rts, err := runtimesIn(v)
	if err != nil {
		return nil, err
	}
	var out []pluginState
	for _, id := range catalogOrder {
		if !has(providers, id) {
			continue
		}
		st := pluginState{ID: id}
		if p, ok := pinFor(id); ok {
			st.Runtimes, _ = runtimeOrder(p.Runtimes)
			st.Pinned, st.Size, st.Installed, st.Parent = p.Version, p.size()+runtimesSize(runtimesToInstall(st.Runtimes, rts)), have[id], p.Parent
			st.Reinstall = st.Installed == ""
			st.Update = st.Installed != "" && (st.Installed != p.Version || len(runtimesToInstall(st.Runtimes, rts)) > 0)
		}
		out = append(out, st)
	}
	return out, nil
}

// lockInstall serializes installs and removals per vault.
func (e *engine) lockInstall(name string) func() {
	e.mu.Lock()
	if e.installing == nil {
		e.installing = map[string]*sync.Mutex{}
	}
	m, ok := e.installing[name]
	if !ok {
		m = &sync.Mutex{}
		e.installing[name] = m
	}
	e.mu.Unlock()
	m.Lock()
	return m.Unlock
}

func mb(n int64) string {
	if n < 1<<20 {
		return fmt.Sprintf("%d KB", n>>10)
	}
	return fmt.Sprintf("%d MB", (n+(1<<19))>>20)
}

// touchReason is the Touch ID prompt for adding or updating a plugin: what
// gets installed (with the runtimes it brings) and which hosts the vault
// may reach.
func touchReason(verb, vaultName, id string, p *pluginPin, rts []string, hosts []string) string {
	what := pluginName(id)
	if p != nil {
		size := p.size() + runtimesSize(rts)
		what += fmt.Sprintf(" %s (%s download)", p.Version, mb(size))
	}
	if len(rts) > 0 {
		what += " with runtime"
		if len(rts) > 1 {
			what += "s"
		}
		what += " " + strings.Join(rts, ", ")
	}
	r := fmt.Sprintf("%s %s in %s", verb, what, vault.Label(vaultName))
	if len(hosts) > 0 {
		h := strings.Join(hosts, ", ")
		if len(h) > 110 {
			h = fmt.Sprintf("%d hosts", len(hosts))
		}
		r += "; it may reach " + h
	}
	return r
}

var pluginNames = map[string]string{"azure-cli": "Azure CLI", "kube-context": "Kubernetes", "github-cli": "GitHub CLI",
	"git": "Git", "digitalocean": "DigitalOcean", "linode": "Linode", "shell": "Shell", "shell-git": "git in the Shell"}

func pluginName(id string) string {
	if n, ok := pluginNames[id]; ok {
		return n
	}
	return id
}

func hostsOf(rules []runner.Rule) []string {
	var out []string
	for _, r := range rules {
		out = append(out, strings.TrimSuffix(r.Host, ":443"))
	}
	return out
}

// pluginAdd installs a plugin's missing runtimes, then its tools (if it
// has any), then adds it to the vault, which turns its network rules on.
// One Touch ID covers all of it.
func (e *engine) pluginAdd(req request) response {
	res := response{ID: req.ID}
	id := req.Provider
	fail := func(err error) response {
		res.Error, res.Kind = err.Error(), kindOf(err)
		return res
	}
	if !vault.Providers[id] {
		return fail(fmt.Errorf("unknown plugin %q", id))
	}
	providers, ok := providersOf(req.Vault)
	if !ok {
		return fail(fmt.Errorf("no vault named %q", req.Vault))
	}
	if has(providers, id) {
		return fail(fmt.Errorf("%s is already in this vault", pluginName(id)))
	}
	p, tools := pinFor(id)
	if tools && p.Parent != "" && !has(providers, p.Parent) {
		return fail(fmt.Errorf("add %s first: %s is one of its extras", pluginName(p.Parent), pluginName(id)))
	}
	unlock := e.lockInstall(req.Vault)
	defer unlock()
	var pp *pluginPin
	var v runner.Vault
	var rts []string
	if tools {
		pp = &p
		e.mu.Lock()
		v, ok = e.vms[req.Vault]
		e.mu.Unlock()
		if !ok {
			return fail(errLocked)
		}
		have, err := runtimesIn(v)
		if err != nil {
			return fail(err)
		}
		need, _ := runtimeOrder(p.Runtimes)
		rts = runtimesToInstall(need, have)
	}
	// Git and the Shell together mean git in the shell: it comes along
	// with whichever of the two is added second, under the same touch.
	companion := ""
	if (id == "git" && has(providers, "shell") || id == "shell" && has(providers, "git")) && !has(providers, "shell-git") {
		companion = "shell-git"
		if v == nil {
			e.mu.Lock()
			v, ok = e.vms[req.Vault]
			e.mu.Unlock()
			if !ok {
				return fail(fmt.Errorf("%w: adding %s also puts git in the vault's shell", errLocked, pluginName(id)))
			}
		}
		cp, _ := pinFor(companion)
		have, err := runtimesIn(v)
		if err != nil {
			return fail(err)
		}
		need, _ := runtimeOrder(append(append([]string(nil), p.Runtimes...), cp.Runtimes...))
		rts = runtimesToInstall(need, have)
	}
	rules := runner.RulesFor([]string{id})
	reason := touchReason("add", req.Vault, id, pp, rts, hostsOf(rules))
	if companion != "" {
		reason += ", and git in its shell"
	}
	if err := vault.Verify(req.Vault, reason); err != nil {
		record(e.log, "vault.plugin", req.Vault, err, map[string]string{"event": "add", "plugin": id})
		return fail(err)
	}
	if tools {
		if err := e.installRuntimes(req.Vault, v, rts, id); err != nil {
			e.removeUnusedRuntimes(req.Vault, v, providers) // nothing half-installed stays
			return fail(err)
		}
		t0 := time.Now()
		msg, err := e.installTools(req.Vault, v, id, p)
		e.recordInstall(req.Vault, "install", id, p, t0, msg, err)
		if err != nil {
			e.removeUnusedRuntimes(req.Vault, v, providers)
			return fail(err)
		}
		res.Output = []string{msg}
		if len(rts) > 0 {
			res.Output = append(res.Output, "runtimes installed: "+strings.Join(rts, ", "))
		}
	}
	if companion != "" {
		if !tools {
			if err := e.installRuntimes(req.Vault, v, rts, companion); err != nil {
				e.removeUnusedRuntimes(req.Vault, v, providers)
				return fail(err)
			}
		}
		cp, _ := pinFor(companion)
		t0 := time.Now()
		msg, err := e.installTools(req.Vault, v, companion, cp)
		e.recordInstall(req.Vault, "install", companion, cp, t0, msg, err)
		if err != nil {
			return fail(err)
		}
		res.Output = append(res.Output, msg)
	}
	providers, _ = providersOf(req.Vault)
	if !has(providers, id) {
		providers = append(providers, id)
	}
	if companion != "" && !has(providers, companion) {
		providers = append(providers, companion)
	}
	err := vault.WriteProviders(req.Vault, providers)
	record(e.log, "vault.settings", req.Vault, err, map[string]string{"providers": strings.Join(providers, ","), "rules added": strings.Join(hostsOf(rules), ",")})
	if err != nil {
		return fail(err)
	}
	e.mu.Lock()
	e.reapplyAllow(req.Vault)
	e.syncKube()
	e.mu.Unlock()
	res.OK = true
	return res
}

func (e *engine) recordInstall(name, verb, id string, p pluginPin, t0 time.Time, msg string, err error) {
	var shas []string
	for _, a := range p.Artifacts {
		shas = append(shas, a.fileName()+"="+a.SHA256[:12]+"…")
	}
	d := map[string]string{"event": verb, "plugin": id, "version": p.Version, "download": mb(p.size()) + " on the Mac",
		"files": strings.Join(shas, ", "), "took": time.Since(t0).Round(time.Millisecond).String()}
	if len(shas) > 6 {
		d["files"] = fmt.Sprintf("%d files, each SHA-256 checked", len(shas))
	}
	if msg != "" {
		d["result"] = msg
	}
	record(e.log, "vault.plugin", name, err, d)
}

// pluginUpdate installs the pinned version of a plugin already in the
// vault: an update, or a reinstall when its tools are missing. A failed
// update keeps the version the vault had.
func (e *engine) pluginUpdate(req request) response {
	res := response{ID: req.ID}
	id := req.Provider
	fail := func(err error) response {
		res.Error, res.Kind = err.Error(), kindOf(err)
		return res
	}
	providers, ok := providersOf(req.Vault)
	if !ok || !has(providers, id) {
		return fail(fmt.Errorf("%s isn't in this vault", pluginName(id)))
	}
	p, tools := pinFor(id)
	if !tools {
		return fail(fmt.Errorf("%s has nothing to install", pluginName(id)))
	}
	unlock := e.lockInstall(req.Vault)
	defer unlock()
	e.mu.Lock()
	v, ok := e.vms[req.Vault]
	e.mu.Unlock()
	if !ok {
		return fail(errLocked)
	}
	have, _ := toolsIn(v)
	verb := "install"
	if have[id] != "" {
		verb = "update"
	}
	haveRT, err := runtimesIn(v)
	if err != nil {
		return fail(err)
	}
	need, _ := runtimeOrder(p.Runtimes)
	rts := runtimesToInstall(need, haveRT)
	if err := vault.Verify(req.Vault, touchReason(verb, req.Vault, id, &p, rts, nil)); err != nil {
		record(e.log, "vault.plugin", req.Vault, err, map[string]string{"event": verb, "plugin": id})
		return fail(err)
	}
	if err := e.installRuntimes(req.Vault, v, rts, id); err != nil {
		return fail(err)
	}
	t0 := time.Now()
	msg, err := e.installTools(req.Vault, v, id, p)
	if err != nil && have[id] != "" {
		err = fmt.Errorf("%w (the vault keeps %s %s)", err, pluginName(id), have[id])
	}
	e.recordInstall(req.Vault, verb, id, p, t0, msg, err)
	if err != nil {
		return fail(err)
	}
	res.OK, res.Output = true, []string{msg}
	return res
}

// extrasOf: the installed plugins offered inside id's tab (Shell's git).
func extrasOf(id string, providers []string) []string {
	var out []string
	for _, x := range providers {
		if p, ok := pinFor(x); ok && p.Parent == id {
			out = append(out, x)
		}
	}
	return out
}

// pluginRemove deletes a plugin's tools and its sign-in from the vault, and
// its extras with it, then takes the plugin (and its network rules) away
// and removes the runtimes no plugin left needs. For Kubernetes the vault's
// kubeconfig is deleted only when the app confirmed it (Confirm).
func (e *engine) pluginRemove(req request) response {
	res := response{ID: req.ID}
	id := req.Provider
	fail := func(err error) response {
		res.Error, res.Kind = err.Error(), kindOf(err)
		return res
	}
	providers, ok := providersOf(req.Vault)
	if !ok || !has(providers, id) {
		return fail(fmt.Errorf("%s isn't in this vault", pluginName(id)))
	}
	unlock := e.lockInstall(req.Vault)
	defer unlock()
	ids := append(extrasOf(id, providers), id)
	if id == "git" && has(providers, "shell-git") {
		ids = append([]string{"shell-git"}, ids...) // git leaves the shell with the Git plugin
	}
	anyTools := false
	for _, x := range ids {
		if _, ok := pinFor(x); ok {
			anyTools = true
		}
	}
	e.mu.Lock()
	v, running := e.vms[req.Vault]
	e.mu.Unlock()
	if anyTools && !running {
		return fail(fmt.Errorf("%w: removing %s deletes its tools and sign-in inside the vault", errLocked, pluginName(id)))
	}
	reason := fmt.Sprintf("remove %s from %s", pluginName(id), vault.Label(req.Vault))
	if len(ids) > 1 {
		var names []string
		for _, x := range ids[:len(ids)-1] {
			names = append(names, pluginName(x))
		}
		reason += " (with " + strings.Join(names, ", ") + ")"
	}
	if p, _ := pinFor(id); len(p.State) > 0 && (id != "kube-context" || req.Confirm) {
		reason += " and delete its sign-in there"
	}
	if err := vault.Verify(req.Vault, reason); err != nil {
		record(e.log, "vault.plugin", req.Vault, err, map[string]string{"event": "remove", "plugin": id})
		return fail(err)
	}
	rest := providers
	for _, x := range ids {
		p, tools := pinFor(x)
		d := map[string]string{"event": "remove", "plugin": x}
		if tools {
			state := append([]string{}, p.State...)
			if x == "kube-context" && !req.Confirm {
				state = []string{}
			}
			b, _ := json.Marshal(map[string]any{"plugin": x, "state": state})
			out, err := v.Admin("remove\n" + string(b))
			out = strings.TrimSpace(out)
			if err == nil && !strings.HasPrefix(out, "ok") {
				err = errors.New(strings.TrimPrefix(out, "error "))
			}
			if err != nil {
				record(e.log, "vault.plugin", req.Vault, err, d)
				return fail(err)
			}
			var done struct {
				Tools []string `json:"tools"`
				State []string `json:"state"`
			}
			json.Unmarshal([]byte(strings.TrimPrefix(out, "ok ")), &done)
			d["tools removed"] = strings.Join(done.Tools, ",")
			d["sign-in deleted"] = strings.Join(done.State, ",")
			if d["sign-in deleted"] == "" {
				d["sign-in deleted"] = "none found"
			}
			res.Output = append(res.Output, done.Tools...)
			res.Output = append(res.Output, done.State...)
		}
		record(e.log, "vault.plugin", req.Vault, nil, d)
		e.forgetPlugin(req.Vault, x)
		var left []string
		for _, y := range rest {
			if y != x {
				left = append(left, y)
			}
		}
		rest = left
		err := vault.WriteProviders(req.Vault, rest)
		if err == nil && x == "kube-context" && req.Confirm {
			err = vault.ClearApproved(req.Vault) // its clusters' addresses go with its kubeconfig
		}
		record(e.log, "vault.settings", req.Vault, err, map[string]string{"providers": strings.Join(rest, ","), "rules removed": strings.Join(hostsOf(runner.RulesFor([]string{x})), ",")})
		if err != nil {
			return fail(err)
		}
	}
	if running {
		removed, err := e.removeUnusedRuntimes(req.Vault, v, rest)
		if len(removed) > 0 {
			res.Output = append(res.Output, "runtimes removed: "+strings.Join(removed, ", "))
		}
		if err != nil {
			return fail(err)
		}
	}
	e.mu.Lock()
	if id == "kube-context" {
		delete(e.kctx, req.Vault)
	}
	e.reapplyAllow(req.Vault)
	e.syncKube()
	e.mu.Unlock()
	res.OK = true
	return res
}

func (e *engine) pluginsOp(req request) response {
	res := response{ID: req.ID}
	providers, ok := providersOf(req.Vault)
	if !ok {
		res.Error, res.Kind = fmt.Sprintf("no vault named %q", req.Vault), "error"
		return res
	}
	e.mu.Lock()
	v, running := e.vms[req.Vault]
	e.mu.Unlock()
	if !running {
		res.Error, res.Kind = errLocked.Error(), "locked"
		return res
	}
	st, err := e.pluginStates(req.Vault, v, providers)
	if err != nil {
		res.Error, res.Kind = err.Error(), "error"
		return res
	}
	var missing []string
	for _, s := range st {
		if s.Reinstall {
			missing = append(missing, s.ID)
		}
	}
	sort.Strings(missing)
	e.mu.Lock()
	changed := e.missing[req.Vault] != strings.Join(missing, ",")
	e.missing[req.Vault] = strings.Join(missing, ",")
	e.mu.Unlock()
	if len(missing) > 0 && changed {
		record(e.log, "vault.plugin", req.Vault, nil, map[string]string{"event": "tools missing; reinstall needed", "plugins": strings.Join(missing, ",")})
	}
	res.OK, res.Plugins = true, st
	if rts, err := runtimesIn(v); err == nil {
		names := make([]string, 0, len(rts))
		for n := range rts {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			res.Runtimes = append(res.Runtimes, runtimeState{Name: n, Installed: rts[n].Version, Pinned: runtimePins[n].Version, UsedBy: rts[n].UsedBy})
		}
	}
	return res
}

// cleanDownloads removes leftovers of downloads cut off by a crash.
// Only leftovers older than an hour: another engine may still be using a
// newer one.
func cleanDownloads() {
	es, _ := os.ReadDir(downloadsDir())
	for _, e := range es {
		if i, err := e.Info(); err == nil && time.Since(i.ModTime()) > time.Hour {
			os.RemoveAll(filepath.Join(downloadsDir(), e.Name()))
		}
	}
}
