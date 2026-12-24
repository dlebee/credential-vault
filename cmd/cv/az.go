package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/dlebee/credential-vault/core/appsock"
)

// az mode. The app links <root>/bin/az to this binary and puts <root>/bin
// first on PATH when the person switches on "Use this sign-in for az in
// Terminal". Every az on the Mac then starts here:
//
//   - One open vault with Azure CLI: the person's own az program runs with a
//     folder of the vault's (placeholders, never a token) and the vault's
//     proxy, which adds the token inside the vault.
//   - None: the person's az runs as if this were not here.
//   - Two or more: nothing runs until CV_VAULT names one.
//
// This process is replaced by az, so output, signals and exit codes are az's.

const (
	azVaultEnv = "CV_VAULT"
	// azAnswerWait bounds the question to the app, so a stuck app cannot
	// hold up az.
	azAnswerWait = 2 * time.Second
)

// azRun is what to execute.
type azRun struct {
	path string
	env  []string
}

func isAZ(argv0 string) bool { return filepath.Base(argv0) == "az" }

func runAZ(argv []string, stderr io.Writer) int {
	run, err := planAZ(argv[0], argv[1:], os.Environ())
	if err != nil {
		fmt.Fprintln(stderr, "credential-vault:", err)
		return 1
	}
	err = syscall.Exec(run.path, append([]string{run.path}, argv[1:]...), run.env)
	fmt.Fprintf(stderr, "credential-vault: %s: %v\n", run.path, err)
	return 126
}

// planAZ decides which az runs, with what environment.
func planAZ(argv0 string, args, environ []string) (azRun, error) {
	env := azEnv(environ)
	self, root, err := azPlace(argv0, env.get("PATH"))
	if err != nil {
		return azRun{}, err
	}
	// Our folder leaves PATH, so neither az nor anything it starts can come
	// back here.
	path, own := splitAZPath(env.get("PATH"), filepath.Join(root, "bin"), self)
	env.set("PATH", path)

	want := env.get(azVaultEnv)
	if want == "" && env.get("AZURE_CONFIG_DIR") != "" {
		// The person (or a parent az) already chose an az folder.
		return azOwn(own, env)
	}
	vault, err := pickAZVault(root, want)
	if err != nil {
		return azRun{}, err
	}
	if vault == "" {
		return azOwn(own, env)
	}
	if own == "" {
		return azRun{}, errNoAZ
	}
	if verb := azSignInVerb(args); verb != "" {
		return azRun{}, fmt.Errorf("az %s: vault %s keeps this sign-in. Change it from its Azure CLI tab. For your own az login, lock the vault first", verb, vault)
	}
	if err := azPrepare(root, vault, env); err != nil {
		return azRun{}, err
	}
	return azRun{path: own, env: env.list()}, nil
}

var errNoAZ = errors.New("az is not installed on this Mac. Install it with: brew install azure-cli")

func azOwn(own string, env *azEnviron) (azRun, error) {
	if own == "" {
		return azRun{}, errNoAZ
	}
	return azRun{path: own, env: env.list()}, nil
}

// azSignInVerb names a command that would change the sign-in az uses.
func azSignInVerb(args []string) string {
	for _, a := range args {
		if a == "-h" || a == "--help" {
			return ""
		}
	}
	switch {
	case len(args) > 0 && (args[0] == "login" || args[0] == "logout"):
		return args[0]
	case len(args) > 1 && args[0] == "account" && args[1] == "clear":
		return "account clear"
	}
	return ""
}

// azPlace finds the link this process was started through: the app's data
// folder is the one that holds it.
func azPlace(argv0, path string) (self, root string, err error) {
	exe, err := os.Executable()
	if err != nil {
		return "", "", err
	}
	if self, err = filepath.EvalSymlinks(exe); err != nil {
		return "", "", err
	}
	links := []string{argv0}
	if !strings.Contains(argv0, "/") {
		links = nil
		for _, dir := range filepath.SplitList(path) {
			links = append(links, filepath.Join(dir, "az"))
		}
	}
	for _, l := range links {
		if real, err := filepath.EvalSymlinks(l); err != nil || real != self || filepath.Base(filepath.Dir(l)) != "bin" {
			continue
		}
		if abs, err := filepath.Abs(l); err == nil {
			return self, filepath.Dir(filepath.Dir(abs)), nil
		}
	}
	root, err = rootDir()
	return self, root, err
}

// splitAZPath takes every folder that leads back here out of path and
// returns the rest with the first az in it.
func splitAZPath(path, ours, self string) (rest, own string) {
	var keep []string
	for _, dir := range filepath.SplitList(path) {
		if dir != "" && filepath.Clean(dir) == ours {
			continue
		}
		file := filepath.Join(dir, "az")
		if real, err := filepath.EvalSymlinks(file); err == nil {
			if real == self {
				continue
			}
			if fi, err := os.Stat(real); own == "" && filepath.IsAbs(file) && err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0 {
				own = file
			}
		}
		keep = append(keep, dir)
	}
	return strings.Join(keep, string(filepath.ListSeparator)), own
}

func azExports(root, vault string) string {
	return filepath.Join(root, "exports", "azure-cli", "az", vault)
}

// pickAZVault returns the vault az goes through, or "" for the person's own
// az. want is CV_VAULT.
func pickAZVault(root, want string) (string, error) {
	served := map[string]bool{}
	dirs, _ := os.ReadDir(filepath.Join(root, "exports", "azure-cli", "az"))
	for _, d := range dirs {
		if fi, err := os.Stat(filepath.Join(azExports(root, d.Name()), "proxy")); err == nil && fi.Size() > 0 {
			served[d.Name()] = true
		}
	}
	if want == "" && len(served) == 0 {
		return "", nil // no vault was ever set up for this: do not even ask
	}
	state, err := azVaultStates(root)
	if err != nil {
		if want != "" {
			return "", fmt.Errorf("%s=%s: Credential Vault did not answer. Open it, then try again", azVaultEnv, want)
		}
		return "", nil // no app, so no open vault
	}
	if want != "" {
		s, known := state[want]
		switch {
		case !known:
			return "", fmt.Errorf("%s=%s: there is no such vault", azVaultEnv, want)
		case !served[want]:
			return "", fmt.Errorf("vault %s has no Azure CLI for this Mac: add the plugin to it, or update it, and open its tab", want)
		case s != "open":
			return "", fmt.Errorf("vault %s is locked. Unlock it, then run the command again", want)
		}
		return want, nil
	}
	var open []string
	for v := range served {
		if state[v] == "open" {
			open = append(open, v)
		}
	}
	sort.Strings(open)
	switch len(open) {
	case 0:
		return "", nil
	case 1:
		return open[0], nil
	}
	return "", fmt.Errorf("Azure CLI is open in vaults %s. Name the one to use: %s=%s az …", strings.Join(open, " and "), azVaultEnv, open[0])
}

func azVaultStates(root string) (map[string]string, error) {
	c, err := appsock.Dial(filepath.Join(root, "run", "app.sock"))
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), azAnswerWait)
	defer cancel()
	st, err := c.Status(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, v := range st.Vaults {
		out[v.Name] = v.State
	}
	return out, nil
}

// azPrepare brings the vault's az folder up to date and points env at it
// and at the vault's proxy.
func azPrepare(root, vault string, env *azEnviron) error {
	exp := azExports(root, vault)
	proxy, err := os.ReadFile(filepath.Join(exp, "proxy"))
	if err != nil {
		return err
	}
	addr := strings.TrimSpace(string(proxy))
	if !strings.HasPrefix(addr, "http://127.0.0.1:") {
		return fmt.Errorf("vault %s: its address for az is not on this Mac", vault)
	}
	profile, err := os.ReadFile(filepath.Join(exp, "azureProfile.json"))
	if err != nil {
		return err
	}
	if len(profile) == 0 {
		return fmt.Errorf("vault %s is not signed in to Azure. Sign in from its Azure CLI tab", vault)
	}
	cache, err := os.ReadFile(filepath.Join(exp, "msal_token_cache.json"))
	if err != nil {
		return err
	}
	home := env.get("HOME")
	mine := env.get("AZURE_CONFIG_DIR")
	if mine == "" && home != "" {
		mine = filepath.Join(home, ".azure")
	}
	var config []byte
	if mine != "" {
		config, _ = os.ReadFile(filepath.Join(mine, "config")) // read only, and fine without
	}

	// az writes in its folder (its command index, the default subscription
	// picked with az account set), so it gets one of its own.
	dir := filepath.Join(root, "az-mac", vault)
	if err := os.MkdirAll(filepath.Join(dir, ".from"), 0o700); err != nil {
		return err
	}
	for name, body := range map[string][]byte{
		"azureProfile.json":     profile,
		"msal_token_cache.json": cache,
		"config":                azConfig(config),
	} {
		if err := azSeed(dir, name, body); err != nil {
			return err
		}
	}

	ca := filepath.Join(exp, "ca.pem")
	env.set("AZURE_CONFIG_DIR", dir)
	if env.get("AZURE_EXTENSION_DIR") == "" && mine != "" {
		env.set("AZURE_EXTENSION_DIR", filepath.Join(mine, "cliextensions"))
	}
	for _, k := range []string{"HTTPS_PROXY", "https_proxy"} {
		env.set(k, addr)
	}
	for _, k := range []string{"NO_PROXY", "no_proxy", "ALL_PROXY", "all_proxy"} {
		env.unset(k)
	}
	env.set("REQUESTS_CA_BUNDLE", ca)
	env.set("SSL_CERT_FILE", ca)
	return nil
}

// azSeed writes body to name only when it differs from what was last
// written there, so what az changed since stays.
func azSeed(dir, name string, body []byte) error {
	path, from := filepath.Join(dir, name), filepath.Join(dir, ".from", name)
	last, err := os.ReadFile(from)
	if err == nil && bytes.Equal(last, body) {
		if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	if err := azWrite(path, body); err != nil {
		return err
	}
	return azWrite(from, body)
}

// azWrite replaces path in one step: several az may start at once.
func azWrite(path string, body []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*") // 0600
	if err != nil {
		return err
	}
	_, err = f.Write(body)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		_ = os.Remove(f.Name())
	}
	return err
}

// azConfig is the person's az config (defaults, output format, extension
// settings) without what cannot hold behind the vault: another cloud, an
// encrypted token cache, telemetry and self-upgrade.
func azConfig(mine []byte) []byte {
	var out strings.Builder
	section, core := "", false
	const coreOurs = "collect_telemetry = false\nencrypt_token_cache = false\n"
	drop := map[string]bool{"collect_telemetry": true, "encrypt_token_cache": true}
	skipping := false // the continuation lines of a dropped key
	for _, line := range strings.Split(strings.ReplaceAll(string(mine), "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
			section, skipping = strings.TrimSpace(t[1:len(t)-1]), false
			if section == "cloud" || section == "auto-upgrade" {
				continue
			}
			out.WriteString(line + "\n")
			if section == "core" && !core {
				core = true
				out.WriteString(coreOurs)
			}
			continue
		}
		if section == "cloud" || section == "auto-upgrade" || t == "" {
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			if !skipping {
				out.WriteString(line + "\n")
			}
			continue
		}
		key := t
		if i := strings.IndexAny(t, "=:"); i >= 0 {
			key = strings.TrimSpace(t[:i])
		}
		if skipping = section == "core" && drop[strings.ToLower(key)]; !skipping {
			out.WriteString(line + "\n")
		}
	}
	if !core {
		out.WriteString("[core]\n" + coreOurs)
	}
	out.WriteString("[auto-upgrade]\nenable = no\n")
	return []byte(out.String())
}

// azEnviron is an environment that keeps its order.
type azEnviron struct{ kv []string }

func azEnv(environ []string) *azEnviron { return &azEnviron{kv: append([]string(nil), environ...)} }

func (e *azEnviron) list() []string { return e.kv }

func (e *azEnviron) get(k string) string {
	for _, s := range e.kv {
		if v, ok := strings.CutPrefix(s, k+"="); ok {
			return v
		}
	}
	return ""
}

func (e *azEnviron) unset(k string) {
	out := e.kv[:0]
	for _, s := range e.kv {
		if !strings.HasPrefix(s, k+"=") {
			out = append(out, s)
		}
	}
	e.kv = out
}

func (e *azEnviron) set(k, v string) {
	e.unset(k)
	e.kv = append(e.kv, k+"="+v)
}
