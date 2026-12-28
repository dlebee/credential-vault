package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dlebee/credential-vault/core/appsock"
	"github.com/dlebee/credential-vault/core/device"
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
// Windows has no such replacing: there it waits for az and ends as az did
// (az_windows.go).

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
	note string // a line for the person before az starts, or ""
}

func runAZ(argv []string, stderr io.Writer) int {
	run, err := planAZ(argv[0], argv[1:], os.Environ())
	if err != nil {
		fmt.Fprintln(stderr, "credential-vault:", err)
		return 1
	}
	if run.note != "" {
		fmt.Fprintln(stderr, "credential-vault:", run.note)
	}
	code, err := execAZ(run, argv[1:])
	if err != nil {
		fmt.Fprintf(stderr, "credential-vault: %s: %v\n", run.path, err)
		return 126
	}
	return code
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
	bicep := env.get(azBicepFromPath)
	if err := azPrepare(root, vault, env, args); err != nil {
		return azRun{}, err
	}
	run := azRun{path: own, env: env.list()}
	if env.get(azBicepFromPath) != bicep && azWantsBicep(args) && !azHasBicep(filepath.SplitList(env.get("PATH"))) {
		run.note = fmt.Sprintf("vault %s: its az has no Bicep, and none is on PATH. Add one with: az bicep install", vault)
	}
	return run, nil
}

var errNoAZ = errors.New("az is not installed on " + device.This + ". Install it with: " + azInstall)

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

// splitAZPath takes every folder that leads back here out of path and
// returns the rest with the first az in it.
func splitAZPath(path, ours, self string) (rest, own string) {
	var keep []string
	for _, dir := range filepath.SplitList(path) {
		if dir != "" && filepath.Clean(dir) == ours {
			continue
		}
		file, back := azIn(dir, self)
		if back {
			continue
		}
		if own == "" {
			own = file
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
			return "", fmt.Errorf("vault %s has no Azure CLI for "+device.This+": add the plugin to it, or update it, and open its tab", want)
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
	return "", fmt.Errorf("Azure CLI is open in vaults %s. Name the one to use: %s", strings.Join(open, " and "), azNaming(open[0]))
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
// and at the vault's proxy. The plugin's files are checked first: az gets
// an address on this computer that the app itself opened, a profile and a
// token cache of the form the plugin writes, and no token.
func azPrepare(root, vault string, env *azEnviron, args []string) error {
	exp := azExports(root, vault)
	addr, err := azProxy(root, vault)
	if err != nil {
		return err
	}
	profile, err := azReadExport(filepath.Join(exp, "azureProfile.json"), azMaxProfile)
	if err != nil {
		return azNotUsable(vault, "azureProfile.json", err)
	}
	if len(profile) == 0 {
		return fmt.Errorf("vault %s is not signed in to Azure. Sign in from its Azure CLI tab", vault)
	}
	if profile, err = azCheckProfile(profile); err != nil {
		return azNotUsable(vault, "azureProfile.json", err)
	}
	cache, err := azReadExport(filepath.Join(exp, "msal_token_cache.json"), azMaxCache)
	if err != nil {
		return azNotUsable(vault, "msal_token_cache.json", err)
	}
	if cache, err = azCheckCache(cache); err != nil {
		return azNotUsable(vault, "msal_token_cache.json", err)
	}
	home := env.get(azHomeEnv)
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
	dir := azFolder(root, home, vault)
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
	azNoFetching(env, args, dir, mine, config)
	return nil
}

// azBicepFromPath is az's setting bicep.use_binary_from_path as a variable.
const azBicepFromPath = "AZURE_BICEP_USE_BINARY_FROM_PATH"

// azNoFetching keeps az from downloading a program and running it without
// being asked: behind the vault every download comes through the vault's
// proxy, under the vault's certificate. What the person asks for by name
// (az bicep install, az extension add) still works.
//
// Environment variables are used because az puts them before its config
// file. A value of the person's own stays when it is at least as careful.
// dir is az's folder for the vault and mine the person's own, or "".
func azNoFetching(env *azEnviron, args []string, dir, mine string, config []byte) {
	// A command of an extension that is not installed: az may ask before it
	// installs one, and never installs one unasked. Without a terminal az's
	// own default is to install without asking.
	const dynamic = "AZURE_EXTENSION_USE_DYNAMIC_INSTALL"
	own := env.get(dynamic)
	if own == "" {
		own = azConfigValue(config, "extension", "use_dynamic_install")
	}
	switch strings.ToLower(own) {
	case "no":
		env.set(dynamic, "no")
	default:
		env.set(dynamic, "yes_prompt")
	}

	// Bicep: az downloads it at the first .bicep file when its folder has
	// none. With this set az uses the bicep on PATH, or says how to install
	// one. It is left alone once the person installed Bicep through az
	// behind the vault, and while they do, because az would then pass its
	// own copy over.
	asked := len(args) > 1 && args[0] == "bicep" && (args[1] == "install" || args[1] == "upgrade")
	if asked || azHasBicep([]string{filepath.Join(dir, "bin")}) {
		return
	}
	own = env.get(azBicepFromPath)
	if own == "" {
		own = azConfigValue(config, "bicep", "use_binary_from_path")
	}
	own = strings.ToLower(own)
	if own == "1" || own == "yes" || own == "true" || own == "on" {
		// The person's az uses the bicep on PATH already, and so does this
		// one: the setting is in the environment or in the config it gets.
		return
	}
	env.set(azBicepFromPath, "true")

	// A Bicep the person installed through their own az is in their az
	// folder, which the vault's az does not look in. Its folder goes on
	// PATH, so az finds that copy and has nothing to download. It goes
	// first where their own az would take that copy, and last where it
	// would take the one on PATH: with the setting left to az on a build
	// server.
	if mine == "" || !azHasBicep([]string{filepath.Join(mine, "bin")}) {
		return
	}
	path := filepath.SplitList(env.get("PATH"))
	_, github := env.lookup("GITHUB_ACTIONS")
	_, pipelines := env.lookup("TF_BUILD")
	if (own == "" || own == "if_found_in_ci") && (github || pipelines) {
		path = append(path, filepath.Join(mine, "bin"))
	} else {
		path = append([]string{filepath.Join(mine, "bin")}, path...)
	}
	env.set("PATH", strings.Join(path, string(filepath.ListSeparator)))
}

// azHasBicep reports whether one of dirs holds a bicep program: a file that
// can run.
func azHasBicep(dirs []string) bool {
	names := []string{"bicep"}
	if runtime.GOOS == "windows" {
		names = []string{"bicep.exe", "bicep.cmd", "bicep.bat"}
	}
	for _, dir := range dirs {
		if !filepath.IsAbs(dir) {
			continue
		}
		for _, name := range names {
			fi, err := os.Stat(filepath.Join(dir, name))
			if err == nil && fi.Mode().IsRegular() && (runtime.GOOS == "windows" || fi.Mode()&0o111 != 0) {
				return true
			}
		}
	}
	return false
}

// azWantsBicep reports whether args is a command that has az run Bicep on a
// file: a deployment, a stack, a template spec or az bicep with a .bicep or
// .bicepparam file.
func azWantsBicep(args []string) bool {
	if len(args) == 0 {
		return false
	}
	switch args[0] {
	case "deployment", "stack", "ts", "bicep":
	default:
		return false
	}
	file := false
	for _, a := range args {
		if a == "-h" || a == "--help" {
			return false
		}
		a = strings.ToLower(a)
		file = file || strings.HasSuffix(a, ".bicep") || strings.HasSuffix(a, ".bicepparam")
	}
	return file
}

// azConfigValue is the value of key in section of an az config file, or "".
func azConfigValue(config []byte, section, key string) string {
	in, value := "", ""
	for _, line := range strings.Split(strings.ReplaceAll(string(config), "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
			in = strings.TrimSpace(t[1 : len(t)-1])
			continue
		}
		if in != section || line == "" || line[0] == ' ' || line[0] == '\t' {
			continue
		}
		if i := strings.IndexAny(t, "=:"); i >= 0 && strings.EqualFold(strings.TrimSpace(t[:i]), key) {
			value = strings.TrimSpace(t[i+1:])
		}
	}
	return value
}

const (
	// azMaxProfile and azMaxCache bound what is read of the plugin's files.
	// A profile grows with the number of subscriptions; the cache holds one
	// account.
	azMaxProfile = 4 << 20
	azMaxCache   = 64 << 10
	// azMaxCacheText bounds every name and value in the cache: an id, a
	// host or a user name fits, a token does not.
	azMaxCacheText = 256
)

// azProxy is the address of vault's proxy for az: http://127.0.0.1 and the
// port the app opened for the plugin's az channel, which the app keeps in a
// file of its own. The plugin's "proxy" file says only that the proxy is
// there, and has to name that same address, alone, to be believed.
func azProxy(root, vault string) (string, error) {
	notHere := fmt.Errorf("vault %s: its address for az is not on "+device.This, vault)
	raw, err := azReadExport(filepath.Join(azExports(root, vault), "proxy"), 64)
	if err != nil {
		return "", notHere
	}
	said, ok := strings.CutPrefix(strings.TrimSuffix(string(raw), "\n"), "http://127.0.0.1:")
	if !ok || !azIsPort(said) {
		return "", notHere
	}
	// As core/channels writes it: the number and a line end.
	own, err := azReadExport(filepath.Join(root, "channels", vault, "azure-cli", "az", "port"), 32)
	if port := strings.TrimSuffix(string(own), "\n"); err != nil || !azIsPort(port) || port != said {
		return "", fmt.Errorf("vault %s: its address for az is not the one Credential Vault opened for it. Lock the vault, unlock it, then run the command again", vault)
	}
	return "http://127.0.0.1:" + said, nil
}

// azIsPort reports whether s is a port number, 1 to 65535, in digits only.
func azIsPort(s string) bool {
	if s == "" || len(s) > 5 || s[0] == '0' {
		return false
	}
	for _, c := range []byte(s) {
		if c < '0' || c > '9' {
			return false
		}
	}
	n, err := strconv.Atoi(s)
	return err == nil && n >= 1 && n <= 65535
}

// azReadExport reads a regular file of at most max bytes.
func azReadExport(path string, max int64) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("it is not a file")
	}
	if fi.Size() > max {
		return nil, errors.New("it is too large")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err == nil && int64(len(b)) > max {
		err = errors.New("it is too large")
	}
	return b, err
}

func azNotUsable(vault, file string, why error) error {
	if errors.Is(why, fs.ErrNotExist) {
		why = errors.New("it is missing")
	}
	return fmt.Errorf("vault %s: az cannot use its %s: %v. Sign in again from its Azure CLI tab, or update its Azure CLI plugin", vault, file, why)
}

// azCheckProfile accepts the azureProfile.json the Azure CLI plugin writes:
// an installation id and the vault account's subscriptions in Azure's public
// cloud, with the fields below and no others. It returns what az gets: the
// same, written again from what was understood.
func azCheckProfile(raw []byte) ([]byte, error) {
	type user struct {
		Name string `json:"name"`
		Type string `json:"type"`
	}
	type subscription struct {
		ID               string            `json:"id"`
		Name             string            `json:"name"`
		State            string            `json:"state"`
		User             user              `json:"user"`
		IsDefault        bool              `json:"isDefault"`
		TenantID         string            `json:"tenantId"`
		TenantDomain     string            `json:"tenantDefaultDomain,omitempty"`
		TenantName       string            `json:"tenantDisplayName,omitempty"`
		EnvironmentName  string            `json:"environmentName"`
		HomeTenantID     string            `json:"homeTenantId"`
		ManagedByTenants []json.RawMessage `json:"managedByTenants"`
	}
	var profile struct {
		InstallationID string         `json:"installationId"`
		Subscriptions  []subscription `json:"subscriptions"`
	}
	if err := azStrictJSON(raw, &profile); err != nil {
		return nil, err
	}
	if profile.InstallationID == "" || len(profile.Subscriptions) == 0 {
		return nil, errors.New("it names no subscription")
	}
	for i, s := range profile.Subscriptions {
		if s.ID == "" || s.User.Name == "" || s.User.Type != "user" || s.EnvironmentName != "AzureCloud" {
			return nil, errors.New("a subscription in it is not a person's in Azure's public cloud")
		}
		if s.ManagedByTenants == nil {
			profile.Subscriptions[i].ManagedByTenants = []json.RawMessage{}
		}
	}
	return json.Marshal(profile)
}

// azPlaceholder is the form of what the plugin writes where az keeps its
// refresh token. Azure would refuse it; the vault's proxy knows its own.
var azPlaceholder = regexp.MustCompile(`^cv-placeholder-[A-Za-z0-9_-]{43}$`)

// azCheckCache accepts the token cache the Azure CLI plugin writes: accounts,
// refresh tokens and app metadata, in short text values, where every secret
// is a placeholder. Access tokens, id tokens and anything else are refused,
// so a real token never gets into az's folder this way. It returns what az
// gets: the same, written again from what was understood.
func azCheckCache(raw []byte) ([]byte, error) {
	var cache map[string]map[string]map[string]string
	if err := azStrictJSON(raw, &cache); err != nil {
		return nil, err
	}
	if len(cache["RefreshToken"]) == 0 || len(cache["Account"]) == 0 {
		return nil, errors.New("it holds no account")
	}
	notPlaceholder := errors.New("it holds something that is not this vault's placeholder where a token goes")
	short := func(s string) bool {
		if len(s) > azMaxCacheText || !utf8.ValidString(s) {
			return false
		}
		for _, r := range s {
			if r < 0x20 || r == 0x7f {
				return false
			}
		}
		return true
	}
	for section, entries := range cache {
		if section != "Account" && section != "RefreshToken" && section != "AppMetadata" {
			return nil, fmt.Errorf("it has a part az is not given (%s)", strconv.Quote(section))
		}
		for name, entry := range entries {
			if !short(name) {
				return nil, errors.New("a name in it is not plain, short text")
			}
			for k, v := range entry {
				if !short(k) || !short(v) {
					return nil, errors.New("a value in it is not plain, short text")
				}
				// A secret, however it is spelled, only where az keeps a
				// refresh token, and only a placeholder.
				if strings.EqualFold(k, "secret") && (k != "secret" || section != "RefreshToken" || !azPlaceholder.MatchString(v)) {
					return nil, notPlaceholder
				}
			}
			if _, has := entry["secret"]; section == "RefreshToken" && (!has || entry["credential_type"] != "RefreshToken") {
				return nil, notPlaceholder
			}
		}
	}
	return json.Marshal(cache)
}

// azStrictJSON decodes raw, one JSON value with known fields only, into v.
func azStrictJSON(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return errors.New("it is not what the plugin writes")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("it is not what the plugin writes")
	}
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
		err = azReplace(f.Name(), path)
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
	const coreOurs = "collect_telemetry = false\nencrypt_token_cache = false\n" + azCoreMore
	drop := map[string]bool{"collect_telemetry": true, "encrypt_token_cache": true, "enable_broker_on_windows": true}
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
	v, _ := e.lookup(k)
	return v
}

// lookup is get, and whether k is set at all.
func (e *azEnviron) lookup(k string) (string, bool) {
	for _, s := range e.kv {
		if name, v, ok := strings.Cut(s, "="); ok && sameEnv(name, k) {
			return v, true
		}
	}
	return "", false
}

func (e *azEnviron) unset(k string) {
	out := e.kv[:0]
	for _, s := range e.kv {
		if name, _, _ := strings.Cut(s, "="); !sameEnv(name, k) {
			out = append(out, s)
		}
	}
	e.kv = out
}

func (e *azEnviron) set(k, v string) {
	e.unset(k)
	e.kv = append(e.kv, k+"="+v)
}
