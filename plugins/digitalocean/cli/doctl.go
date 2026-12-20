package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode"
)

const (
	errRejectedToken = "DigitalOcean rejected the token"
	errAuthFailed    = "doctl auth failed"
)

// Status is the daemon snapshot plugin.wasm draws. It never includes a token.
type Status struct {
	SignedIn     bool      `json:"signedIn"`
	SigningIn    bool      `json:"signingIn,omitempty"`
	Email        string    `json:"email,omitempty"`
	Team         string    `json:"team,omitempty"`
	Clusters     []Cluster `json:"clusters"`
	DoctlVersion string    `json:"doctlVersion,omitempty"`
	DoctlState   string    `json:"doctlState"`
	Error        string    `json:"error,omitempty"`
	SignInError  string    `json:"signInError,omitempty"`
}

// Cluster is one DOKS cluster.
type Cluster struct {
	Name    string `json:"name"`
	Region  string `json:"region"`
	Version string `json:"version"`
	Added   bool   `json:"added"`
}

// home is the vault's one home: doctl keeps its login in its usual
// ~/.config/doctl there, shared by the shell and Kubernetes.
func (cfg *config) home() string {
	if h := strings.TrimSpace(os.Getenv("HOME")); h != "" && filepath.IsAbs(h) {
		return h
	}
	if cfg.DataDir != "" {
		return cfg.DataDir
	}
	return os.TempDir()
}

func (cfg *config) toolEnv() []string {
	env := os.Environ()
	home := cfg.home()
	env = setEnv(env, "HOME", home)
	env = setEnv(env, "XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	return env
}

func setEnv(env []string, key, value string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env)+1)
	found := false
	for _, e := range env {
		if strings.HasPrefix(e, prefix) {
			if !found {
				out = append(out, prefix+value)
				found = true
			}
			continue
		}
		out = append(out, e)
	}
	if !found {
		out = append(out, prefix+value)
	}
	return out
}

func (cfg *config) runDoctl(ctx context.Context, stdin []byte, args ...string) (Result, error) {
	if cfg.Runner == nil {
		cfg.Runner = execRunner{}
	}
	bin := cfg.Doctl
	if bin == "" {
		bin = lookDoctl(os.Getenv)
	}
	return cfg.Runner.Run(ctx, bin, args, cfg.toolEnv(), stdin)
}

func (cfg *config) snapshot(ctx context.Context) Status {
	st := Status{Clusters: []Cluster{}, DoctlState: "missing"}
	cfg.mu.Lock()
	st.SigningIn = cfg.signingIn
	st.SignInError = cfg.signInError
	cfg.mu.Unlock()

	ver, err := cfg.doctlVersion(ctx)
	if err != nil {
		st.Error = "doctl is not available"
		return st
	}
	st.DoctlVersion = ver
	st.DoctlState = "installed"

	account, signedIn, err := cfg.account(ctx)
	if err != nil {
		st.Error = err.Error()
		return st
	}
	if !signedIn {
		return st
	}
	st.SignedIn = true
	st.SignInError = ""
	st.Email = account.Email
	st.Team = account.Team
	clusters, err := cfg.clusters(ctx)
	if err != nil {
		st.Error = err.Error()
		return st
	}
	added := cfg.kubeClusters()
	for i := range clusters {
		if added[clusters[i].Name] {
			clusters[i].Added = true
		}
	}
	st.Clusters = clusters
	return st
}

func (cfg *config) doctlVersion(ctx context.Context) (string, error) {
	res, err := cfg.runDoctl(ctx, nil, "version")
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		return "", fmt.Errorf("doctl version failed")
	}
	text := string(res.Stdout) + "\n" + string(res.Stderr)
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "doctl version") {
			fields := strings.Fields(line)
			if len(fields) >= 3 {
				return strings.TrimPrefix(fields[2], "v"), nil
			}
		}
	}
	fields := strings.Fields(text)
	if len(fields) == 0 {
		return "", fmt.Errorf("doctl version: empty output")
	}
	return fields[len(fields)-1], nil
}

type accountInfo struct {
	Email string
	Team  string
}

func (cfg *config) account(ctx context.Context) (accountInfo, bool, error) {
	res, err := cfg.runDoctl(ctx, nil, "account", "get", "-o", "json")
	if err != nil {
		return accountInfo{}, false, err
	}
	if res.ExitCode != 0 {
		if notSignedIn(res) {
			return accountInfo{}, false, nil
		}
		return accountInfo{}, false, fmt.Errorf("doctl account get failed")
	}
	info, err := parseAccount(res.Stdout)
	if err != nil {
		return accountInfo{}, false, fmt.Errorf("doctl account get: %w", err)
	}
	if info.Email == "" {
		return accountInfo{}, false, nil
	}
	return info, true, nil
}

func parseAccount(raw []byte) (accountInfo, error) {
	raw = bytesTrimSpace(raw)
	if len(raw) == 0 {
		return accountInfo{}, fmt.Errorf("empty account output")
	}
	var list []map[string]any
	if raw[0] == '[' {
		if err := json.Unmarshal(raw, &list); err != nil {
			return accountInfo{}, err
		}
		if len(list) == 0 {
			return accountInfo{}, nil
		}
		return accountFromMap(list[0]), nil
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return accountInfo{}, err
	}
	if inner, ok := obj["account"].(map[string]any); ok {
		return accountFromMap(inner), nil
	}
	return accountFromMap(obj), nil
}

func accountFromMap(m map[string]any) accountInfo {
	info := accountInfo{Email: stringField(m, "email")}
	if team, ok := m["team"].(map[string]any); ok {
		info.Team = stringField(team, "name")
	}
	if info.Team == "" {
		info.Team = stringField(m, "team")
	}
	return info
}

func stringField(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return s
}

func (cfg *config) clusters(ctx context.Context) ([]Cluster, error) {
	res, err := cfg.runDoctl(ctx, nil, "kubernetes", "cluster", "list", "-o", "json")
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		if notSignedIn(res) {
			return []Cluster{}, nil
		}
		return nil, fmt.Errorf("doctl kubernetes cluster list failed")
	}
	return parseClusters(res.Stdout)
}

func parseClusters(raw []byte) ([]Cluster, error) {
	raw = bytesTrimSpace(raw)
	if len(raw) == 0 {
		return []Cluster{}, nil
	}
	var list []map[string]any
	if err := json.Unmarshal(raw, &list); err != nil {
		var wrap struct {
			KubernetesClusters []map[string]any `json:"kubernetes_clusters"`
		}
		if err2 := json.Unmarshal(raw, &wrap); err2 != nil {
			return nil, err
		}
		list = wrap.KubernetesClusters
	}
	out := make([]Cluster, 0, len(list))
	for _, m := range list {
		c := Cluster{
			Name:    stringField(m, "name"),
			Region:  stringField(m, "region"),
			Version: stringField(m, "version"),
		}
		if c.Region == "" {
			if region, ok := m["region"].(map[string]any); ok {
				c.Region = stringField(region, "slug")
			}
		}
		if c.Name == "" {
			continue
		}
		out = append(out, c)
	}
	return out, nil
}

// kubeClusters reads cluster names from the Kubernetes plugin store in
// this vault. It does not run kubectl against this daemon's HOME.
func (cfg *config) kubeClusters() map[string]bool {
	added := map[string]bool{}
	for _, dir := range cfg.kubeStateDirs() {
		readKubeClusters(filepath.Join(dir, "clusters.json"), added)
	}
	return added
}

func (cfg *config) kubeStateDirs() []string {
	var dirs []string
	if cfg.DataDir != "" {
		root := filepath.Dir(filepath.Dir(cfg.DataDir))
		if root != "" && root != "." && root != string(filepath.Separator) {
			dirs = append(dirs, filepath.Join(root, "kubernetes", "kubed"))
		}
	}
	dirs = append(dirs, "/root/.cv/plugins/kubernetes")
	return dirs
}

func readKubeClusters(path string, added map[string]bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var doc struct {
		Clusters []struct {
			Name string `json:"name"`
		} `json:"clusters"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return
	}
	for _, c := range doc.Clusters {
		name := strings.TrimSpace(c.Name)
		if name == "" {
			continue
		}
		added[name] = true
		if strings.HasPrefix(name, "do-") {
			added[strings.TrimPrefix(name, "do-")] = true
			if i := strings.LastIndex(name, "-"); i > 3 {
				added[name[3:i]] = true
			}
		}
	}
}

func notSignedIn(res Result) bool {
	text := strings.ToLower(string(res.Stdout) + " " + string(res.Stderr))
	for _, m := range []string{"access token", "auth init", "unable to authenticate", "not authenticated", "no token"} {
		if strings.Contains(text, m) {
			return true
		}
	}
	return false
}

func (cfg *config) configPath() string {
	return filepath.Join(cfg.home(), ".config", "doctl", "config.yaml")
}

func (cfg *config) authInit(ctx context.Context, token []byte) error {
	token = bytesTrimSpace(token)
	if len(token) == 0 {
		return fmt.Errorf("%s", errAuthFailed)
	}
	if err := validToken(token); err != nil {
		zero(token)
		return fmt.Errorf("%s", errAuthFailed)
	}
	if err := cfg.writeDoctlConfig(token); err != nil {
		zero(token)
		_ = cfg.removeDoctlConfig()
		return fmt.Errorf("%s", errAuthFailed)
	}
	zero(token)
	_, signedIn, err := cfg.account(ctx)
	if err != nil || !signedIn {
		_ = cfg.removeDoctlConfig()
		return fmt.Errorf("%s", errRejectedToken)
	}
	return nil
}

func validToken(token []byte) error {
	for _, b := range token {
		if b == 0 || b == '\n' || b == '\r' {
			return fmt.Errorf("invalid token")
		}
		if b > unicode.MaxASCII {
			continue
		}
	}
	return nil
}

func (cfg *config) writeDoctlConfig(token []byte) error {
	dir := filepath.Dir(cfg.configPath())
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	body := []byte("access-token: " + yamlToken(token) + "\n")
	path := cfg.configPath()
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, body, 0o600); err != nil {
		zero(body)
		return err
	}
	zero(body)
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Chmod(path, 0o600)
}

func yamlToken(token []byte) string {
	s := string(token)
	needQuote := false
	for _, r := range s {
		if r == ':' || r == '#' || r == '"' || r == '\'' || r == ' ' || r == '\t' || r == '{' || r == '}' || r == '[' || r == ']' || r == ',' || r == '&' || r == '*' || r == '!' || r == '|' || r == '>' || r == '%' || r == '@' || r == '`' {
			needQuote = true
			break
		}
	}
	if !needQuote {
		return s
	}
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		if r == '\\' || r == '"' {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	b.WriteByte('"')
	return b.String()
}

func (cfg *config) removeDoctlConfig() error {
	err := os.Remove(cfg.configPath())
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	_ = os.Remove(cfg.configPath() + ".tmp")
	return nil
}

func (cfg *config) signOut(ctx context.Context) error {
	_, _ = cfg.runDoctl(ctx, nil, "auth", "remove", "--context", "default")
	return cfg.removeDoctlConfig()
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
