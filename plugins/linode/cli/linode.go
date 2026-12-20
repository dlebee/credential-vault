package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode"
)

const (
	configRel  = ".config/linode-cli"
	configUser = "default"
	maxToken   = 64 << 10
)

// Cluster is one LKE cluster shown on the tab.
type Cluster struct {
	ID      string `json:"id"`
	Label   string `json:"label"`
	Region  string `json:"region"`
	Version string `json:"version"`
	Status  string `json:"status"`
}

// Status is the daemon's view of the Linode sign-in. It never includes a token.
type Status struct {
	SignedIn    bool      `json:"signedIn"`
	Email       string    `json:"email,omitempty"`
	Clusters    []Cluster `json:"clusters"`
	ToolVersion string    `json:"toolVersion,omitempty"`
	ToolState   string    `json:"toolState"`
	Error       string    `json:"error,omitempty"`
	// ClustersNote says why Clusters is empty when the token signs in but
	// may not read Kubernetes clusters.
	ClustersNote string `json:"clustersNote,omitempty"`
}

// noLKEAccess is what the user sees when the token lacks Kubernetes access.
const noLKEAccess = "This token has no Kubernetes access."

// lkeAllowed reports whether the token may read LKE clusters, from the
// X-OAuth-Scopes header linode-cli prints with --debug. known is false when
// the header can't be read; the caller then just tries. The debug output
// is parsed here and dropped: it never reaches a log, an error or a reply.
func (cfg *config) lkeAllowed(ctx context.Context) (allowed, known bool) {
	res, err := cfg.Runner.Run(ctx, RunRequest{
		Args: []string{"profile", "view", "--debug", "--json"},
		Env:  cliEnv(cfg.StateDir, cfg.Getenv),
	})
	if err != nil || res.ExitCode != 0 {
		return false, false
	}
	scopes, ok := oauthScopes(res.Stderr)
	if !ok {
		scopes, ok = oauthScopes(res.Stdout)
	}
	if !ok {
		return false, false
	}
	return scopesAllowLKE(scopes), true
}

// oauthScopes finds the X-OAuth-Scopes response header in debug output,
// such as "< X-OAuth-Scopes: account:read_write linodes:read_write".
func oauthScopes(out []byte) (string, bool) {
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(line), "<"))
		name, val, ok := strings.Cut(line, ":")
		if ok && strings.EqualFold(strings.TrimSpace(name), "X-OAuth-Scopes") {
			return strings.TrimSpace(val), true
		}
	}
	return "", false
}

// scopesAllowLKE reports whether a scope list grants LKE: "*" (all) or any
// lke:read_only / lke:read_write.
func scopesAllowLKE(scopes string) bool {
	for _, s := range strings.FieldsFunc(scopes, func(r rune) bool { return r == ' ' || r == ',' }) {
		if s == "*" || strings.HasPrefix(strings.ToLower(s), "lke:") {
			return true
		}
	}
	return false
}

// isNoLKEAccess reports whether an LKE call failed because the token, which
// signed in, has no Kubernetes scope. api.linode.com answers 401 "not
// authorized to use this endpoint" (or 403) for a token without lke.
func isNoLKEAccess(msg string) bool {
	low := strings.ToLower(msg)
	for _, m := range []string{"not authorized to use this endpoint", "401", "403", "unauthorized", "forbidden"} {
		if strings.Contains(low, m) {
			return true
		}
	}
	return false
}

func configPath(stateDir string) string {
	return filepath.Join(stateDir, configRel)
}

func writeConfig(stateDir string, token []byte) error {
	if err := os.MkdirAll(filepath.Join(stateDir, ".config"), 0o700); err != nil {
		return fmt.Errorf("config dir: %w", err)
	}
	var b strings.Builder
	b.WriteString("[DEFAULT]\n")
	b.WriteString("default-user = ")
	b.WriteString(configUser)
	b.WriteString("\n\n[")
	b.WriteString(configUser)
	b.WriteString("]\n")
	b.WriteString("token = ")
	b.Write(token)
	b.WriteString("\n")
	path := configPath(stateDir)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(b.String()), 0o600); err != nil {
		return fmt.Errorf("write config: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("rename config: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("chmod config: %w", err)
	}
	return nil
}

func removeConfig(stateDir string) error {
	err := os.Remove(configPath(stateDir))
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove config: %w", err)
	}
	return nil
}

func hasConfig(stateDir string) bool {
	_, err := os.Stat(configPath(stateDir))
	return err == nil
}

func validToken(token []byte) error {
	if len(token) == 0 {
		return errors.New("token is empty")
	}
	if len(token) > maxToken {
		return fmt.Errorf("token is longer than %d bytes", maxToken)
	}
	for _, r := range string(token) {
		if r == '\n' || r == '\r' || unicode.IsControl(r) {
			return errors.New("token contains a control character")
		}
	}
	return nil
}

func (cfg *config) collectStatus(ctx context.Context) Status {
	st := Status{Clusters: []Cluster{}, ToolState: "missing"}
	ver, err := cfg.toolVersion(ctx)
	if err != nil {
		st.Error = err.Error()
		return st
	}
	st.ToolVersion = ver
	st.ToolState = "installed"
	if !hasConfig(cfg.StateDir) {
		return st
	}
	email, err := cfg.accountEmail(ctx)
	if err != nil {
		st.Error = err.Error()
		if isAuthError(err.Error()) {
			st.SignedIn = false
			return st
		}
		st.SignedIn = true
		return st
	}
	st.SignedIn = true
	st.Email = email
	if allowed, known := cfg.lkeAllowed(ctx); known && !allowed {
		st.ClustersNote = noLKEAccess
		return st
	}
	clusters, err := cfg.listClusters(ctx)
	if err != nil {
		if isNoLKEAccess(err.Error()) {
			st.ClustersNote = noLKEAccess
			return st
		}
		st.Error = err.Error()
		return st
	}
	st.Clusters = clusters
	return st
}

func (cfg *config) toolVersion(ctx context.Context) (string, error) {
	res, err := cfg.Runner.Run(ctx, RunRequest{
		Args: []string{"--version"},
		Env:  cliEnv(cfg.StateDir, cfg.Getenv),
	})
	if err != nil {
		return "", fmt.Errorf("linode-cli: %w", err)
	}
	out := strings.TrimSpace(string(res.Stdout) + " " + string(res.Stderr))
	if res.ExitCode != 0 {
		return "", fmt.Errorf("linode-cli --version: exit %d", res.ExitCode)
	}
	ver := parseVersion(out)
	if ver == "" {
		return "", errors.New("linode-cli --version: no version")
	}
	return ver, nil
}

func parseVersion(out string) string {
	fields := strings.Fields(out)
	for i := len(fields) - 1; i >= 0; i-- {
		f := strings.TrimPrefix(fields[i], "v")
		if f != "" && f[0] >= '0' && f[0] <= '9' {
			return f
		}
	}
	return ""
}

func (cfg *config) accountEmail(ctx context.Context) (string, error) {
	res, err := cfg.Runner.Run(ctx, RunRequest{
		Args: []string{"account", "view", "--json"},
		Env:  cliEnv(cfg.StateDir, cfg.Getenv),
	})
	if err != nil {
		return "", fmt.Errorf("account view: %w", err)
	}
	if res.ExitCode != 0 {
		return "", fmt.Errorf("account view: %s", cliFail(res))
	}
	email, err := parseAccount(res.Stdout)
	if err != nil {
		return "", fmt.Errorf("account view: %w", err)
	}
	return email, nil
}

func (cfg *config) listClusters(ctx context.Context) ([]Cluster, error) {
	res, err := cfg.Runner.Run(ctx, RunRequest{
		Args: []string{"lke", "clusters-list", "--json"},
		Env:  cliEnv(cfg.StateDir, cfg.Getenv),
	})
	if err != nil {
		return nil, fmt.Errorf("clusters-list: %w", err)
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("clusters-list: %s", cliFail(res))
	}
	clusters, err := parseClusters(res.Stdout)
	if err != nil {
		return nil, fmt.Errorf("clusters-list: %w", err)
	}
	return clusters, nil
}

func (cfg *config) applyToken(ctx context.Context, token []byte) error {
	if err := validToken(token); err != nil {
		return err
	}
	// Prefer the tool's own configure path: token on stdin, never argv.
	res, err := cfg.Runner.Run(ctx, RunRequest{
		Args:  []string{"configure", "--token"},
		Env:   cliEnv(cfg.StateDir, cfg.Getenv),
		Stdin: append(append([]byte{}, token...), '\n'),
	})
	if err != nil {
		return fmt.Errorf("configure: %w", err)
	}
	if res.ExitCode != 0 {
		// Fall back to writing the config file ourselves. configure is
		// interactive on a real linode-cli when defaults are missing.
		if err := writeConfig(cfg.StateDir, token); err != nil {
			return err
		}
	} else if !hasConfig(cfg.StateDir) {
		if err := writeConfig(cfg.StateDir, token); err != nil {
			return err
		}
	}
	if err := os.Chmod(configPath(cfg.StateDir), 0o600); err != nil {
		return fmt.Errorf("chmod config: %w", err)
	}
	if _, err := cfg.accountEmail(ctx); err != nil {
		_ = removeConfig(cfg.StateDir)
		return fmt.Errorf("token rejected: %w", err)
	}
	return nil
}

func cliFail(res RunResult) string {
	msg := strings.TrimSpace(string(res.Stderr))
	if msg == "" {
		msg = strings.TrimSpace(string(res.Stdout))
	}
	if msg == "" {
		msg = fmt.Sprintf("exit %d", res.ExitCode)
	}
	if len(msg) > 200 {
		msg = msg[:200]
	}
	return strings.ReplaceAll(msg, "\n", " ")
}

func isAuthError(msg string) bool {
	low := strings.ToLower(msg)
	for _, m := range []string{"invalid token", "401", "unauthorized", "not configured", "configure", "no default user"} {
		if strings.Contains(low, m) {
			return true
		}
	}
	return false
}

func parseAccount(raw []byte) (string, error) {
	raw = bytesTrimSpace(raw)
	if len(raw) == 0 {
		return "", errors.New("empty account response")
	}
	var obj map[string]any
	if raw[0] == '[' {
		var arr []map[string]any
		if err := json.Unmarshal(raw, &arr); err != nil {
			return "", err
		}
		if len(arr) == 0 {
			return "", errors.New("empty account list")
		}
		obj = arr[0]
	} else if err := json.Unmarshal(raw, &obj); err != nil {
		return "", err
	}
	email, _ := obj["email"].(string)
	email = strings.TrimSpace(email)
	if email == "" {
		return "", errors.New("account has no email")
	}
	return email, nil
}

func parseClusters(raw []byte) ([]Cluster, error) {
	raw = bytesTrimSpace(raw)
	if len(raw) == 0 {
		return []Cluster{}, nil
	}
	var rows []map[string]any
	if raw[0] == '[' {
		if err := json.Unmarshal(raw, &rows); err != nil {
			return nil, err
		}
	} else {
		var wrap struct {
			Data []map[string]any `json:"data"`
		}
		if err := json.Unmarshal(raw, &wrap); err != nil {
			return nil, err
		}
		rows = wrap.Data
	}
	out := make([]Cluster, 0, len(rows))
	for _, row := range rows {
		c := Cluster{
			ID:      stringify(row["id"]),
			Label:   stringify(row["label"]),
			Region:  stringify(row["region"]),
			Version: stringify(row["k8s_version"]),
			Status:  stringify(row["status"]),
		}
		if c.Version == "" {
			c.Version = stringify(row["version"])
		}
		if c.Label == "" {
			c.Label = c.ID
		}
		out = append(out, c)
	}
	return out, nil
}

func stringify(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case float64:
		if t == float64(int64(t)) {
			return fmt.Sprintf("%d", int64(t))
		}
		return fmt.Sprintf("%v", t)
	case json.Number:
		return t.String()
	case nil:
		return ""
	default:
		return fmt.Sprint(t)
	}
}
