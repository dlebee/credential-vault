package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var deviceLine = regexp.MustCompile(`(?i)open the page (https://\S+) and enter the code ([A-Za-z0-9-]+)`)

// Account is the signed-in Azure identity shown on the tab.
type Account struct {
	Name   string `json:"name"`
	Tenant string `json:"tenant"`
}

// Subscription is one Azure subscription from az account list.
type Subscription struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	State string `json:"state"`
}

type azClient struct {
	runner      Runner
	loginRunner Runner
	azBin       string
	kubeBin     string
	// kubeFixed is true when the kubelogin path was configured, not looked
	// up; a looked-up one is looked up again, since kubelogin is an
	// optional tool the app can add while the daemon runs.
	kubeFixed bool
	toolsDir  string
	configDir string
	env       []string
	codeWait  time.Duration
	poll      time.Duration
}

func newAZClient(cfg config) *azClient {
	azBin := cfg.AZBin
	if azBin == "" {
		azBin = lookTool("az", cfg.ToolsDir)
	}
	kubeBin := cfg.KubeloginBin
	if kubeBin == "" {
		kubeBin = lookTool("kubelogin", cfg.ToolsDir)
	}
	wait := cfg.CodeWait
	if wait <= 0 {
		wait = 20 * time.Second
	}
	poll := cfg.Poll
	if poll <= 0 {
		poll = 20 * time.Millisecond
	}
	loginRunner := cfg.Runner
	if _, ok := cfg.Runner.(ExecRunner); ok {
		loginRunner = ExecRunner{Timeout: loginTimeout, MaxOutput: defaultMaxOutput}
	}
	return &azClient{
		runner:      cfg.Runner,
		loginRunner: loginRunner,
		azBin:       azBin,
		kubeBin:     kubeBin,
		kubeFixed:   cfg.KubeloginBin != "",
		toolsDir:    cfg.ToolsDir,
		configDir:   cfg.ConfigDir,
		env:         toolEnv(cfg),
		codeWait:    wait,
		poll:        poll,
	}
}

func lookTool(name, toolsDir string) string {
	if toolsDir != "" {
		p := filepath.Join(toolsDir, name)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	return name
}

func toolEnv(cfg config) []string {
	env := os.Environ()
	set := func(k, v string) {
		if v == "" {
			return
		}
		prefix := k + "="
		for i, e := range env {
			if strings.HasPrefix(e, prefix) {
				env[i] = prefix + v
				return
			}
		}
		env = append(env, prefix+v)
	}
	set("AZURE_CONFIG_DIR", cfg.ConfigDir)
	if cfg.HTTPSProxy != "" {
		set("HTTPS_PROXY", cfg.HTTPSProxy)
		set("HTTP_PROXY", cfg.HTTPSProxy)
	}
	if cfg.SSLCertFile != "" {
		set("SSL_CERT_FILE", cfg.SSLCertFile)
		set("REQUESTS_CA_BUNDLE", cfg.SSLCertFile)
	}
	return env
}

func (c *azClient) version(ctx context.Context) (string, error) {
	res, err := c.runner.Run(ctx, c.azBin, []string{"version", "-o", "json"}, c.env, nil)
	if err != nil {
		return "", err
	}
	var parsed struct {
		CLI string `json:"azure-cli"`
	}
	if err := json.Unmarshal(res.Stdout, &parsed); err != nil {
		return "", fmt.Errorf("az version: %w", err)
	}
	if parsed.CLI == "" {
		return "", errors.New("az version: missing azure-cli")
	}
	return parsed.CLI, nil
}

func (c *azClient) kubeloginVersion(ctx context.Context) string {
	bin := c.kubeBin
	if !c.kubeFixed {
		// Added after the daemon started? It is in the tools folder now.
		bin = lookTool("kubelogin", c.toolsDir)
	}
	if bin == "" {
		return ""
	}
	if _, err := os.Stat(bin); err != nil && !strings.Contains(bin, string(os.PathSeparator)) {
		if _, lookErr := exec.LookPath(bin); lookErr != nil {
			return ""
		}
	}
	res, err := c.runner.Run(ctx, bin, []string{"--version"}, c.env, nil)
	if err != nil {
		return ""
	}
	text := strings.TrimSpace(string(res.Stdout))
	if text == "" {
		text = strings.TrimSpace(string(res.Stderr))
	}
	fields := strings.Fields(text)
	if len(fields) == 0 {
		return "installed"
	}
	return fields[len(fields)-1]
}

func (c *azClient) account(ctx context.Context) (Account, error) {
	res, err := c.runner.Run(ctx, c.azBin, []string{"account", "show", "-o", "json"}, c.env, nil)
	if err != nil {
		return Account{}, err
	}
	var raw struct {
		User struct {
			Name string `json:"name"`
		} `json:"user"`
		TenantID          string `json:"tenantId"`
		TenantDisplayName string `json:"tenantDisplayName"`
		Name              string `json:"name"`
	}
	if err := json.Unmarshal(res.Stdout, &raw); err != nil {
		return Account{}, fmt.Errorf("az account show: %w", err)
	}
	acc := Account{Name: raw.User.Name, Tenant: raw.TenantDisplayName}
	if acc.Name == "" {
		acc.Name = raw.Name
	}
	if acc.Tenant == "" {
		acc.Tenant = raw.TenantID
	}
	if acc.Name == "" {
		return Account{}, errors.New("az account show: missing account")
	}
	return acc, nil
}

func (c *azClient) subscriptions(ctx context.Context) ([]Subscription, error) {
	res, err := c.runner.Run(ctx, c.azBin, []string{"account", "list", "-o", "json"}, c.env, nil)
	if err != nil {
		return nil, err
	}
	var raw []struct {
		ID    string `json:"id"`
		Name  string `json:"name"`
		State string `json:"state"`
	}
	if err := json.Unmarshal(res.Stdout, &raw); err != nil {
		return nil, fmt.Errorf("az account list: %w", err)
	}
	out := make([]Subscription, 0, len(raw))
	for _, s := range raw {
		if s.ID == "" {
			continue
		}
		state := strings.ToLower(s.State)
		if state == "" {
			state = "enabled"
		}
		name := s.Name
		if name == "" {
			name = s.ID
		}
		out = append(out, Subscription{ID: s.ID, Name: name, State: state})
	}
	return out, nil
}

func (c *azClient) logout(ctx context.Context) error {
	_, err := c.runner.Run(ctx, c.azBin, []string{"logout"}, c.env, nil)
	if err != nil {
		return fmt.Errorf("az logout: %w", err)
	}
	return nil
}

// logoutAll signs out every account az has. az logout ends only the one of
// the default subscription.
func (c *azClient) logoutAll(ctx context.Context) error {
	if _, err := c.runner.Run(ctx, c.azBin, []string{"account", "clear"}, c.env, nil); err != nil {
		return fmt.Errorf("az account clear: %w", err)
	}
	return nil
}

type loginWait struct {
	proc    Process
	url     string
	code    string
	msg     string
	started time.Time
}

func (c *azClient) startLogin(ctx context.Context) (*loginWait, error) {
	if c.configDir != "" {
		if err := os.MkdirAll(c.configDir, 0o700); err != nil {
			return nil, fmt.Errorf("azure config dir: %w", err)
		}
	}
	proc, err := c.loginRunner.Start(ctx, c.azBin, []string{"login", "--use-device-code"}, c.env, nil)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(c.codeWait)
	for {
		text := string(proc.Snapshot())
		if url, code, msg, ok := parseDeviceCode(text); ok {
			return &loginWait{proc: proc, url: url, code: code, msg: msg}, nil
		}
		if time.Now().After(deadline) {
			_ = proc.Kill()
			_, _ = proc.Wait()
			return nil, errors.New("az login: device code did not appear")
		}
		select {
		case <-ctx.Done():
			_ = proc.Kill()
			_, _ = proc.Wait()
			return nil, ctx.Err()
		case <-time.After(c.poll):
		}
	}
}

func parseDeviceCode(text string) (url, code, msg string, ok bool) {
	m := deviceLine.FindStringSubmatch(text)
	if m == nil {
		return "", "", "", false
	}
	url = strings.TrimRight(m[1], ".,;")
	code = m[2]
	msg = strings.TrimSpace(text)
	if i := strings.Index(msg, "To sign in"); i >= 0 {
		msg = strings.TrimSpace(msg[i:])
		if nl := strings.IndexByte(msg, '\n'); nl >= 0 {
			msg = strings.TrimSpace(msg[:nl])
		}
	}
	return url, code, msg, url != "" && code != ""
}
