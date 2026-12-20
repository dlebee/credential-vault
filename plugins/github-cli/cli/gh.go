package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

const defaultHost = "github.com"

// Account is one gh account on a host. Token material is never included.
type Account struct {
	Login  string   `json:"login"`
	Host   string   `json:"host"`
	Active bool     `json:"active"`
	Scopes []string `json:"scopes"`
}

type ghStatusJSON struct {
	Hosts map[string][]ghHostAccount `json:"hosts"`
}

type ghHostAccount struct {
	State       string `json:"state"`
	Active      bool   `json:"active"`
	Host        string `json:"host"`
	Login       string `json:"login"`
	TokenSource string `json:"tokenSource"`
	Scopes      string `json:"scopes"`
	GitProtocol string `json:"gitProtocol"`
}

func listAccounts(ctx context.Context, cfg config) ([]Account, error) {
	res, err := cfg.Runner.Run(ctx, RunRequest{
		Args:    []string{"auth", "status", "--json", "hosts"},
		Env:     ghEnv(cfg),
		Timeout: defaultTimeout,
	})
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 && len(bytesTrim(res.Stdout)) == 0 {
		msg := strings.TrimSpace(string(res.Stderr))
		if msg == "" || strings.Contains(strings.ToLower(msg), "not logged") {
			return nil, nil
		}
		return nil, fmt.Errorf("gh auth status: exit %d: %s", res.ExitCode, redact(msg))
	}
	var parsed ghStatusJSON
	if err := json.Unmarshal(res.Stdout, &parsed); err != nil {
		if res.ExitCode != 0 {
			return nil, nil
		}
		return nil, fmt.Errorf("gh auth status json: %w", err)
	}
	var out []Account
	for host, list := range parsed.Hosts {
		for _, a := range list {
			login := strings.TrimSpace(a.Login)
			if login == "" {
				continue
			}
			h := strings.TrimSpace(a.Host)
			if h == "" {
				h = host
			}
			out = append(out, Account{
				Login:  login,
				Host:   h,
				Active: a.Active,
				Scopes: splitScopes(a.Scopes),
			})
		}
	}
	return out, nil
}

func switchAccount(ctx context.Context, cfg config, user, host string) error {
	user = strings.TrimSpace(user)
	if user == "" {
		return fmt.Errorf("user is empty")
	}
	if host == "" {
		host = defaultHost
	}
	res, err := cfg.Runner.Run(ctx, RunRequest{
		Args:    []string{"auth", "switch", "--hostname", host, "--user", user},
		Env:     ghEnv(cfg),
		Timeout: defaultTimeout,
	})
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("gh auth switch: exit %d: %s", res.ExitCode, redact(strings.TrimSpace(string(res.Stderr)+string(res.Stdout))))
	}
	return nil
}

func logoutAccount(ctx context.Context, cfg config, user, host string) error {
	if host == "" {
		host = defaultHost
	}
	args := []string{"auth", "logout", "--hostname", host}
	if strings.TrimSpace(user) != "" {
		args = append(args, "--user", strings.TrimSpace(user))
	}
	res, err := cfg.Runner.Run(ctx, RunRequest{
		Args:    args,
		Env:     ghEnv(cfg),
		Timeout: defaultTimeout,
	})
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("gh auth logout: exit %d: %s", res.ExitCode, redact(strings.TrimSpace(string(res.Stderr)+string(res.Stdout))))
	}
	return nil
}

func loginWithToken(ctx context.Context, cfg config, token, host string) error {
	if host == "" {
		host = defaultHost
	}
	if strings.TrimSpace(token) == "" {
		return fmt.Errorf("token is empty")
	}
	res, err := cfg.Runner.Run(ctx, RunRequest{
		Args:    []string{"auth", "login", "--hostname", host, "--git-protocol", "https", "--with-token"},
		Env:     ghEnv(cfg),
		Stdin:   []byte(token + "\n"),
		Timeout: defaultTimeout,
	})
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("gh auth login: exit %d: %s", res.ExitCode, redact(strings.TrimSpace(string(res.Stderr)+string(res.Stdout))))
	}
	return nil
}

func readToken(ctx context.Context, cfg config, host string) (string, error) {
	if host == "" {
		host = defaultHost
	}
	res, err := cfg.Runner.Run(ctx, RunRequest{
		Args:    []string{"auth", "token", "--hostname", host},
		Env:     ghEnv(cfg),
		Timeout: defaultTimeout,
	})
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		return "", fmt.Errorf("gh auth token: exit %d: %s", res.ExitCode, redact(strings.TrimSpace(string(res.Stderr))))
	}
	tok := strings.TrimSpace(string(res.Stdout))
	if tok == "" {
		return "", fmt.Errorf("gh auth token: empty")
	}
	return tok, nil
}

func splitScopes(s string) []string {
	s = strings.TrimSpace(s)
	if s == "" {
		return []string{}
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		p = strings.Trim(p, "'\"")
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func bytesTrim(b []byte) []byte {
	return []byte(strings.TrimSpace(string(b)))
}

func redact(s string) string {
	s = tokenPattern.ReplaceAllString(s, "[redacted]")
	return s
}
