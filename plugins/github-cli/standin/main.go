// Command standin is a fake gh used by tests. It stores accounts under
// GH_CONFIG_DIR and never prints a token except for "auth token", which
// the daemon uses only for the vault-internal token() method.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

type account struct {
	Login  string   `json:"login"`
	Host   string   `json:"host"`
	Active bool     `json:"active"`
	Scopes []string `json:"scopes"`
	Token  string   `json:"token"`
}

type store struct {
	Accounts []account `json:"accounts"`
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "gh: missing command")
		return 1
	}
	switch args[0] {
	case "--version", "version":
		fmt.Fprintln(stdout, "gh version 2.108.0 (standin)")
		return 0
	case "auth":
		return runAuth(args[1:], stdin, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "gh: unknown command %s\n", args[0])
		return 1
	}
}

func runAuth(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "gh auth: missing subcommand")
		return 1
	}
	switch args[0] {
	case "status":
		return authStatus(args[1:], stdout, stderr)
	case "login":
		return authLogin(args[1:], stdin, stdout, stderr)
	case "switch":
		return authSwitch(args[1:], stdout, stderr)
	case "logout":
		return authLogout(args[1:], stdout, stderr)
	case "token":
		return authToken(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "gh auth: unknown %s\n", args[0])
		return 1
	}
}

func authStatus(args []string, stdout, stderr io.Writer) int {
	st, err := load()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	jsonOut := false
	for _, a := range args {
		if a == "--json" || a == "hosts" || strings.HasPrefix(a, "--json=") {
			jsonOut = true
		}
	}
	if len(st.Accounts) == 0 {
		fmt.Fprintln(stderr, "You are not logged into any GitHub hosts. To log in, run: gh auth login")
		return 1
	}
	if jsonOut {
		hosts := map[string][]map[string]any{}
		for _, a := range st.Accounts {
			hosts[a.Host] = append(hosts[a.Host], map[string]any{
				"state":       "success",
				"active":      a.Active,
				"host":        a.Host,
				"login":       a.Login,
				"tokenSource": filepath.Join(configDir(), "hosts.yml"),
				"scopes":      strings.Join(a.Scopes, ", "),
				"gitProtocol": "https",
			})
		}
		enc := json.NewEncoder(stdout)
		if err := enc.Encode(map[string]any{"hosts": hosts}); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return 0
	}
	for _, a := range st.Accounts {
		fmt.Fprintf(stdout, "github.com\n  ✓ Logged in to %s as %s\n", a.Host, a.Login)
	}
	return 0
}

func authLogin(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	withToken := false
	host := "github.com"
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--with-token":
			withToken = true
		case "--hostname", "-h":
			if i+1 < len(args) {
				host = args[i+1]
				i++
			}
		}
	}
	if !withToken {
		fmt.Fprintln(stderr, "standin: only --with-token is supported")
		return 1
	}
	body, err := io.ReadAll(io.LimitReader(stdin, 64<<10))
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	token := strings.TrimSpace(string(body))
	if token == "" {
		fmt.Fprintln(stderr, "empty token")
		return 1
	}
	login := strings.TrimSpace(os.Getenv("GH_STANDIN_LOGIN"))
	if login == "" {
		login = "lab-user"
	}
	st, err := load()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	for i := range st.Accounts {
		st.Accounts[i].Active = false
	}
	found := false
	for i := range st.Accounts {
		if st.Accounts[i].Login == login && st.Accounts[i].Host == host {
			st.Accounts[i].Token = token
			st.Accounts[i].Active = true
			found = true
			break
		}
	}
	if !found {
		st.Accounts = append(st.Accounts, account{
			Login:  login,
			Host:   host,
			Active: true,
			Scopes: []string{"repo", "read:org", "workflow"},
			Token:  token,
		})
	}
	if err := save(st); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(stdout, "✓ Logged in as %s\n", login)
	return 0
}

func authSwitch(args []string, stdout, stderr io.Writer) int {
	user := flagValue(args, "--user", "-u")
	if user == "" {
		fmt.Fprintln(stderr, "missing --user")
		return 1
	}
	st, err := load()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	found := false
	for i := range st.Accounts {
		if st.Accounts[i].Login == user {
			st.Accounts[i].Active = true
			found = true
		} else {
			st.Accounts[i].Active = false
		}
	}
	if !found {
		fmt.Fprintf(stderr, "no account %s\n", user)
		return 1
	}
	if err := save(st); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(stdout, "✓ Switched active account to %s\n", user)
	return 0
}

func authLogout(args []string, stdout, stderr io.Writer) int {
	user := flagValue(args, "--user", "-u")
	st, err := load()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if user == "" {
		st.Accounts = nil
	} else {
		kept := st.Accounts[:0]
		for _, a := range st.Accounts {
			if a.Login != user {
				kept = append(kept, a)
			}
		}
		st.Accounts = kept
		if len(st.Accounts) > 0 {
			active := false
			for _, a := range st.Accounts {
				if a.Active {
					active = true
					break
				}
			}
			if !active {
				st.Accounts[0].Active = true
			}
		}
	}
	if err := save(st); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintln(stdout, "✓ Logged out")
	return 0
}

func authToken(args []string, stdout, stderr io.Writer) int {
	host := flagValue(args, "--hostname", "-h")
	if host == "" {
		host = "github.com"
	}
	st, err := load()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	for _, a := range st.Accounts {
		if a.Host == host && a.Active {
			fmt.Fprintln(stdout, a.Token)
			return 0
		}
	}
	for _, a := range st.Accounts {
		if a.Host == host {
			fmt.Fprintln(stdout, a.Token)
			return 0
		}
	}
	fmt.Fprintln(stderr, "no token")
	return 1
}

func flagValue(args []string, names ...string) string {
	for i := 0; i < len(args); i++ {
		for _, n := range names {
			if args[i] == n && i+1 < len(args) {
				return args[i+1]
			}
			if strings.HasPrefix(args[i], n+"=") {
				return strings.TrimPrefix(args[i], n+"=")
			}
		}
	}
	return ""
}

func configDir() string {
	return strings.TrimSpace(os.Getenv("GH_CONFIG_DIR"))
}

func storePath() string {
	return filepath.Join(configDir(), "standin-accounts.json")
}

func load() (store, error) {
	if configDir() == "" {
		return store{}, fmt.Errorf("GH_CONFIG_DIR is empty")
	}
	b, err := os.ReadFile(storePath())
	if err != nil {
		if os.IsNotExist(err) {
			return store{}, nil
		}
		return store{}, err
	}
	var st store
	if err := json.Unmarshal(b, &st); err != nil {
		return store{}, err
	}
	return st, nil
}

func save(st store) error {
	if configDir() == "" {
		return fmt.Errorf("GH_CONFIG_DIR is empty")
	}
	if err := os.MkdirAll(configDir(), 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(configDir(), "standin-accounts-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, storePath()); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}
