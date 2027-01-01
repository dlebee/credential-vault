//go:build !windows

package engine

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
)

// wranglerHookupFile is what the switch edits, as the approval names it.
const wranglerHookupFile = "~/.zshrc"

const wranglerHookupBegin = "# >>> credential-vault: wrangler through your vault (the app adds and removes this block)"

// The settings are in a file of the app's own, readable by the person only:
// ~/.zshrc is often shared, in a dotfiles repository for one.
func (e *Engine) wranglerBlock(home string) (b rcBlock, env string) {
	env = filepath.Join(e.wranglerDir(), "env.sh")
	path := shellPath(env, home)
	return rcBlock{file: filepath.Join(home, ".zshrc"), begin: wranglerHookupBegin, ours: path,
		line: "[ -r " + path + " ] && . " + path}, env
}

func (e *Engine) wranglerOn(_ context.Context, home, base, token string) error {
	block, env := e.wranglerBlock(home)
	// A sign-in the person gave this terminal themselves stays in charge. One
	// that starts with our prefix came from here, through a parent shell.
	text := `# Written by Credential Vault. The token is a placeholder: the real one stays in the vault.
case "${CLOUDFLARE_API_KEY:-}${CF_API_KEY:-}${CF_API_TOKEN:-}${` + wranglerTokenEnv + `:-}" in
'' | cv-vault-*)
	export ` + wranglerBaseEnv + `=` + shellQuote(base) + `
	export ` + wranglerTokenEnv + `=` + shellQuote(token) + `
	;;
esac
`
	tmp := env + ".tmp"
	if err := os.WriteFile(tmp, []byte(text), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, env); err != nil {
		return err
	}
	return block.add()
}

func (e *Engine) wranglerOff(_ context.Context, home string) error {
	block, _ := e.wranglerBlock(home)
	return block.remove()
}

var wranglerSetToken = regexp.MustCompile(`(?m)^\s*export ` + wranglerTokenEnv + `='(cv-vault-[0-9a-f]{64})'$`)

// wranglerSetHold is the placeholder in the settings an earlier version wrote.
func (e *Engine) wranglerSetHold() string {
	if found := wranglerSetToken.FindStringSubmatch(e.wranglerFile("env.sh")); found != nil {
		return found[1]
	}
	return ""
}
