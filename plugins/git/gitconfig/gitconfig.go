// Package gitconfig writes the per-vault gitconfig the Git plugin exports.
// plugin.wasm and the tests share this so the file git reads is the same
// text the tests parse with git config --file.
package gitconfig

import (
	"fmt"
	"strings"
)

// Host is one hosts-table row. Only Patterns are written into the export.
type Host struct {
	// Patterns are the host names or *.domain globs for this row.
	Patterns []string
}

// Signing is the key chosen with Use to sign commits.
type Signing struct {
	// Public is the authorized_keys line written as user.signingkey.
	Public string
	// Sign is true when this key is the vault's signing key.
	Sign bool
}

// File is the input for one vault's exported gitconfig.
type File struct {
	// Vault is the vault name, written in the file header.
	Vault string
	// GitAddr is the Mac address of the git channel (host:port).
	GitAddr string
	// Local is the channel token written as X-CV-Token. It is not a host credential.
	Local string
	// Hosts are the rows whose exact patterns become insteadOf rules.
	Hosts []Host
	// Signing is the current signing key, if any.
	Signing Signing
	// Helper is the absolute path of the app helper, or empty.
	Helper string
}

// Render returns the gitconfig text for f. Wildcard patterns are omitted
// from insteadOf because git matches a literal URL prefix, not a glob.
// When Helper is an absolute path and a signing key is in use, the file
// sets gpg.ssh.program to that bare path and commit.gpgsign to true.
// Without a helper, commit.gpgsign is omitted so a plain commit still works.
func Render(f File) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# credential-vault git, vault %s\n", f.Vault)
	fmt.Fprintf(&b, "[http \"http://%s/\"]\n\textraHeader = X-CV-Token: %s\n", f.GitAddr, f.Local)
	for _, h := range f.Hosts {
		for _, p := range h.Patterns {
			if strings.HasPrefix(p, "*.") {
				continue
			}
			fmt.Fprintf(&b, "[url \"http://%s/%s/\"]\n\tinsteadOf = https://%s/\n", f.GitAddr, p, p)
		}
	}
	helper := strings.TrimSpace(f.Helper)
	useHelper := helper != "" && strings.HasPrefix(helper, "/")
	if f.Signing.Sign && f.Signing.Public != "" {
		b.WriteString("[gpg]\n\tformat = ssh\n")
		if useHelper {
			// gpg.ssh.program is section gpg, subsection ssh, key program.
			// [gpg] ssh.program is a different key and git rejects the file.
			fmt.Fprintf(&b, "[gpg \"ssh\"]\n\tprogram = %s\n", Quote(helper))
		}
		fmt.Fprintf(&b, "[user]\n\tsigningkey = %s\n", f.Signing.Public)
		if useHelper {
			b.WriteString("[commit]\n\tgpgsign = true\n")
		}
	}
	return b.String()
}

// Quote writes s as a git-config double-quoted value.
func Quote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\', '"':
			b.WriteByte('\\')
			b.WriteByte(s[i])
		case '\n':
			b.WriteString(`\n`)
		case '\t':
			b.WriteString(`\t`)
		default:
			b.WriteByte(s[i])
		}
	}
	b.WriteByte('"')
	return b.String()
}
