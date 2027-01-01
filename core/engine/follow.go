package engine

import (
	"log"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/dlebee/credential-vault/core/gitconfig"
)

// The tools on the computer follow the vaults: which are open, whose switch is
// on, and the person's order of them. This brings the app's own files for git,
// kubectl and ssh in line after each of these changes. Wrangler's router and
// cv look for themselves, at each request and each az.
//
// It runs in a goroutine of its own and is asked from anywhere with
// followSoon, which never waits.

func (e *Engine) followSoon() {
	select {
	case e.followDue <- struct{}{}:
	default: // asked already, or there is no worker
	}
}

// followRetry is when a part that was busy is tried again. A var for tests.
var followRetry = time.Second

func (e *Engine) followLoop(done <-chan struct{}) {
	for {
		select {
		case <-done:
			return
		case <-e.followDue:
			if !e.follow() {
				time.AfterFunc(followRetry, e.followSoon)
			}
		}
	}
}

// follow brings every tool in line now. It reports false when ssh's settings
// were being changed and it must run again.
func (e *Engine) follow() bool {
	home, err := e.hookupHome()
	if err != nil {
		return true
	}
	e.toolMu.Lock()
	defer e.toolMu.Unlock()
	if err := e.followKube(home); err != nil {
		log.Printf("kubernetes: update ~/.kube/config: %v", err)
	}
	if !e.canCheck() {
		return true // no vault was opened yet: no switch can be read
	}
	if err := e.followGit(home); err != nil {
		log.Printf("git: update the vaults git uses: %v", err)
	}
	if err := e.wranglerListen(); err != nil {
		log.Printf("wrangler: %v", err)
	}
	if uses := e.ToolUses(); !reflect.DeepEqual(uses, e.uses) {
		e.uses = uses
		e.emit(Event{Kind: EventList})
	}
	// The lock is held while the person is asked, so it is not waited for.
	if !e.sshMu.TryLock() {
		return false
	}
	defer e.sshMu.Unlock()
	if err := e.followSSH(home); err != nil {
		log.Printf("ssh: update the servers of the vaults: %v", err)
	}
	return true
}

// preferred sorts vaults as a tool that can use one of them picks: the open
// ones first, each part in the person's order.
func (e *Engine) preferred(vaults []string) []string {
	out := e.inOrder(vaults)
	open := map[string]bool{}
	for _, v := range out {
		open[v] = e.isOpen(v)
	}
	slices.SortStableFunc(out, func(a, b string) int {
		switch {
		case open[a] == open[b]:
			return 0
		case open[a]:
			return -1
		}
		return 1
	})
	return out
}

// gitInclude is the app's file that the block in ~/.gitconfig includes. It
// includes the file of every vault whose switch is on.
func (e *Engine) gitInclude() string { return filepath.Join(e.root, "git-hookup", "config") }

// gitShared is Git's shared export, with every vault. The block of an earlier
// version includes it, and a person may include it by hand.
func (e *Engine) gitShared() string { return filepath.Join(e.root, "exports", "git", "config") }

func (e *Engine) gitVaultFile(vault string) string {
	return filepath.Join(e.root, "exports", "git", vault+".gitconfig")
}

// gitLegacy are the vaults git on the computer used before each vault had its
// switch: all of them once the include was there. Nothing vouches for the
// include, and nothing has to: a program that can write it can just as well
// include a vault's exported file itself.
func (e *Engine) gitLegacy(home string) ([]string, error) {
	var text []byte
	err := e.inHome(func() (err error) { text, err = os.ReadFile(filepath.Join(home, ".gitconfig")); return err })
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil || !gitNames(string(text), e.gitShared(), home) {
		return nil, err
	}
	return e.vaultNamesWith(gitPlugin), nil
}

// followGit writes the app's file for git, and takes an earlier version's
// block to it. A block with no switch behind it is taken out. The caller
// holds toolMu.
func (e *Engine) followGit(home string) error {
	on := e.switchVaults(gitPlugin)
	include := e.gitInclude()
	if _, err := os.Stat(include); err != nil && len(on) == 0 {
		if _, err := os.Stat(e.gitShared()); err != nil {
			return nil // Git is in no vault
		}
	}
	if len(on) > 0 {
		body, err := e.renderGit(e.preferred(on))
		if err != nil {
			return err
		}
		if err := hookupWrite(include, body); err != nil {
			return err
		}
	}
	path := filepath.Join(home, ".gitconfig")
	return e.inHome(func() error {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		block := gitBlock(string(raw))
		switch {
		case block == "" || !e.switchesMoved(gitPlugin):
			return nil
		case len(e.switchRecords(gitPlugin)) == 0:
			if gitNames(block, include, home) || gitNames(block, e.gitShared(), home) {
				return gitHookupOff(path)
			}
		case len(on) > 0 && gitNames(block, e.gitShared(), home) && !gitNames(block, include, home):
			return gitHookupOn(path, include)
		}
		return nil
	})
}

// renderGit is the app's file for git. Of two vaults with the same host git
// takes the first include. Of two signing keys it takes the last, so the one
// of the first vault that has one is said again at the end.
func (e *Engine) renderGit(vaults []string) ([]byte, error) {
	text := "# Written by Credential Vault: the vaults that git on this computer goes through.\n"
	signing, signers := "", 0
	for _, v := range vaults {
		text += "[include]\n\tpath = " + quoteGitPath(filepath.ToSlash(filepath.Join("..", "exports", "git", v+".gitconfig"))) + "\n"
		entries := e.gitEntries(v)
		if !slices.ContainsFunc(entries, func(g gitEntry) bool { return g.section == "user" && g.key == "signingkey" }) {
			continue
		}
		if signers++; signers > 1 {
			continue
		}
		for _, g := range entries {
			if g.section != "gpg" && g.section != "user" && g.section != "commit" {
				continue
			}
			signing += "[" + g.section
			if g.subsection != "" {
				signing += " " + gitconfig.Quote(g.subsection)
			}
			signing += "]\n\t" + g.key + " = " + gitconfig.Quote(g.value) + "\n"
		}
	}
	if signers > 1 {
		text += signing
	}
	return []byte(text), nil
}

// gitEntries are the settings in a vault's exported file.
func (e *Engine) gitEntries(vault string) []gitEntry {
	raw, err := os.ReadFile(e.gitVaultFile(vault))
	if err != nil {
		return nil
	}
	entries, err := parseGitConfigStrict(raw, false)
	if err != nil {
		return nil
	}
	return entries
}

// gitHosts are the addresses a vault's file sends through the vault.
func (e *Engine) gitHosts(vault string) []string {
	var out []string
	for _, g := range e.gitEntries(vault) {
		if g.section == "url" && strings.EqualFold(g.key, "insteadOf") {
			out = append(out, g.value)
		}
	}
	return out
}

// followSSH writes ssh's config again, where another vault now has a server
// that two vaults share. The caller holds sshMu.
func (e *Engine) followSSH(home string) error {
	on := e.sshOthers("")
	shared := map[string]int{}
	for _, hosts := range on {
		for _, h := range hosts {
			shared[strings.ToLower(h.Host)]++
		}
	}
	path := filepath.Join(e.sshDir(home), "config")
	old, err := os.ReadFile(path)
	if err != nil || len(on) == 0 {
		return nil
	}
	two := false
	for _, n := range shared {
		two = two || n > 1
	}
	if !two {
		return nil
	}
	text, err := e.sshConfig(home, on)
	if err != nil || text == string(old) {
		return err
	}
	return e.inHome(func() error { return hookupWrite(path, []byte(text)) })
}
