package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dlebee/credential-vault/core/device"
	"github.com/dlebee/credential-vault/core/exports"
	"github.com/dlebee/credential-vault/core/gitconfig"
	"github.com/dlebee/credential-vault/core/installer"
	"github.com/dlebee/credential-vault/core/ports/toolsrc"
	"github.com/dlebee/credential-vault/spec/manifest"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// Git's exports are written by the app, never by plugin.wasm. The Git
// plugin hands over data with the gitConfig host method; the app checks
// every value, renders <vault>.gitconfig and the shared include itself,
// and checks the result twice before it is moved into place: once with a
// strict reader that accepts only what the app writes, and once with git
// itself (git config --list, which runs no program) when git is installed.
// A plugin-written git config sent through export is refused.

// gitConfigSince is the first official Git release that sends gitConfig
// data instead of git config text. An older Git cannot set up git on
// this Mac with this app.
const gitConfigSince = "0.2.0"

// gitUpdateMessage is what an older Git's tab says, and what its refused
// export is answered with.
var gitUpdateMessage = "Update Git: this version of Credential Vault needs Git " + gitConfigSince + " or newer to set up git on " + device.This + "."

// pluginNotice is the sentence the plugin's tab shows when this installed
// version must be updated to work with this app, or "".
func (e *Engine) pluginNotice(vault string, rec installer.Record) string {
	if exportFormat(rec.ID) != formatGitConfig || !strings.EqualFold(rec.Repository, manifest.OfficialRepository) {
		return ""
	}
	if cmp, err := toolsrc.Compare(rec.Version, gitConfigSince); err == nil && cmp < 0 {
		return gitUpdateMessage
	}
	if run := e.plugin(vault, rec.ID); run != nil && run.record.Version == rec.Version && run.rawGitExport.Load() {
		return gitUpdateMessage
	}
	return ""
}

// hostGitConfig writes this vault's gitconfig from the plugin's data.
func (e *Engine) hostGitConfig(vault, plugin string, m *manifest.Manifest, req protocol.Request) (json.RawMessage, error) {
	if m == nil || m.ID != plugin || exportFormat(plugin) != formatGitConfig || !strings.EqualFold(m.Repository, manifest.OfficialRepository) {
		return marshalResp(req.ID, nil, protocol.CodeMethodNotFound, "method not found")
	}
	var p protocol.GitConfigParams
	dec := json.NewDecoder(bytes.NewReader(req.Params))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return marshalResp(req.ID, nil, protocol.CodeInvalidParams, "invalid gitConfig params")
	}
	run := e.plugin(vault, plugin)
	if run == nil {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, "plugin is not running")
	}
	ch, ok := run.channels["git"]
	if !ok {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, "plugin has no git channel")
	}
	f := gitconfig.File{
		Vault:   vault,
		GitAddr: ch.Address,
		Local:   p.Local,
		Signing: gitconfig.Signing{Public: p.Signing.Public, Sign: p.Signing.Sign},
		Helper:  strings.TrimSpace(e.helper),
	}
	for _, h := range p.Hosts {
		row := gitconfig.Host{Patterns: h.Patterns}
		for _, u := range h.URLs {
			row.URLs = append(row.URLs, gitconfig.URL{Prefix: u.Prefix, Host: u.Host})
		}
		f.Hosts = append(f.Hosts, row)
	}
	name := vault + ".gitconfig"
	if err := gitconfig.Validate(f); err != nil {
		e.auditExportRefuse(vault, plugin, name, len(req.Params), err)
		return marshalResp(req.ID, nil, protocol.CodeInvalidParams, err.Error())
	}
	body := []byte(gitconfig.Render(f))
	if err := e.filterGitConfig(name, body); err != nil {
		e.auditExportRefuse(vault, plugin, name, len(body), err)
		return marshalResp(req.ID, nil, protocol.CodeInternalError, err.Error())
	}
	vaults, err := e.exportVaults()
	if err != nil {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, err.Error())
	}
	if err := e.exports.Put(m, vault, name, body, vaults, e.gitMerger(vault, plugin)); err != nil {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, err.Error())
	}
	return marshalResp(req.ID, map[string]any{}, 0, "")
}

// gitMerger rebuilds Git's shared include from the vaults that have a
// gitconfig, and checks it like any other git config the app writes.
func (e *Engine) gitMerger(vault, plugin string) exports.MergerFunc {
	return func(name string, files map[string][]byte) ([]byte, error) {
		out, err := renderSharedGit(files)
		if err != nil {
			return nil, err
		}
		if err := e.filterGitConfig(name, out); err != nil {
			e.auditExportRefuse(vault, plugin, name, len(out), err)
			return nil, err
		}
		return out, nil
	}
}

func renderSharedGit(files map[string][]byte) ([]byte, error) {
	names := make([]string, 0, len(files))
	for v := range files {
		names = append(names, v)
	}
	text, err := gitconfig.RenderShared(names)
	if err != nil {
		return nil, err
	}
	return []byte(text), nil
}

func isSharedGitName(name string) bool {
	return !strings.Contains(name, ".gitconfig") && (name == "config" || strings.HasSuffix(name, "/config"))
}

// filterGitConfig refuses a git config unless every key in it is one the
// app writes, read both by the strict reader and, when it is installed,
// by git itself, and both readers agree on every key and value.
func (e *Engine) filterGitConfig(name string, body []byte) error {
	shared := isSharedGitName(name)
	helper := filepath.ToSlash(strings.TrimSpace(e.helper)) // as gitconfig renders it
	entries, err := parseGitConfigStrict(body, shared)
	if err != nil {
		return err
	}
	if err := checkGitEntries(entries, shared, helper); err != nil {
		return err
	}
	git := gitBinary()
	if git == "" {
		return nil
	}
	listed, err := gitListConfig(git, body)
	if err != nil {
		return fmt.Errorf("git config: git could not read the file: %w", err)
	}
	if err := checkGitEntries(listed, shared, helper); err != nil {
		return err
	}
	if !sameGitEntries(entries, listed) {
		return fmt.Errorf("git config: git reads the file differently from the app")
	}
	return nil
}

func checkGitEntries(entries []gitEntry, shared bool, helper string) error {
	for _, ent := range entries {
		var err error
		if shared {
			err = allowSharedGitKey(ent)
		} else {
			err = allowGitKey(ent, helper)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func allowSharedGitKey(ent gitEntry) error {
	if ent.section != "include" || ent.subsection != "" || ent.key != "path" {
		return fmt.Errorf("git config key %s is refused", ent.fullKey())
	}
	path := ent.value
	vault, ok := strings.CutSuffix(path, ".gitconfig")
	if !ok || !isVaultToken(vault) {
		return fmt.Errorf("shared git include path %q is refused", path)
	}
	return nil
}

func isVaultToken(s string) bool {
	if s == "" || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
			continue
		}
		return false
	}
	return true
}

func allowGitKey(ent gitEntry, helper string) error {
	refused := fmt.Errorf("git config key %s is refused", ent.fullKey())
	if strings.ContainsAny(ent.value, "\n\r\x00") {
		return refused
	}
	switch {
	case ent.section == "url" && ent.key == "insteadof":
		if !loopbackURL(ent.subsection) || !strings.HasPrefix(ent.value, "https://") {
			return refused
		}
		return nil
	case ent.section == "http" && ent.key == "proxy":
		if ent.subsection != "" && !loopbackURL(ent.subsection) {
			return refused
		}
		if !loopbackURL(ent.value) {
			return refused
		}
		return nil
	case ent.section == "http" && ent.key == "extraheader":
		if ent.subsection != "" && !loopbackURL(ent.subsection) {
			return refused
		}
		return nil
	case ent.section == "user" && ent.subsection == "" && ent.key == "signingkey":
		if err := gitconfig.ValidSigningKey(ent.value); err != nil {
			return refused
		}
		return nil
	case ent.section == "gpg" && ent.subsection == "" && ent.key == "format":
		if ent.value != "ssh" {
			return refused
		}
		return nil
	case ent.section == "commit" && ent.subsection == "" && ent.key == "gpgsign":
		if ent.value != "true" {
			return refused
		}
		return nil
	case ent.section == "gpg" && ent.subsection == "ssh" && ent.key == "program":
		if helper == "" || ent.value != helper {
			return fmt.Errorf("gpg.ssh.program is refused")
		}
		return nil
	default:
		return refused
	}
}

// loopbackURL reports whether s is an http(s) URL on 127.0.0.1.
func loopbackURL(s string) bool {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
		return false
	}
	return gitconfig.CheckLoopback(u.Host) == nil
}

type gitEntry struct {
	section    string
	subsection string
	key        string
	value      string
}

func (e gitEntry) fullKey() string {
	if e.subsection != "" {
		return e.section + "." + e.subsection + "." + e.key
	}
	return e.section + "." + e.key
}

func sameGitEntries(a, b []gitEntry) bool {
	if len(a) != len(b) {
		return false
	}
	key := func(e gitEntry) string { return e.fullKey() + "\x00" + e.value }
	as := make([]string, len(a))
	bs := make([]string, len(b))
	for i := range a {
		as[i] = key(a[i])
		bs[i] = key(b[i])
	}
	sort.Strings(as)
	sort.Strings(bs)
	for i := range as {
		if as[i] != bs[i] {
			return false
		}
	}
	return true
}

// Sections the app writes. Any other section is refused before its keys
// are looked at.
var (
	gitVaultSections  = map[string]bool{"http": true, "url": true, "gpg": true, "user": true, "commit": true}
	gitSharedSections = map[string]bool{"include": true}
)

var (
	// A header is [section] or [section "subsection"] and nothing else:
	// no key, value or comment after the closing bracket, no
	// [section.subsection] form, no escapes in the subsection.
	gitHeaderRE = regexp.MustCompile(`^\[([A-Za-z0-9-]+)(?: "([^"\\]*)")?\]$`)
	gitKeyRE    = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9-]*)[ \t]*=(.*)$`)
)

// parseGitConfigStrict reads only the git config the app itself writes:
// full-line comments, bare section headers from a fixed list, and
// key = value lines. It refuses continuation lines, inline comments,
// keys on a header line, control characters and a byte-order mark, so
// it never reads a file differently from git.
func parseGitConfigStrict(body []byte, shared bool) ([]gitEntry, error) {
	if !utf8.Valid(body) {
		return nil, fmt.Errorf("git config is not UTF-8")
	}
	text := string(body)
	for _, r := range text {
		if r == '\n' || r == '\t' {
			continue
		}
		if r < 0x20 || r == 0x7f || r == '\uFEFF' || r == '\u2028' || r == '\u2029' {
			return nil, fmt.Errorf("git config has a control character %U", r)
		}
	}
	sections := gitVaultSections
	if shared {
		sections = gitSharedSections
	}
	var entries []gitEntry
	section, subsection := "", ""
	for _, line := range strings.Split(text, "\n") {
		trim := strings.Trim(line, " \t")
		if trim == "" || trim[0] == '#' || trim[0] == ';' {
			continue
		}
		if strings.HasSuffix(trim, `\`) {
			return nil, fmt.Errorf("git config continuation line %q is refused", clipLine(line))
		}
		if trim[0] == '[' {
			m := gitHeaderRE.FindStringSubmatch(trim)
			if m == nil {
				return nil, fmt.Errorf("git config section header %q is refused: only [section] or [section \"sub\"] with nothing after ]", clipLine(trim))
			}
			sec := strings.ToLower(m[1])
			if !sections[sec] {
				return nil, fmt.Errorf("git config section [%s] is refused", sec)
			}
			section, subsection = sec, m[2]
			continue
		}
		if section == "" {
			return nil, fmt.Errorf("git config key outside a section")
		}
		m := gitKeyRE.FindStringSubmatch(trim)
		if m == nil {
			return nil, fmt.Errorf("git config line %q is refused", clipLine(trim))
		}
		val, err := parseGitValue(m[2])
		if err != nil {
			return nil, err
		}
		entries = append(entries, gitEntry{section: section, subsection: subsection, key: strings.ToLower(m[1]), value: val})
	}
	return entries, nil
}

// parseGitValue reads a value the way git does (quotes, \\ \" \t escapes,
// runs of blanks kept as spaces, trailing blanks dropped) and refuses an
// inline comment or any other escape.
func parseGitValue(s string) (string, error) {
	var b strings.Builder
	quote := false
	space := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !quote && (c == ' ' || c == '\t') {
			if b.Len() > 0 {
				space++
			}
			continue
		}
		if !quote && (c == '#' || c == ';') {
			return "", fmt.Errorf("git config value with an inline comment is refused")
		}
		for ; space > 0; space-- {
			b.WriteByte(' ')
		}
		switch c {
		case '\\':
			i++
			if i >= len(s) {
				return "", fmt.Errorf("git config continuation is refused")
			}
			switch s[i] {
			case '\\', '"':
				b.WriteByte(s[i])
			case 't':
				b.WriteByte('\t')
			default:
				return "", fmt.Errorf("git config escape \\%c is refused", s[i])
			}
		case '"':
			quote = !quote
		default:
			b.WriteByte(c)
		}
	}
	if quote {
		return "", fmt.Errorf("git config value has an unclosed quote")
	}
	return b.String(), nil
}

func clipLine(s string) string {
	if len(s) > 120 {
		return s[:120] + "…"
	}
	return s
}

// gitBinary is the git the app asks to read a config, or "" when git is
// not installed. Tests replace it. On macOS /usr/bin/git is a stub that
// may open an install dialog when the developer tools are missing, so
// only a real git binary is used.
var gitBinary = findGit

func findGit() string {
	candidates := []string{
		"/opt/homebrew/bin/git",
		"/usr/local/bin/git",
		"/Library/Developer/CommandLineTools/usr/bin/git",
		"/Applications/Xcode.app/Contents/Developer/usr/bin/git",
	}
	if runtime.GOOS != "darwin" {
		candidates = append([]string{"/usr/bin/git", "/bin/git"}, candidates...)
	}
	for _, p := range candidates {
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0 {
			return p
		}
	}
	return ""
}

// gitListConfig asks git which keys and values it reads from body:
// git config --file <tmp> --no-includes --list -z. Listing reads the
// file and prints it; it never runs a configured program (core.fsmonitor,
// core.sshCommand, aliases, credential helpers, pagers) and, with
// --no-includes, never opens another file. The environment keeps git
// away from the person's own config and any repository.
func gitListConfig(git string, body []byte) ([]gitEntry, error) {
	dir, err := os.MkdirTemp("", "cv-gitcheck-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "check.gitconfig")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, git, "config", "--file", path, "--no-includes", "--list", "-z")
	cmd.Dir = dir
	cmd.Env = []string{
		"PATH=/usr/bin:/bin",
		"HOME=" + dir,
		"XDG_CONFIG_HOME=" + dir,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_SYSTEM=/dev/null",
		"GIT_CEILING_DIRECTORIES=" + dir,
		"GIT_PAGER=cat",
		"PAGER=cat",
		"GIT_TERMINAL_PROMPT=0",
		"LC_ALL=C",
	}
	var out, stderr bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 200 {
			msg = msg[:200]
		}
		var exit *exec.ExitError
		if errors.As(err, &exit) && msg != "" {
			return nil, errors.New(msg)
		}
		return nil, err
	}
	return parseGitList(out.Bytes())
}

// parseGitList reads git config --list -z: records end in NUL, the key
// and value are split by the first newline, and a key with no value has
// no newline.
func parseGitList(raw []byte) ([]gitEntry, error) {
	var entries []gitEntry
	for _, rec := range bytes.Split(raw, []byte{0}) {
		if len(rec) == 0 {
			continue
		}
		key, val, hasVal := strings.Cut(string(rec), "\n")
		if !hasVal {
			// key with no '=': git reads it as true. The app never writes one.
			return nil, fmt.Errorf("git config key %s has no value", key)
		}
		first := strings.Index(key, ".")
		last := strings.LastIndex(key, ".")
		if first <= 0 || last == len(key)-1 {
			return nil, fmt.Errorf("git config key %q is malformed", key)
		}
		ent := gitEntry{section: key[:first], key: key[last+1:], value: val}
		if last > first {
			ent.subsection = key[first+1 : last]
		}
		entries = append(entries, ent)
	}
	return entries, nil
}
