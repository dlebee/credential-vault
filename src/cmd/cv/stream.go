package main

// Streamed CLIs (lab e19): `gh` typed in a Mac terminal runs inside the
// vault that holds the GitHub CLI, with the vault's sign-in. The shim
// (~/.cv/bin/gh, this binary under that name) connects to the engine's
// ~/.cv/run/exec.sock (0600, folder 0700) and says hello; the engine picks
// the vault, applies the plugin's rules, audits, and relays the vault's
// exec service (vsock 1030) both ways, hiding tokens in what comes back.
//
// Frames are the shell's ([type][len BE32][payload]); see the guest agent's
// exec.go for the types. On this leg the shim sends 'h' hello first and the
// engine answers 'a'.

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dlebee/credential-vault/src/core/audit"
	"github.com/dlebee/credential-vault/src/core/vault"
)

func execSockPath() string { return filepath.Join(vault.Home(), "run", "exec.sock") }

func (e *engine) serveExec(stop chan struct{}) {
	e.serveSocket(stop, execSockPath(), "engine.exec-socket", e.execClient)
}

type execHello struct {
	Tool  string            `json:"tool"`
	Args  []string          `json:"args"`
	TTY   bool              `json:"tty"`
	Rows  uint16            `json:"rows"`
	Cols  uint16            `json:"cols"`
	Term  string            `json:"term"`
	Env   map[string]string `json:"env"`
	Vault string            `json:"vault"` // CV_VAULT
	Cwd   string            `json:"cwd"`
}

type execAnswer struct {
	OK    bool   `json:"ok"`
	Vault string `json:"vault,omitempty"`
	Error string `json:"error,omitempty"`
	Pass  bool   `json:"pass,omitempty"` // no vault has it: run the Mac's own
}

type execInitMsg struct {
	Argv []string          `json:"argv"`
	TTY  bool              `json:"tty"`
	Rows uint16            `json:"rows"`
	Cols uint16            `json:"cols"`
	Term string            `json:"term"`
	Env  map[string]string `json:"env"`
}

type framer struct {
	mu sync.Mutex
	w  io.Writer
}

func (f *framer) send(t byte, b []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	h := make([]byte, 5, 5+len(b))
	h[0] = t
	binary.BigEndian.PutUint32(h[1:], uint32(len(b)))
	_, err := f.w.Write(append(h, b...))
	return err
}

func (f *framer) sendJSON(t byte, v any) error {
	b, _ := json.Marshal(v)
	return f.send(t, b)
}

func readFrameFrom(r io.Reader) (byte, []byte, error) {
	var h [5]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(h[1:])
	if n > 1<<20 {
		return 0, nil, fmt.Errorf("frame too big: %d", n)
	}
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return h[0], b, err
}

// ---- the plugin's rules

type streamTool struct {
	Plugin   string
	URLHosts []string                    // GH_BROWSER may open these on the Mac (https)
	Deny     func([]string) string       // why it's refused, or ""
	Fresh    func([]string) bool         // needs a fresh Touch ID even while open
	Secret   func([]string) map[int]bool // argument values kept out of the audit
}

var streamTools = map[string]streamTool{
	"gh": {Plugin: "github-cli", URLHosts: []string{"github.com"}, Deny: ghDeny, Fresh: ghFresh, Secret: ghSecretArgs},
}

// streamEnvAllow: display variables the Mac may pass. Anything naming a
// program (PAGER, GH_PAGER, EDITOR, GH_BROWSER), a token (GH_TOKEN) or a
// place (GH_HOST, GH_CONFIG_DIR) stays out (lab e11, point 4).
var streamEnvAllow = map[string]bool{"NO_COLOR": true, "CLICOLOR": true, "CLICOLOR_FORCE": true, "LANG": true,
	"LC_ALL": true, "LC_CTYPE": true, "GH_FORCE_TTY": true, "GH_PROMPT_DISABLED": true, "GH_SPINNER_DISABLED": true}

// argWords are the arguments that aren't flags (gh has no global flags
// taking a value before the command).
func argWords(args []string) []string {
	var w []string
	for _, a := range args {
		if a == "--" {
			break
		}
		if !strings.HasPrefix(a, "-") {
			w = append(w, a)
		}
	}
	return w
}

func shortFlag(args []string, f byte) bool {
	for _, a := range args {
		if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.IndexByte(a[1:], f) >= 0 {
			return true
		}
	}
	return false
}

func longFlag(args []string, f string) bool {
	for _, a := range args {
		if a == "--"+f || (strings.HasPrefix(a, "--"+f+"=") && !strings.HasSuffix(a, "=false")) {
			return true
		}
	}
	return false
}

// ghDeny refuses what would print the vault's token on the Mac (lab e11),
// and what wraps arbitrary code (aliases, extensions).
func ghDeny(args []string) string {
	w := argWords(args)
	at := func(i int) string {
		if i < len(w) {
			return w[i]
		}
		return ""
	}
	switch {
	case at(0) == "auth" && at(1) == "token":
		return "gh auth token prints the vault's token"
	case at(0) == "auth" && at(1) == "status" && (shortFlag(args, 't') || longFlag(args, "show-token")):
		return "gh auth status --show-token prints the vault's token"
	case at(0) == "auth" && at(1) == "git-credential":
		return "gh auth git-credential hands out the token"
	case at(0) == "config" && at(1) == "get" && strings.Contains(strings.Join(w[min(2, len(w)):], " "), "oauth_token"):
		return "gh config get oauth_token prints the token"
	case at(0) == "alias" && (at(1) == "set" || at(1) == "import"):
		return "gh aliases can wrap any command"
	case at(0) == "extension" || at(0) == "extensions" || at(0) == "ext":
		return "gh extensions run any code with the vault's token"
	}
	return ""
}

// ghFresh: changing the sign-in itself asks for a fresh touch.
func ghFresh(args []string) bool {
	w := argWords(args)
	return len(w) >= 2 && w[0] == "auth" && (w[1] == "login" || w[1] == "logout" || w[1] == "refresh" || w[1] == "switch")
}

// ghSecretArgs: `gh secret|variable set NAME --body VALUE` keeps VALUE out.
func ghSecretArgs(args []string) map[int]bool {
	out := map[int]bool{}
	w := argWords(args)
	if len(w) >= 2 && (w[0] == "secret" || w[0] == "variable") && w[1] == "set" {
		for i, a := range args {
			if (a == "--body" || a == "-b") && i+1 < len(args) {
				out[i+1] = true
			}
			if strings.HasPrefix(a, "--body=") || (strings.HasPrefix(a, "-b") && len(a) > 2) {
				out[i] = true
			}
		}
	}
	return out
}

// ---- tokens in the stream

var ghTokenRE = regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}`)

var ghTokenPrefixes = []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"}

const tokenHidden = "[token hidden by credential-vault]"

// tokenRedactor hides tokens in a byte stream cut at any point. It holds
// back only a tail that could still be a token being written, so ordinary
// output isn't delayed (lab e19).
type tokenRedactor struct{ hold []byte }

func tokChar(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func mayBeToken(s []byte) bool {
	for _, p := range ghTokenPrefixes {
		n := min(len(s), len(p))
		if string(s[:n]) == p[:n] {
			return true
		}
	}
	return false
}

func (r *tokenRedactor) feed(b []byte) []byte {
	buf := append(r.hold, b...)
	start := len(buf)
	for start > 0 && tokChar(buf[start-1]) {
		start--
	}
	cut := len(buf)
	for i := start; i < len(buf); i++ {
		if mayBeToken(buf[i:]) {
			cut = i
			break
		}
	}
	if len(buf)-cut > 4096 {
		cut = len(buf)
	}
	r.hold = append([]byte(nil), buf[cut:]...)
	return ghTokenRE.ReplaceAll(buf[:cut], []byte(tokenHidden))
}

func (r *tokenRedactor) wholePrefix() bool {
	for _, p := range ghTokenPrefixes {
		if strings.HasPrefix(string(r.hold), p) {
			return true
		}
	}
	return false
}

// quiet: the command paused. A tail that's only "g" or "gh" goes out (a
// prompt); one with a whole prefix stays held (lab e19: a paused token
// leaked here otherwise).
func (r *tokenRedactor) quiet() []byte {
	if r.wholePrefix() {
		return nil
	}
	return r.flush()
}

// flush: the stream ended. A held run with a whole prefix is hidden even
// if short, since the rest may never come.
func (r *tokenRedactor) flush() []byte {
	if r.wholePrefix() {
		r.hold = nil
		return []byte(tokenHidden)
	}
	out := ghTokenRE.ReplaceAll(r.hold, []byte(tokenHidden))
	r.hold = nil
	return out
}

// ---- picking the vault

func realPath(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return filepath.Clean(p)
}

// pickVault chooses where a tool runs:
//  1. CV_VAULT names it;
//  2. a vault's git folders cover the current folder (the longest wins);
//  3. exactly one open vault has the plugin.
//
// Two open vaults and no rule: refused, naming them. One locked vault:
// refused (unlock it first). No vault with the plugin: the Mac's own tool.
func (e *engine) pickVault(t streamTool, tool string, h execHello) (string, execAnswer) {
	list, _ := vault.List()
	var with []vault.Status
	for _, s := range list {
		if has(s.Providers, t.Plugin) {
			with = append(with, s)
		}
	}
	e.mu.Lock()
	openNow := map[string]bool{}
	for n := range e.vms {
		openNow[n] = true
	}
	e.mu.Unlock()
	chosen := ""
	if h.Vault != "" {
		for _, s := range with {
			if s.Name == h.Vault {
				chosen = s.Name
			}
		}
		if chosen == "" {
			return "", execAnswer{Error: fmt.Sprintf("no vault %q with the %s plugin", h.Vault, t.Plugin)}
		}
	}
	if chosen == "" && h.Cwd != "" {
		best, cwd := -1, realPath(h.Cwd)
		for _, s := range with {
			for _, f := range s.GitOf().Folders {
				f = realPath(f)
				if (cwd == f || strings.HasPrefix(cwd, strings.TrimSuffix(f, "/")+"/")) && len(f) > best {
					chosen, best = s.Name, len(f)
				}
			}
		}
	}
	if chosen == "" {
		var opened []string
		for _, s := range with {
			if openNow[s.Name] {
				opened = append(opened, s.Name)
			}
		}
		sort.Strings(opened)
		switch {
		case len(opened) == 1:
			chosen = opened[0]
		case len(opened) > 1:
			return "", execAnswer{Error: fmt.Sprintf("%s is open in vaults %s: say which with CV_VAULT=<name>, or give one a git folder", tool, strings.Join(opened, " and "))}
		case len(with) == 1:
			chosen = with[0].Name
		case len(with) > 1:
			return "", execAnswer{Error: fmt.Sprintf("%s is in several vaults, all locked: unlock one in credential-vault", tool)}
		default:
			return "", execAnswer{Pass: true}
		}
	}
	if !openNow[chosen] {
		return "", execAnswer{Error: fmt.Sprintf("vault %q is locked: unlock it in credential-vault, then run %s again", chosen, tool)}
	}
	return chosen, execAnswer{OK: true, Vault: chosen}
}

// commandLine is the command as prompts and the audit show it: secret
// values and token-looking words replaced.
func commandLine(tool string, t streamTool, args []string) string {
	sec := map[int]bool{}
	if t.Secret != nil {
		sec = t.Secret(args)
	}
	parts := []string{tool}
	for i, a := range args {
		switch {
		case sec[i]:
			if k, _, ok := strings.Cut(a, "="); ok && strings.HasPrefix(a, "-") {
				a = k + "=[hidden]"
			} else {
				a = "[hidden]"
			}
		case ghTokenRE.MatchString(a):
			a = ghTokenRE.ReplaceAllString(a, "[token]")
		}
		parts = append(parts, a)
	}
	s := strings.Join(parts, " ")
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}

func okURL(u string, hosts []string) bool {
	if !strings.HasPrefix(u, "https://") || strings.ContainsAny(u, " \t\r\n\"'`") {
		return false
	}
	host := strings.TrimPrefix(u, "https://")
	if i := strings.IndexAny(host, "/?#"); i >= 0 {
		host = host[:i]
	}
	for _, h := range hosts {
		if host == h {
			return true
		}
	}
	return false
}

func peerName(c net.Conn) string {
	pid := peerPID(c)
	if pid == 0 {
		return ""
	}
	out, _ := exec.Command("/bin/ps", "-o", "comm=", "-p", strconv.Itoa(pid)).Output()
	return filepath.Base(strings.TrimSpace(string(out))) + " (pid " + strconv.Itoa(pid) + ")"
}

// execClient serves one shim.
func (e *engine) execClient(c net.Conn) {
	defer c.Close()
	t0 := time.Now()
	to := &framer{w: c}
	br := bufio.NewReaderSize(c, 64<<10)
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	t, b, err := readFrameFrom(br)
	c.SetReadDeadline(time.Time{})
	if err != nil || t != 'h' {
		return
	}
	var h execHello
	if json.Unmarshal(b, &h) != nil {
		return
	}
	tool := filepath.Base(h.Tool)
	st, ok := streamTools[tool]
	if !ok {
		to.sendJSON('a', execAnswer{Error: "credential-vault doesn't run " + h.Tool})
		return
	}
	line := commandLine(tool, st, h.Args)
	detail := map[string]string{"command": line, "tty": strconv.FormatBool(h.TTY), "peer": peerName(c)}
	refuse := func(vname, why string) {
		detail["refused"] = why
		if _, err := e.log.Append(audit.Entry{Actor: "you", Event: "vault.exec", Vault: vname, Result: "refused", Detail: detail}); err != nil {
			fmt.Fprintln(os.Stderr, "warning: could not write audit log:", err)
		}
		to.sendJSON('a', execAnswer{Error: why})
	}
	if why := st.Deny(h.Args); why != "" {
		refuse("", "refused: "+why+" (run it in the vault's Shell tab if you must)")
		return
	}
	name, ans := e.pickVault(st, tool, h)
	if ans.Pass {
		to.sendJSON('a', ans) // not audited: credential-vault isn't involved
		return
	}
	if !ans.OK {
		refuse("", ans.Error)
		return
	}
	detail["touch"] = "window"
	if st.Fresh(h.Args) {
		detail["touch"] = "fresh"
		if err := vault.Verify(name, fmt.Sprintf("run “%s” in %s", line, vault.Label(name))); err != nil {
			detail["refused"] = "Touch ID: " + err.Error()
			record(e.log, "vault.exec", name, err, detail)
			to.sendJSON('a', execAnswer{Error: "Touch ID wasn't approved"})
			return
		}
	}
	e.mu.Lock()
	v, open := e.vms[name]
	e.mu.Unlock()
	if !open {
		refuse(name, fmt.Sprintf("vault %q locked meanwhile", name))
		return
	}
	release, ok := v.Acquire()
	if !ok {
		refuse(name, "too many connections to this vault at once")
		return
	}
	defer release()
	vc, err := v.Exec()
	if err != nil {
		refuse(name, "the vault didn't answer: "+err.Error())
		return
	}
	defer vc.Close()
	env := map[string]string{}
	for k, val := range h.Env {
		if streamEnvAllow[k] {
			env[k] = val
		}
	}
	vw := &framer{w: vc}
	vw.sendJSON('i', execInitMsg{Argv: append([]string{tool}, h.Args...), TTY: h.TTY, Rows: h.Rows, Cols: h.Cols, Term: h.Term, Env: env})
	to.sendJSON('a', ans)

	go func() { // shim → vault
		for {
			t, b, err := readFrameFrom(br)
			if err != nil {
				vc.Close() // the shim went away: the vault hangs the command up
				return
			}
			switch t {
			case 'd', 'e', 'w', 's':
				if vw.send(t, b) != nil {
					return
				}
			}
		}
	}()

	red := map[byte]*tokenRedactor{'o': {}, 'r': {}}
	flush := func(f func(*tokenRedactor) []byte) {
		for _, k := range []byte{'o', 'r'} {
			if out := f(red[k]); len(out) > 0 {
				to.send(k, out)
			}
		}
	}
	vr := bufio.NewReaderSize(vc, 64<<10)
	var outBytes int64
	urls, refusedURLs := 0, 0
	for {
		vc.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
		t, b, err := readFrameFrom(vr)
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			flush((*tokenRedactor).quiet)
			continue
		}
		if err != nil {
			detail["error"] = "the vault closed the command"
			break
		}
		switch t {
		case 'o', 'r':
			outBytes += int64(len(b))
			if out := red[t].feed(b); len(out) > 0 {
				to.send(t, out)
			}
		case 'u':
			if okURL(string(b), st.URLHosts) {
				urls++
				to.send('u', b)
			} else {
				refusedURLs++
				detail["refused url"] = string(b)
			}
		case 'x':
			flush((*tokenRedactor).flush)
			var ex struct {
				Code int `json:"code"`
			}
			json.Unmarshal(b, &ex)
			detail["exit"] = strconv.Itoa(ex.Code)
			detail["bytes out"] = strconv.FormatInt(outBytes, 10)
			detail["duration"] = time.Since(t0).Round(time.Millisecond).String()
			if urls > 0 {
				detail["urls opened"] = strconv.Itoa(urls)
			}
			record(e.log, "vault.exec", name, nil, detail) // before the shim exits
			to.send('x', b)
			return
		}
	}
	record(e.log, "vault.exec", name, errors.New(detail["error"]), detail)
}
