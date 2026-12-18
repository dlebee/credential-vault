// cv is the credential-vault command line.
package main

import (
	"bufio"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dlebee/credential-vault/src/core/audit"
	"github.com/dlebee/credential-vault/src/core/keystore"
	"github.com/dlebee/credential-vault/src/core/recovery"
	"github.com/dlebee/credential-vault/src/core/vault"
	"github.com/dlebee/credential-vault/src/platform"
	"golang.org/x/term"
)

const usage = `cv: credential vaults sealed behind Touch ID

Usage:
  cv init                           first run: make and confirm your 12-word recovery phrase
  cv create <vault> [--provider azure-cli] [--provider kube-context] [--window 10m]
  cv unlock <vault> [--for 10m]     Touch ID, then open the vault for a while
  cv lock <vault>                   close the window now
  cv status                         list vaults and their windows
  cv destroy <vault> --yes          delete a vault (no Touch ID needed)
  cv recover                        after a fingerprint change: type your recovery phrase,
                                    and every vault gets a new Touch ID key
  cv audit [verify]                 show or check the activity log
  cv mcp --token-file <path>        MCP server over stdio for a paired client (see docs/mcp.md)

Milestone 1: vaults hold a Touch ID-sealed disk key. The VM, the shell and
the providers come next; see docs/architecture.md.
`

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func main() {
	if t := streamedTool(os.Args[0]); t != "" {
		// ~/.cv/bin/gh: run gh in the vault that has it (ghshim.go).
		os.Exit(runShim(t, os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
	}
	if len(os.Args) < 2 {
		fmt.Print(usage)
		os.Exit(2)
	}
	if os.Args[1] == "mcp" {
		// The MCP launcher Claude starts over stdio: no keystore, no Touch
		// ID, nothing written. It relays to the engine's mcp.sock.
		os.Exit(runLauncher(os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
	}
	if os.Args[1] == "mcpb-build" {
		// For the claude-desktop-extension release: the extension file.
		os.Exit(runMCPBBuild(os.Args[2:]))
	}
	vault.Use(platform.KeyStore())
	if err := os.MkdirAll(vault.Home(), 0o700); err != nil {
		die(err)
	}
	log := audit.Log{Path: filepath.Join(vault.Home(), "audit.log")}
	cmd, args := os.Args[1], os.Args[2:]

	switch cmd {
	case "create":
		fs := flag.NewFlagSet("create", flag.ExitOnError)
		var providers multi
		fs.Var(&providers, "provider", "provider to put in the vault (repeatable)")
		window := fs.Duration("window", 10*time.Minute, "default unlock window")
		name := parse(fs, args)
		cfg, err := vault.Create(name, providers, *window)
		record(log, "vault.create", name, err, map[string]string{"providers": providers.String()})
		check(err)
		fmt.Printf("Created vault %s. Its key is in the Secure Enclave and only Touch ID can use it.\n", cfg.Name)
		fmt.Println("Your recovery phrase covers it too.")

	case "init":
		check(runInit(log))

	case "recover":
		phrase, err := readSecret("Recovery phrase (12 words): ")
		check(err)
		names, err := vault.RecoverAll(phrase)
		record(log, "vault.recover", strings.Join(names, ","), err, nil)
		check(err)
		fmt.Printf("Recovered %d vault(s): %s\n", len(names), strings.Join(names, ", "))
		fmt.Println("Each has a new Touch ID key for your current fingerprints. Your recovery phrase stays the same.")

	case "unlock":
		fs := flag.NewFlagSet("unlock", flag.ExitOnError)
		d := fs.Duration("for", 0, "how long to keep it open (default: the vault's window)")
		name := parse(fs, args)
		until, err := vault.Unlock(name, *d, "you, in Terminal")
		var detail map[string]string
		if err == nil {
			detail = map[string]string{"until": until.Format(time.RFC3339)}
		}
		record(log, "vault.unlock", name, err, detail)
		check(err)
		fmt.Printf("Vault %s is open until %s.\n", name, until.Local().Format("15:04:05"))

	case "lock":
		name := parse(flag.NewFlagSet("lock", flag.ExitOnError), args)
		err := vault.Lock(name)
		record(log, "vault.lock", name, err, nil)
		check(err)
		fmt.Printf("Vault %s is locked.\n", name)

	case "destroy":
		fs := flag.NewFlagSet("destroy", flag.ExitOnError)
		yes := fs.Bool("yes", false, "confirm: the vault and its credentials are gone for good")
		name := parse(fs, args)
		if !*yes {
			die(fmt.Errorf("destroying %s can't be undone; run again with --yes", name))
		}
		err := vault.Destroy(name)
		record(log, "vault.destroy", name, err, nil)
		check(err)
		fmt.Printf("Vault %s destroyed.\n", name)

	case "status":
		list, err := vault.List()
		check(err)
		if !vault.Initialized() {
			fmt.Println("Not set up yet. Start with: cv init")
			return
		}
		if len(list) == 0 {
			fmt.Println("No vaults yet. Create one with: cv create <name> --provider azure-cli --provider kube-context")
			return
		}
		for _, s := range list {
			state := "locked"
			if s.Open() {
				state = fmt.Sprintf("open, %s left", time.Until(s.OpenUntil).Round(time.Second))
			}
			fmt.Printf("%-16s %-22s %s\n", s.Name, state, strings.Join(s.Providers, ", "))
		}

	case "audit":
		if len(args) > 0 && args[0] == "verify" {
			n, err := log.Verify()
			if err != nil {
				die(fmt.Errorf("audit log check FAILED after %d good entries: %w", n, err))
			}
			fmt.Printf("Audit log OK: %d entries, chain intact.\n", n)
			return
		}
		es, err := log.Read()
		check(err)
		for _, e := range es {
			fmt.Printf("%4d  %s  %-14s %-8s %-6s %s\n", e.Seq, e.Time.Local().Format("2006-01-02 15:04:05"), e.Event, e.Vault, e.Result, e.Actor)
		}

	case "shell":
		check(runShell(parse(flag.NewFlagSet("shell", flag.ExitOnError), args)))

	case "engine":
		runEngine(os.Stdin, os.Stdout, log, platform.StartVault)

	case "help", "-h", "--help":
		fmt.Print(usage)

	default:
		fmt.Print(usage)
		os.Exit(2)
	}
}

// runInit is the first-run wizard: make the recovery phrase, show it once,
// and make the user prove they wrote it down before anything is saved.
func runInit(log audit.Log) error {
	if vault.Initialized() {
		return errors.New("already set up on this Mac (cv status lists your vaults)")
	}
	phrase, err := recovery.NewPhrase()
	if err != nil {
		return err
	}
	ws := recovery.Words(phrase)
	fmt.Println("Welcome to credential-vault.")
	fmt.Println()
	fmt.Println("First, your recovery phrase. If your fingerprints ever change, these 12")
	fmt.Println("words bring back every vault on this Mac. They open vaults WITHOUT Touch ID,")
	fmt.Println("so write them on paper or in a password manager on your phone, not on this Mac.")
	fmt.Println("They're shown once and never stored.")
	fmt.Println()
	if _, err := readLine("Press Enter to show the words (make sure no one is watching)..."); err != nil {
		return err
	}
	fmt.Println()
	for i := 0; i < 12; i += 3 {
		fmt.Printf("    %2d. %-10s %2d. %-10s %2d. %-10s\n", i+1, ws[i], i+2, ws[i+1], i+3, ws[i+2])
	}
	fmt.Println()
	if _, err := readLine("Write them down, then press Enter. The words will be cleared from the screen..."); err != nil {
		return err
	}
	if term.IsTerminal(int(os.Stdout.Fd())) {
		fmt.Print("\033[2J\033[3J\033[H") // clear screen and scrollback
	}
	fmt.Println("Check your backup: type two words from your copy, not from memory.")
	a, b := pickTwo()
	for _, i := range []int{a, b} {
		got, err := readSecret(fmt.Sprintf("Word #%d: ", i+1))
		if err != nil {
			return err
		}
		if strings.ToLower(strings.TrimSpace(got)) != ws[i] {
			record(log, "setup.init", "", errors.New("backup check failed"), nil)
			return errors.New("that word doesn't match. Nothing was saved: run cv init again and you'll get a new phrase")
		}
	}
	if err := vault.Init(phrase); err != nil {
		return err
	}
	record(log, "setup.init", "", nil, nil)
	fmt.Println()
	fmt.Println("Both match. You're set up.")
	fmt.Println("Next: cv create dev --provider azure-cli --provider kube-context")
	return nil
}

func pickTwo() (int, int) {
	var b [2]byte
	rand.Read(b[:])
	a := int(b[0]) % 12
	c := int(b[1]) % 11
	if c >= a {
		c++
	}
	if a > c {
		a, c = c, a
	}
	return a, c
}

var stdin = bufio.NewReader(os.Stdin)

func readLine(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	line, err := stdin.ReadString('\n')
	if err != nil && line == "" {
		return "", errors.New("input ended")
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// readSecret reads from a hidden prompt, or one line of standard input when
// that isn't a terminal. Secrets are never taken from the command line.
func readSecret(prompt string) (string, error) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprint(os.Stderr, prompt)
		b, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		return string(b), err
	}
	return readLine(prompt)
}

// parse takes "<vault> [flags]" in either order and returns the vault name.
func parse(fs *flag.FlagSet, args []string) string {
	var name string
	var rest []string
	for i := 0; i < len(args); i++ {
		if !strings.HasPrefix(args[i], "-") && name == "" {
			name = args[i]
			continue
		}
		rest = append(rest, args[i])
	}
	fs.Parse(rest)
	if name == "" && fs.NArg() > 0 {
		name = fs.Arg(0)
	}
	if name == "" {
		die(errors.New("missing vault name"))
	}
	return name
}

func record(l audit.Log, event, name string, err error, detail map[string]string) {
	recordAs(l, "you", event, name, err, detail)
}

// recordAs is record for another actor, such as "agent:Claude Code" for a
// paired MCP client.
func recordAs(l audit.Log, actor, event, name string, err error, detail map[string]string) {
	res := "ok"
	if err != nil {
		res = "error"
		if errors.Is(err, keystore.ErrDenied) {
			res = "denied"
		} else if errors.Is(err, vault.ErrWrongPhrase) {
			res = "denied"
		} else if errors.Is(err, keystore.ErrInvalidated) {
			res = "invalidated"
		} else if errors.Is(err, keystore.ErrCancelled) {
			res = "withdrawn"
		}
		if detail == nil {
			detail = map[string]string{}
		}
		detail["error"] = err.Error()
	}
	if _, aerr := l.Append(audit.Entry{Actor: actor, Event: event, Vault: name, Result: res, Detail: detail}); aerr != nil {
		fmt.Fprintln(os.Stderr, "warning: could not write audit log:", aerr)
	}
}

func check(err error) {
	if err != nil {
		die(err)
	}
}

func die(err error) {
	fmt.Fprintln(os.Stderr, "cv:", err)
	os.Exit(1)
}
