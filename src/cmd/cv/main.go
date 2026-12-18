// cv is the credential-vault command line.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dlebee/credential-vault/src/core/audit"
	"github.com/dlebee/credential-vault/src/core/recovery"
	"github.com/dlebee/credential-vault/src/core/vault"
	"github.com/dlebee/credential-vault/src/macos/enclave"
	"golang.org/x/term"
)

const usage = `cv: credential vaults sealed behind Touch ID

Usage:
  cv create <vault> [--provider azure-cli] [--provider kube-context] [--window 10m] [--no-recovery]
  cv unlock <vault> [--for 10m]     Touch ID, then open the vault for a while
  cv lock <vault>                   close the window now
  cv status                         list vaults and their windows
  cv destroy <vault> --yes          delete a vault (no Touch ID needed)
  cv recover <vault>                after a fingerprint change: open with the recovery
                                    code, get a new Touch ID key and a new code
  cv audit [verify]                 show or check the activity log

Milestone 1: vaults hold a Touch ID-sealed disk key. The VM, the shell and
the providers come next; see docs/architecture.md.
`

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func main() {
	if len(os.Args) < 2 {
		fmt.Print(usage)
		os.Exit(2)
	}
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
		noRec := fs.Bool("no-recovery", false, "no recovery code: a fingerprint change destroys the vault")
		name := parse(fs, args)
		cfg, code, err := vault.Create(name, providers, *window, !*noRec)
		record(log, "vault.create", name, err, map[string]string{"providers": providers.String(), "recovery": fmt.Sprint(!*noRec)})
		check(err)
		fmt.Printf("Created vault %s. Its key is in the Secure Enclave and only Touch ID can use it.\n", cfg.Name)
		if code != "" {
			showCode(code)
		}

	case "recover":
		name := parse(flag.NewFlagSet("recover", flag.ExitOnError), args)
		code, err := readCode(name)
		check(err)
		newCode, err := vault.Recover(name, code)
		record(log, "vault.recover", name, err, nil)
		check(err)
		fmt.Printf("Vault %s recovered. It has a new Touch ID key for your current fingerprints.\n", name)
		fmt.Println("Your old recovery code no longer works.")
		showCode(newCode)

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

	case "help", "-h", "--help":
		fmt.Print(usage)

	default:
		fmt.Print(usage)
		os.Exit(2)
	}
}

func showCode(code string) {
	fmt.Println()
	fmt.Println("Recovery code (shown once, never stored):")
	fmt.Println()
	fmt.Println("    " + code)
	fmt.Println()
	fmt.Println("Keep it off this Mac: on paper, or in a password manager on your phone.")
	fmt.Println("It opens the vault without Touch ID, so treat it like a key.")
}

// readCode reads the recovery code from a hidden prompt, or from one line of
// standard input when that isn't a terminal. Never from the command line.
func readCode(name string) (string, error) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprintf(os.Stderr, "Recovery code for %s: ", name)
		b, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		return string(b), err
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return "", errors.New("no recovery code given")
	}
	return line, nil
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
	res := "ok"
	if err != nil {
		res = "error"
		if errors.Is(err, enclave.ErrDenied) {
			res = "denied"
		} else if errors.Is(err, recovery.ErrWrongCode) {
			res = "denied"
		} else if errors.Is(err, enclave.ErrInvalidated) {
			res = "invalidated"
		}
		if detail == nil {
			detail = map[string]string{}
		}
		detail["error"] = err.Error()
	}
	if _, aerr := l.Append(audit.Entry{Actor: "you", Event: event, Vault: name, Result: res, Detail: detail}); aerr != nil {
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
