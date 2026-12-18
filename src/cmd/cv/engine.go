package main

// The engine: the app runs `cv engine` once and talks to it with one JSON
// object per line on stdin/stdout. Secrets (the recovery phrase) only cross
// this private pipe between the app and its own engine, never argv or disk.

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/dlebee/credential-vault/src/core/audit"
	"github.com/dlebee/credential-vault/src/core/keystore"
	"github.com/dlebee/credential-vault/src/core/recovery"
	"github.com/dlebee/credential-vault/src/core/vault"
)

type request struct {
	ID        int      `json:"id"`
	Op        string   `json:"op"`
	Vault     string   `json:"vault,omitempty"`
	Providers []string `json:"providers,omitempty"`
	Minutes   int      `json:"minutes,omitempty"`
	Answers   []string `json:"answers,omitempty"`
	Phrase    string   `json:"phrase,omitempty"`
}

type vaultInfo struct {
	Name      string    `json:"name"`
	Providers []string  `json:"providers"`
	Open      bool      `json:"open"`
	OpenUntil time.Time `json:"openUntil,omitempty"`
	Window    int       `json:"windowMinutes"`
}

type response struct {
	ID          int           `json:"id"`
	OK          bool          `json:"ok"`
	Error       string        `json:"error,omitempty"`
	Kind        string        `json:"kind,omitempty"` // denied, invalidated, wrong-phrase, error
	Initialized bool          `json:"initialized,omitempty"`
	Vaults      []vaultInfo   `json:"vaults,omitempty"`
	Words       []string      `json:"words,omitempty"`
	Check       []int         `json:"check,omitempty"` // 1-based word numbers to confirm
	Until       time.Time     `json:"until,omitempty"`
	Recovered   []string      `json:"recovered,omitempty"`
	Audit       []audit.Entry `json:"audit,omitempty"`
}

const appRequester = "the credential-vault app"

func runEngine(in io.Reader, out io.Writer, log audit.Log) {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64*1024), 64*1024)
	enc := json.NewEncoder(out)
	var pendingPhrase string
	var pendingCheck []int

	for sc.Scan() {
		var req request
		if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
			enc.Encode(response{Error: "bad request", Kind: "error"})
			continue
		}
		res := response{ID: req.ID}
		fail := func(err error) {
			res.OK, res.Error, res.Kind = false, err.Error(), kindOf(err)
		}
		switch req.Op {
		case "status":
			res.OK, res.Initialized = true, vault.Initialized()
			list, err := vault.List()
			if err != nil {
				fail(err)
				break
			}
			for _, s := range list {
				vi := vaultInfo{Name: s.Name, Providers: s.Providers, Open: s.Open(), Window: int(s.Window.Minutes())}
				if vi.Open {
					vi.OpenUntil = s.OpenUntil
				}
				res.Vaults = append(res.Vaults, vi)
			}

		case "init-begin":
			if vault.Initialized() {
				fail(errors.New("already set up on this Mac"))
				break
			}
			p, err := recovery.NewPhrase()
			if err != nil {
				fail(err)
				break
			}
			a, b := pickTwo()
			pendingPhrase, pendingCheck = p, []int{a + 1, b + 1}
			res.OK, res.Words, res.Check = true, recovery.Words(p), pendingCheck

		case "init-confirm":
			if pendingPhrase == "" {
				fail(errors.New("start setup first"))
				break
			}
			ws := recovery.Words(pendingPhrase)
			match := len(req.Answers) == 2
			for i := 0; match && i < 2; i++ {
				match = strings.ToLower(strings.TrimSpace(req.Answers[i])) == ws[pendingCheck[i]-1]
			}
			if !match {
				pendingPhrase, pendingCheck = "", nil
				err := errors.New("that word doesn't match your copy. Nothing was saved; you'll get a new phrase")
				record(log, "setup.init", "", err, map[string]string{"via": "app"})
				fail(err)
				break
			}
			err := vault.Init(pendingPhrase)
			pendingPhrase, pendingCheck = "", nil
			record(log, "setup.init", "", err, map[string]string{"via": "app"})
			if err != nil {
				fail(err)
				break
			}
			res.OK = true

		case "create":
			m := req.Minutes
			if m <= 0 {
				m = 10
			}
			_, err := vault.Create(req.Vault, req.Providers, time.Duration(m)*time.Minute)
			record(log, "vault.create", req.Vault, err, map[string]string{"providers": strings.Join(req.Providers, ","), "via": "app"})
			if err != nil {
				fail(err)
				break
			}
			res.OK = true

		case "unlock":
			until, err := vault.Unlock(req.Vault, time.Duration(req.Minutes)*time.Minute, appRequester)
			var d map[string]string
			if err == nil {
				d = map[string]string{"until": until.Format(time.RFC3339)}
			}
			record(log, "vault.unlock", req.Vault, err, d)
			if err != nil {
				fail(err)
				break
			}
			res.OK, res.Until = true, until

		case "lock":
			err := vault.Lock(req.Vault)
			record(log, "vault.lock", req.Vault, err, nil)
			if err != nil {
				fail(err)
				break
			}
			res.OK = true

		case "destroy":
			err := vault.Destroy(req.Vault)
			record(log, "vault.destroy", req.Vault, err, nil)
			if err != nil {
				fail(err)
				break
			}
			res.OK = true

		case "recover":
			names, err := vault.RecoverAll(req.Phrase)
			record(log, "vault.recover", strings.Join(names, ","), err, map[string]string{"via": "app"})
			if err != nil {
				fail(err)
				break
			}
			res.OK, res.Recovered = true, names

		case "audit":
			es, err := log.Read()
			if err != nil {
				fail(err)
				break
			}
			if n, verr := log.Verify(); verr != nil {
				fail(fmt.Errorf("audit log check failed after %d entries: %w", n, verr))
				break
			}
			res.OK, res.Audit = true, es

		default:
			fail(fmt.Errorf("unknown op %q", req.Op))
		}
		enc.Encode(res)
	}
}

func kindOf(err error) string {
	switch {
	case errors.Is(err, keystore.ErrDenied):
		return "denied"
	case errors.Is(err, keystore.ErrInvalidated):
		return "invalidated"
	case errors.Is(err, vault.ErrWrongPhrase):
		return "wrong-phrase"
	}
	return "error"
}
