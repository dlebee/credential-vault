package engine

import (
	"bytes"
	"cmp"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"github.com/dlebee/credential-vault/core/device"
	"github.com/dlebee/credential-vault/core/sshhost"
	"github.com/dlebee/credential-vault/core/statemac"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// The SSH plugin's "Use on this Mac" hookup: for the servers the person chose,
// ssh asks the vault's agent for a login and offers the one key chosen for the
// server. Every other server, and the agent they use for it, is left alone.
//
// The app writes one config for all vaults, and the public halves of the keys
// beside it. One marked line at the top of ~/.ssh/config includes it: of two
// settings ssh takes the first. The plugin sends names and keys, never text
// for the config: an ssh config can run programs.
//
// The switch is on when the app's record, <root>/ssh/<vault>.json,
// says so and carries a MAC, and the app itself tells the daemon. Taking the
// line out of ~/.ssh/config by hand turns it off too.

const (
	sshPlugin    = "ssh"
	sshDaemon    = "agent"
	sshRecordMAC = "ssh on the computer"
	sshMaxHosts  = 128
	sshBegin     = "# >>> credential-vault: ssh keys in your vaults (the app adds and removes this block)"
)

var sshKeyNameRE = regexp.MustCompile(`^[a-z0-9]([-a-z0-9._]{0,30}[a-z0-9])?$`)

// sshHost is a server and the key it takes.
type sshHost struct {
	Host   string `json:"host"`
	Key    string `json:"key"`    // the key's name in the vault
	Public string `json:"public"` // its public half
}

type sshRecord struct {
	Hosts []sshHost `json:"hosts"`
	// ID is of the approval. The vault keeps it too, so a record that is put
	// back after the switch went off does not turn it on again.
	ID  string `json:"id"`
	MAC string `json:"mac,omitempty"`
}

func (e *Engine) sshRecordPath(vault string) string {
	return filepath.Join(e.root, "ssh", vault+".json")
}

func (e *Engine) sshMAC(vault, id string, hosts []sshHost) (string, error) {
	if e.keys == nil {
		return "", nil
	}
	fields := []string{sshRecordMAC, vault, id}
	for _, h := range hosts {
		fields = append(fields, h.Host, h.Key, h.Public)
	}
	return e.keys.Sum(sshRecordMAC, statemac.Fields(fields...))
}

// sshHosts are the servers the vault's switch is on with, or false when it is
// off. Before an unlock has put the state key in memory a record cannot be
// checked: the error is statemac.ErrNoKey then.
func (e *Engine) sshHosts(vault string) ([]sshHost, bool, error) {
	rec, on, err := e.sshRecord(vault)
	return rec.Hosts, on, err
}

func (e *Engine) sshRecord(vault string) (sshRecord, bool, error) {
	raw, err := os.ReadFile(e.sshRecordPath(vault))
	var rec sshRecord
	if err != nil || len(raw) > 1<<20 || json.Unmarshal(raw, &rec) != nil || sshCheck(rec.Hosts) != nil {
		return sshRecord{}, false, nil
	}
	mac, err := e.sshMAC(vault, rec.ID, rec.Hosts)
	if err != nil {
		return rec, false, err
	}
	if !hmac.Equal([]byte(mac), []byte(rec.MAC)) {
		return sshRecord{}, false, nil
	}
	return rec, true, nil
}

func (e *Engine) setSSHHosts(vault, id string, hosts []sshHost) error {
	mac, err := e.sshMAC(vault, id, hosts)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(sshRecord{Hosts: hosts, ID: id, MAC: mac})
	if err != nil {
		return err
	}
	return hookupWrite(e.sshRecordPath(vault), raw)
}

// sshVaults are the vaults with a record of the switch.
func (e *Engine) sshVaults() []string {
	found, _ := filepath.Glob(filepath.Join(e.root, "ssh", "*.json"))
	var out []string
	for _, f := range found {
		out = append(out, strings.TrimSuffix(filepath.Base(f), ".json"))
	}
	return out
}

// sshCheck passes only what can stand in an ssh config. Names that differ in
// capitals only are one server.
func sshCheck(hosts []sshHost) error {
	if len(hosts) > sshMaxHosts {
		return errors.New("too many servers")
	}
	seen := map[string]bool{}
	for _, h := range hosts {
		if !sshhost.Valid(h.Host) || !sshKeyNameRE.MatchString(h.Key) || seen[strings.ToLower(h.Host)] {
			return errors.New("a server or key that ssh's config cannot have")
		}
		if !sshPublicOK(h.Public) {
			return errors.New("a public key in another form")
		}
		seen[strings.ToLower(h.Host)] = true
	}
	return nil
}

// sshPublicOK reports whether s is a public key as the plugin writes it: its
// type and its bytes in base64, which start with the type again. Nothing else,
// such as options or a comment, may be there.
func sshPublicOK(s string) bool {
	kind, text, _ := strings.Cut(s, " ")
	blob, err := base64.StdEncoding.DecodeString(text)
	return err == nil && len(s) <= 8<<10 && slices.Contains(sshKeyTypes, kind) && base64.StdEncoding.EncodeToString(blob) == text &&
		bytes.HasPrefix(blob, append(binary.BigEndian.AppendUint32(nil, uint32(len(kind))), kind...))
}

var sshKeyTypes = []string{"ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"}

// sshDir is where the app keeps the config and the public keys. Windows' ssh
// takes a config only from the person or an administrator, so there it is in
// their own folder, one per data folder of the app.
func (e *Engine) sshDir(home string) string {
	if runtime.GOOS != "windows" {
		return filepath.Join(e.root, "ssh")
	}
	return filepath.Join(home, ".ssh", "credential-vault-"+sshTag(e.root))
}

func sshTag(path string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(filepath.ToSlash(path))))
	return hex.EncodeToString(sum[:8])
}

func (e *Engine) sshSocket(vault string) string {
	return filepath.Join(e.root, "sockets", vault, sshPlugin, "agent.sock")
}

// sshAgent is the address of the vault's agent, as ssh takes it.
func (e *Engine) sshAgent(vault string) string {
	if e.agentPipe == nil {
		return e.sshSocket(vault)
	}
	return "//./pipe/" + e.sshPipe(vault)
}

func (e *Engine) sshPipe(vault string) string {
	return "credential-vault-ssh-" + vault + "-" + sshTag(e.sshSocket(vault))
}

// sshBlock is the line in the person's own config.
func (e *Engine) sshBlock(home string) rcBlock {
	line := `Include "` + filepath.ToSlash(filepath.Join(e.sshDir(home), "config")) + `"`
	return rcBlock{file: filepath.Join(home, ".ssh", "config"), begin: sshBegin, line: line, ours: line, top: true}
}

// sshConfig is the app's config for the servers of every vault that is on.
// Each server is in one block: a *. pattern leaves out what another block has.
// Match originalhost is Host that takes capitals and small letters as the same.
func (e *Engine) sshConfig(home string, on map[string][]sshHost) (string, error) {
	type entry struct {
		sshHost
		vault string
	}
	var all []entry
	for _, vault := range slices.Sorted(maps.Keys(on)) {
		for _, h := range on[vault] {
			all = append(all, entry{h, vault})
		}
	}
	slices.SortStableFunc(all, func(a, b entry) int { return cmp.Compare(a.Host, b.Host) })
	usable := func(p string) error {
		if strings.ContainsAny(p, "\"%$*?[]\n\r\t\\") {
			return errors.New("the app's data folder has a character in its name that ssh's config cannot have: " + p)
		}
		return nil
	}
	if err := usable(filepath.ToSlash(e.sshDir(home))); err != nil {
		return "", err
	}
	text := "# Written by Credential Vault. Change it in a vault's SSH tab, not here.\n"
	for _, h := range all {
		agent, key := e.sshAgent(h.vault), filepath.ToSlash(filepath.Join(e.sshDir(home), "keys", h.vault, h.Key))
		if err := errors.Join(usable(agent), usable(key)); err != nil {
			return "", err
		}
		text += "\nMatch originalhost \"" + h.Host
		for _, other := range all {
			if sshhost.Covers(h.Host, other.Host) {
				text += ",!" + other.Host
			}
		}
		text += "\"\n\tIdentityAgent \"" + agent + "\"\n\tIdentityFile \"" + key + "\"\n\tIdentitiesOnly yes\n\tForwardAgent no\n"
	}
	return text, nil
}

// sshApply writes the files for the vaults that are on, and with none left
// takes everything out.
func (e *Engine) sshApply(home string, on map[string][]sshHost) error {
	dir, block := e.sshDir(home), e.sshBlock(home)
	if len(on) == 0 {
		return e.inHome(func() error {
			err := block.remove()
			if fi, no := os.Lstat(dir); no != nil || !fi.IsDir() {
				return err // a link there is not the app's, nor what it leads to
			}
			err = errors.Join(err, os.RemoveAll(filepath.Join(dir, "keys")), hookupRemove(filepath.Join(dir, "config")))
			_ = os.Remove(dir) // only when nothing else is in it
			return err
		})
	}
	text, err := e.sshConfig(home, on)
	if err != nil {
		return err
	}
	keep := map[string]string{}
	for vault, hosts := range on {
		for _, h := range hosts {
			keep[filepath.Join(dir, "keys", vault, h.Key+".pub")] = h.Public + " " + vault + "/" + h.Key + "\n"
		}
	}
	return e.inHome(func() error {
		// ssh takes no config that others can change, and what is made in the
		// folder has the folder's rights on Windows.
		if err := errors.Join(os.MkdirAll(filepath.Dir(dir), 0o700), privateDir(dir, "config", "config.tmp", "keys")); err != nil {
			return err
		}
		for path, public := range keep {
			if err := hookupWrite(path, []byte(public)); err != nil {
				return err
			}
		}
		if err := hookupWrite(filepath.Join(dir, "config"), []byte(text)); err != nil {
			return err
		}
		if err := block.add(); err != nil {
			return err
		}
		// Keys no server uses any more.
		_ = filepath.WalkDir(filepath.Join(dir, "keys"), func(path string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() && keep[path] == "" {
				_ = os.Remove(path)
			}
			return nil
		})
		return nil
	})
}

// sshOthers are the servers of the other vaults that are on.
func (e *Engine) sshOthers(vault string) map[string][]sshHost {
	out := map[string][]sshHost{}
	for _, v := range e.sshVaults() {
		if v == vault {
			continue
		}
		if hosts, on, err := e.sshHosts(v); on || errors.Is(err, statemac.ErrNoKey) {
			out[v] = hosts
		}
	}
	return out
}

func (e *Engine) sshMacHookup(vault, home string, p macHookupParams, req protocol.Request, approve func(reason string) error, tell func(switchWord) (bool, error)) (json.RawMessage, error) {
	fail := func(err error) (json.RawMessage, error) {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, err.Error())
	}
	if err := sshCheck(p.Hosts); err != nil {
		return marshalResp(req.ID, nil, protocol.CodeInvalidParams, "invalid macHookup params: "+err.Error())
	}
	e.sshMu.Lock()
	defer e.sshMu.Unlock()
	block := e.sshBlock(home)
	file := tildePath(block.file, home)
	rec, on, err := e.sshRecord(vault)
	if err != nil {
		return fail(err)
	}
	turnOff := func() error {
		// The daemon first. If it does not hear this it still has the id of the
		// approval, so the switch is still on and is shown so.
		if _, err := e.sshTell(vault, switchWord{}, tell); err != nil {
			return fmt.Errorf("the vault did not answer, so the switch is still on. Lock the vault, unlock it and try again: %w", err)
		}
		return e.sshOff(vault, home)
	}
	if on {
		state := ""
		if err := e.inHome(func() error { state = block.state(); return nil }); err != nil {
			return fail(err)
		}
		if state != "on" {
			// The person took the line out themselves.
			if err := turnOff(); err != nil {
				return fail(err)
			}
			on = false
		} else if p.Op != "off" {
			// Whatever is wrong with a new server, the ones there go on.
			held, err := e.sshTell(vault, switchWord{On: true, ID: rec.ID}, tell)
			if err != nil {
				return fail(err)
			}
			if !held { // a record from before the person switched off
				if err := turnOff(); err != nil {
					return fail(err)
				}
				on = false
			}
		}
	}
	if _, err := os.Lstat(e.sshRecordPath(vault)); err == nil && !on && p.Op == "sync" {
		p.Op = "off" // a record that does not hold: take out what is left of it
	}
	others := e.sshOthers(vault)
	switch p.Op {
	case "on", "sync":
		if p.Op == "sync" && !on {
			break
		}
		for v, theirs := range others {
			for _, h := range p.Hosts {
				if slices.ContainsFunc(theirs, func(o sshHost) bool { return strings.EqualFold(o.Host, h.Host) }) {
					return fail(fmt.Errorf("%s already logs in with a key of vault %s. Take it out there first", h.Host, v))
				}
			}
		}
		if !on {
			programs := "ssh, git"
			if e.agentPipe != nil {
				programs = "ssh" // Git for Windows has an ssh of its own
			}
			if err := approve(fmt.Sprintf("Let "+programs+" and other programs on "+device.This+" log in with the SSH keys of vault %s while it is open, also keys you add later: the app adds one line to %s.", vault, file)); err != nil {
				return fail(err)
			}
		}
		if !on {
			rec.ID = rand.Text()
		}
		others[vault] = p.Hosts
		err := e.sshApply(home, others)
		if err == nil {
			err = e.setSSHHosts(vault, rec.ID, p.Hosts)
		}
		if err != nil {
			if !on {
				delete(others, vault)
				err = errors.Join(err, e.sshApply(home, others))
			}
			return fail(err)
		}
		if !on {
			e.auditHookup(vault, sshPlugin, "on", file)
			held, err := e.sshTell(vault, switchWord{On: true, ID: rec.ID, New: true}, tell)
			if err == nil && !held {
				err = errors.New("the vault did not take the switch")
			}
			if err != nil {
				// When the vault hears nothing now, the next sync settles it.
				if off := turnOff(); off != nil {
					err = off
				}
				return fail(err)
			}
		}
		on = true
	case "off":
		if err := turnOff(); err != nil {
			return fail(err)
		}
		on = false
	default:
		return marshalResp(req.ID, nil, protocol.CodeInvalidParams, "op must be on, sync or off")
	}
	state := "off"
	if on {
		state = "on"
	} else if p.Op == "sync" {
		if _, err := e.sshTell(vault, switchWord{}, tell); err != nil {
			return fail(err)
		}
	}
	return marshalResp(req.ID, map[string]any{"state": state, "file": file, "agent": e.sshAgent(vault), "ssh": e.systemSSH}, 0, "")
}

// sshTell gives the daemon the state of the switch, and opens or closes the
// pipe in front of it. It returns the state the daemon has now.
func (e *Engine) sshTell(vault string, word switchWord, tell func(switchWord) (bool, error)) (bool, error) {
	held, err := tell(word)
	if e.agentPipe != nil {
		err = errors.Join(err, e.agentPipe(e.sshPipe(vault), e.sshSocket(vault), word.On && held))
	}
	return held, err
}

// sshOff removes the record and what ssh has of the vault. The caller holds
// sshMu.
func (e *Engine) sshOff(vault, home string) error {
	others := e.sshOthers(vault)
	_, err := os.Lstat(e.sshRecordPath(vault))
	there := err == nil
	if !there {
		state := "off"
		_ = e.inHome(func() error { state = e.sshBlock(home).state(); return nil })
		if state == "off" || len(others) > 0 {
			return nil
		}
	}
	err = errors.Join(e.sshApply(home, others), hookupRemove(e.sshRecordPath(vault)))
	_ = os.Remove(filepath.Join(e.root, "ssh")) // when it is empty
	if there && err == nil {
		e.auditHookup(vault, sshPlugin, "off", tildePath(e.sshBlock(home).file, home))
	}
	return err
}

// sshHookupDrop turns the switch off because the SSH plugin or the vault
// itself is being removed.
func (e *Engine) sshHookupDrop(vault string) error {
	home, err := e.hookupHome()
	if err != nil {
		return err
	}
	e.sshMu.Lock()
	defer e.sshMu.Unlock()
	gone := func(switchWord) (bool, error) { return false, nil } // the daemon
	_, err = e.sshTell(vault, switchWord{}, gone)
	return errors.Join(err, e.sshOff(vault, home))
}
