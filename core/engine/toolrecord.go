package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/statemac"
)

// What a vault installed is checked against what the app saw it install.
//
// When a tool or a runtime layer is installed, the vault answers with the
// digest of the list of files it unpacked. The app keeps that digest here,
// outside the vault, and sends it with every later "is it installed?"
// question; the vault's agent then reads the files again and answers yes
// only when they are the ones on that list.
//
// What this guards against is a tool or a daemon inside the vault that
// rewrites installed files, and the list beside them, between two unlocks:
// it cannot reach this record, so the agent sees the difference and the
// app installs the tool again and records tool.changed. It does not guard
// against a vault whose agent itself is compromised: the agent does the
// comparing, the app never reads the vault's files, and an agent that
// lies is believed.
//
// The vault's own answer is taken without a digest only once per vault:
// for what was installed before the app kept this record. The record says
// when that has happened (adopted). After it, a tool or layer the app has
// no digest for is never asked about: it is installed again, so a tree
// that a daemon put where the next version will go is not taken as found.
//
// The record carries a MAC made with the state key, like the other files
// that decide what a vault does. A record that is missing, has no MAC or
// does not match it is set aside: the vault's own answer is taken once
// more (as for vaults made before the record) and kept.

const toolRecordFile = "installed.json"

// KindToolChanged is the audit kind written when the app holds a record of
// what a vault installed and the vault no longer has exactly that: the
// tool or runtime is installed again.
const KindToolChanged = "tool.changed"

// KindToolRecordReset is the audit kind written when the record of what a
// vault installed fails its integrity check and is set aside.
const KindToolRecordReset = "tool.record.reset"

// installReplyMax bounds the line a vault adds after "ok".
const installReplyMax = 4 << 10

var toolRecordMu sync.Mutex

// toolRecords is the file's shape. Files written before the MAC were the
// bare map.
type toolRecords struct {
	Tools map[string]string `json:"tools"`
	// Adopted is set once the vault's own answers for what it held
	// before this record were taken.
	Adopted bool   `json:"adopted,omitempty"`
	MAC     string `json:"mac,omitempty"`
}

// macBody is what the record's MAC covers.
func (r toolRecords) macBody() ([]byte, error) {
	return json.Marshal(struct {
		Tools   map[string]string `json:"tools"`
		Adopted bool              `json:"adopted"`
	}{r.Tools, r.Adopted})
}

func (e *Engine) toolRecordPath(vault string) string {
	return filepath.Join(e.root, "vaults", vault, toolRecordFile)
}

func toolRecordLabel(vault string) string {
	return "vaults/" + vault + "/" + toolRecordFile
}

// toolRecordKey names one tool (by the digest pushed and its environment) or
// one runtime layer (by version).
func toolRecordKey(kind, name, version, sum string, env []string) string {
	h := sha256.Sum256([]byte(strings.Join(env, "\x00")))
	return strings.Join([]string{kind, name, version, strings.ToLower(sum), hex.EncodeToString(h[:8])}, "/")
}

func (e *Engine) toolRecord(vault, key string) string {
	digest, _ := e.toolRecordOf(vault, key)
	return digest
}

// toolRecordOf returns the digest kept for key and whether the vault's
// answers from before the record were already taken once.
func (e *Engine) toolRecordOf(vault, key string) (digest string, adopted bool) {
	if e.root == "" || vault == "" {
		return "", false
	}
	toolRecordMu.Lock()
	defer toolRecordMu.Unlock()
	file := e.readToolRecords(vault)
	return file.Tools[key], file.Adopted
}

// readToolRecords returns the record, or an empty one when the file is
// missing, unreadable, or not vouched for by its MAC. Its map is never
// nil. The caller holds toolRecordMu.
func (e *Engine) readToolRecords(vault string) toolRecords {
	empty := toolRecords{Tools: map[string]string{}}
	raw, err := os.ReadFile(e.toolRecordPath(vault))
	if err != nil || len(raw) > 1<<20 {
		return empty
	}
	var file toolRecords
	if json.Unmarshal(raw, &file) != nil || file.Tools == nil {
		// Not the shape with a MAC (an earlier bare map, null, anything
		// else): nothing in it is vouched for.
		file = toolRecords{Tools: map[string]string{}}
	}
	if e.keys == nil {
		return file
	}
	body, err := file.macBody()
	if err != nil {
		return empty
	}
	if err := e.keys.Check(toolRecordLabel(vault), body, file.MAC); err != nil {
		e.noteToolRecordReset(vault, err)
		return empty
	}
	return file
}

// writeToolRecords saves the record with a new MAC. The caller holds
// toolRecordMu.
func (e *Engine) writeToolRecords(vault string, file toolRecords) {
	file.MAC = ""
	if e.keys != nil {
		body, err := file.macBody()
		if err != nil {
			return
		}
		// Tools are installed in an open vault, so the state key is in
		// memory. Without it nothing is written: a record that could not
		// be read just now is not replaced by a shorter one.
		mac, err := e.keys.Sum(toolRecordLabel(vault), body)
		if err != nil {
			return
		}
		file.MAC = mac
	}
	raw, err := json.Marshal(file)
	if err != nil {
		return
	}
	path := e.toolRecordPath(vault)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
	}
}

// markToolsAdopted records that the vault's answers for what it held
// before the record were taken: from now on only what the record has a
// digest for is asked about.
func (e *Engine) markToolsAdopted(vault string) {
	if e.root == "" || vault == "" {
		return
	}
	toolRecordMu.Lock()
	defer toolRecordMu.Unlock()
	file := e.readToolRecords(vault)
	if file.Adopted {
		return
	}
	file.Adopted = true
	e.writeToolRecords(vault, file)
}

// noteToolRecordReset records, once per vault and run of the app, that the
// record was set aside. Before the state key is in memory nothing can be
// said about the file, and nothing is recorded.
func (e *Engine) noteToolRecordReset(vault string, cause error) {
	if errors.Is(cause, statemac.ErrNoKey) {
		return
	}
	e.mu.Lock()
	seen := e.toolRecordNoted[vault]
	if e.toolRecordNoted == nil {
		e.toolRecordNoted = map[string]bool{}
	}
	e.toolRecordNoted[vault] = true
	e.mu.Unlock()
	if seen {
		return
	}
	reason := "integrity check does not match"
	if errors.Is(cause, statemac.ErrMissing) {
		reason = "no integrity check"
	}
	e.appendLog(LogLine{Vault: vault, Level: "warn", Message: "the record of installed tools was set aside (" + reason + "); the vault's own answer is taken once"})
	if log, err := e.logFor(vault); err == nil {
		_, _ = log.Append(audit.Entry{Vault: vault, Kind: KindToolRecordReset, Fields: map[string]string{"file": toolRecordLabel(vault), "reason": reason}})
	}
}

func (e *Engine) keepToolRecord(vault, key, digest string) {
	if e.root == "" || vault == "" || !validSum(digest) {
		return
	}
	toolRecordMu.Lock()
	defer toolRecordMu.Unlock()
	file := e.readToolRecords(vault)
	if file.Tools[key] == digest {
		return
	}
	file.Tools[key] = digest
	e.writeToolRecords(vault, file)
}

// installDigest reads the line a vault may add after "ok": the digest of
// the list of files it holds for what was asked. "" when there is none
// (a vault image from before the list).
func installDigest(c net.Conn) string {
	line, err := readShortLine(c, installReplyMax)
	if err != nil || len(line) == 0 {
		return ""
	}
	var reply struct {
		Manifest string `json:"manifest"`
	}
	if json.Unmarshal(line, &reply) != nil || !validSum(reply.Manifest) {
		return ""
	}
	return reply.Manifest
}

func readShortLine(r io.Reader, max int) ([]byte, error) {
	buf := make([]byte, 0, 256)
	var one [1]byte
	for {
		n, err := r.Read(one[:])
		if n == 1 {
			if one[0] == '\n' {
				return buf, nil
			}
			if len(buf) >= max {
				return nil, io.ErrShortBuffer
			}
			buf = append(buf, one[0])
		}
		if err != nil {
			return nil, err
		}
	}
}
