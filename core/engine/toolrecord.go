package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// What a vault installed is checked against what the app saw it install.
//
// When a tool or a runtime layer is installed, the vault answers with the
// digest of the list of files it unpacked. The app keeps that digest here,
// outside the vault, and sends it with every later "is it installed?"
// question; the vault then reads the files again and answers yes only when
// they are the ones on that list. A program inside the vault can rewrite
// the files and the list, but not this record.
//
// The record is a plain file: programs on this computer are not the ones it
// guards against, and a missing or unreadable record only means the vault's
// own answer is taken once more (as for vaults made before the record) and
// then kept.

const toolRecordFile = "installed.json"

// installReplyMax bounds the line a vault adds after "ok".
const installReplyMax = 4 << 10

var toolRecordMu sync.Mutex

func (e *Engine) toolRecordPath(vault string) string {
	return filepath.Join(e.root, "vaults", vault, toolRecordFile)
}

// toolRecordKey names one tool (by the digest pushed and its environment) or
// one runtime layer (by version).
func toolRecordKey(kind, name, version, sum string, env []string) string {
	h := sha256.Sum256([]byte(strings.Join(env, "\x00")))
	return strings.Join([]string{kind, name, version, strings.ToLower(sum), hex.EncodeToString(h[:8])}, "/")
}

func (e *Engine) toolRecord(vault, key string) string {
	if e.root == "" || vault == "" {
		return ""
	}
	toolRecordMu.Lock()
	defer toolRecordMu.Unlock()
	return e.readToolRecords(vault)[key]
}

func (e *Engine) readToolRecords(vault string) map[string]string {
	out := map[string]string{}
	raw, err := os.ReadFile(e.toolRecordPath(vault))
	if err != nil || len(raw) > 1<<20 {
		return out
	}
	if json.Unmarshal(raw, &out) != nil {
		return map[string]string{}
	}
	return out
}

func (e *Engine) keepToolRecord(vault, key, digest string) {
	if e.root == "" || vault == "" || !validSum(digest) {
		return
	}
	toolRecordMu.Lock()
	defer toolRecordMu.Unlock()
	all := e.readToolRecords(vault)
	if all[key] == digest {
		return
	}
	all[key] = digest
	raw, err := json.Marshal(all)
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
