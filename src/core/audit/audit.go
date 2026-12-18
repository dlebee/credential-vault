// Package audit is the append-only, hash-chained activity log. It lives
// outside every vault so it can be read while everything is locked. Each
// entry carries the SHA-256 of the previous entry, so editing, removing or
// reordering entries breaks the chain, and Verify finds where.
package audit

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"
)

// Entry is one line of the log.
type Entry struct {
	Seq    uint64            `json:"seq"`
	Time   time.Time         `json:"time"`
	Actor  string            `json:"actor"`  // "you", "agent:<name>", ...
	Event  string            `json:"event"`  // "vault.create", "vault.unlock", ...
	Vault  string            `json:"vault,omitempty"`
	Result string            `json:"result"` // "ok", "denied", "error"
	Detail map[string]string `json:"detail,omitempty"`
	Prev   string            `json:"prev"`
	Hash   string            `json:"hash"`
}

const genesis = "0000000000000000000000000000000000000000000000000000000000000000"

func hashOf(e Entry) string {
	e.Hash = ""
	b, _ := json.Marshal(e)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Log appends to the file at Path.
type Log struct{ Path string }

// Append adds e to the log, filling in Seq, Time, Prev and Hash. The file is
// locked while appending so concurrent cv processes keep one chain.
func (l Log) Append(e Entry) (Entry, error) {
	f, err := os.OpenFile(l.Path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return e, err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return e, err
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)

	last, err := lastEntry(l.Path)
	if err != nil {
		return e, err
	}
	e.Prev, e.Seq = genesis, 1
	if last != nil {
		e.Prev, e.Seq = last.Hash, last.Seq+1
	}
	e.Time = time.Now().UTC().Truncate(time.Millisecond)
	e.Hash = hashOf(e)
	b, err := json.Marshal(e)
	if err != nil {
		return e, err
	}
	_, err = f.Write(append(b, '\n'))
	return e, err
}

func lastEntry(path string) (*Entry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var last *Entry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var e Entry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return nil, fmt.Errorf("audit log is corrupt: %w", err)
		}
		last = &e
	}
	return last, sc.Err()
}

// Read returns every entry in order.
func (l Log) Read() ([]Entry, error) {
	f, err := os.Open(l.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []Entry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for n := 1; sc.Scan(); n++ {
		var e Entry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return out, fmt.Errorf("line %d: not valid JSON", n)
		}
		out = append(out, e)
	}
	return out, sc.Err()
}

// Verify checks the whole chain and returns the number of good entries, or
// an error naming the first broken one.
func (l Log) Verify() (int, error) {
	es, err := l.Read()
	if err != nil {
		return 0, err
	}
	prev := genesis
	for i, e := range es {
		if e.Seq != uint64(i+1) {
			return i, fmt.Errorf("entry %d: sequence is %d, expected %d (entries removed or reordered)", i+1, e.Seq, i+1)
		}
		if e.Prev != prev {
			return i, fmt.Errorf("entry %d: does not follow entry %d (chain broken)", i+1, i)
		}
		if hashOf(e) != e.Hash {
			return i, fmt.Errorf("entry %d: content was changed after it was written", i+1)
		}
		prev = e.Hash
	}
	return len(es), nil
}
