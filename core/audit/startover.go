package audit

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"github.com/dlebee/credential-vault/core/statemac"
)

// ErrNotDamaged is returned by [Log.StartOver] for a log that has nothing
// wrong with it: its records are not set aside for no reason.
var ErrNotDamaged = errors.New("audit: start over: this log is not damaged")

// archivePrefix starts the name of a folder of set-aside files inside
// the log's directory.
const archivePrefix = "set-aside-"

// StartOver is the way out for a log that takes no entries (see
// [Log.Healthy]): it moves the log's files, and its anchor, into a new
// folder inside the log's directory and starts a new log there. The new
// log's first entry is a [KindStartedOver] that records the old head's
// sequence number and hash, the old anchor, and why. Nothing is deleted.
// It returns the folder the old files are in.
//
// The old log stops counting as this vault's history: a caller asks the
// person first. With a keyring the state key must be in memory, so that
// the first entry is sealed; without it the error wraps
// [statemac.ErrNoKey]. A log with nothing wrong returns [ErrNotDamaged].
func (l *Log) StartOver() (archive string, err error) {
	if l == nil {
		return "", errors.New("audit: start over: nil log")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.keys != nil && !l.keys.HasKey() {
		return "", fmt.Errorf("audit: start over: %w", statemac.ErrNoKey)
	}
	why := l.broken
	if why == nil {
		why = l.failed
	}
	if why == nil {
		// Not found yet by this process: look now, as Inspect does.
		why = l.findDamage()
	}
	if why == nil {
		return "", ErrNotDamaged
	}

	fields := map[string]string{"why": clipText(why.Error(), 300)}
	switch c, ok, err := readCommit(l.dir); {
	case err != nil:
		fields["old_head"] = "unreadable"
	case !ok:
		fields["old_head"] = "missing"
	case c.Seq == 0 || !isHexHash(c.Hash):
		fields["old_head"] = "unreadable"
	default:
		fields["old_seq"] = strconv.FormatUint(c.Seq, 10)
		fields["old_hash"] = c.Hash
	}
	switch a, state := l.readAnchor(); state {
	case AnchorValid:
		fields["sealed_seq"] = strconv.FormatUint(a.Seq, 10)
		fields["sealed_hash"] = a.Hash
	default:
		fields["anchor"] = string(state)
	}

	dir, err := l.setAside()
	if err != nil {
		return "", fmt.Errorf("audit: start over: %w", err)
	}
	fields["archive"] = filepath.Base(dir)

	l.broken, l.failed = nil, nil
	l.seq, l.hash, l.file, l.size = 0, "", "", 0
	l.mac, l.macPrev, l.lastSeal = "", nil, nil
	l.checked, l.prevSeal, l.anchorOK = false, 0, false

	first := l.own(KindStartedOver, fields)
	l.commitLocked([]*appendReq{first})
	if first.err != nil {
		return dir, fmt.Errorf("audit: start over: the old log is in %s, and the new one could not be started: %w", dir, first.err)
	}
	return dir, nil
}

// findDamage is what Inspect would return as an error, for a caller that
// holds l.mu.
func (l *Log) findDamage() error {
	c, refs, err := l.verifyRefs()
	if err != nil {
		return err
	}
	var stored *sealed
	switch {
	case c.Sealed != nil:
		stored = c.Sealed
	case c.MAC != "":
		stored = &sealed{Seq: c.Seq, Hash: c.Hash, MAC: c.MAC, Prev: c.Prev}
	}
	var headErr error
	if stored != nil && l.keys != nil {
		headErr = l.check(*stored)
		if errors.Is(headErr, statemac.ErrNoKey) {
			headErr = nil
		}
	}
	if a, state := l.readAnchor(); state == AnchorValid {
		if br := l.shortOfAnchor(a, c.Seq, stored, headErr, refs); br != nil {
			return br
		}
	}
	if headErr != nil {
		return &BrokenLink{File: headFile, Line: 1, Seq: stored.Seq, Reason: BreakEdited, Detail: "head integrity check does not match"}
	}
	return nil
}

// setAside moves the log's segments, head and anchor into a new folder
// inside the log's directory and returns it.
func (l *Log) setAside() (string, error) {
	stamp := l.now().UTC().Format("20060102T150405Z")
	var dir string
	for n := 0; ; n++ {
		dir = filepath.Join(l.dir, archivePrefix+stamp)
		if n > 0 {
			dir += "-" + strconv.Itoa(n)
		}
		err := os.Mkdir(dir, 0o700)
		if err == nil {
			break
		}
		if !errors.Is(err, os.ErrExist) || n > 1000 {
			return "", err
		}
	}
	ents, err := os.ReadDir(l.dir)
	if err != nil {
		return "", err
	}
	for _, e := range ents {
		name := e.Name()
		if !isSegmentName(name) && name != headFile && name != headFile+".tmp" {
			continue
		}
		if err := os.Rename(filepath.Join(l.dir, name), filepath.Join(dir, name)); err != nil {
			return "", err
		}
	}
	err = os.Rename(l.anchorPath(), filepath.Join(dir, "anchor.json"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	_ = os.Remove(l.anchorPath() + ".tmp")
	if err := syncDir(dir); err != nil {
		return "", err
	}
	return dir, syncDir(l.dir)
}

// clipText cuts s to at most n bytes, on a character.
func clipText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n]
}
