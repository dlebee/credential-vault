//go:build fakes && darwin

// Package op is a stand-in for 1Password's command line tool, for tests
// (build tag fakes). It is a shell script that answers account list, item
// list, item get, document get and read from files, and records how it was started. Use it
// with onepassword.NewWithOp.
package op

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Field is one field of an Item, as op's JSON has it.
type Field struct {
	ID      string            `json:"id"`
	Type    string            `json:"type"`
	Purpose string            `json:"purpose,omitempty"`
	Label   string            `json:"label"`
	Value   string            `json:"value,omitempty"`
	Section map[string]string `json:"section,omitempty"`
}

// File is one file of an Item. Size is what op says, by default the real one.
type File struct {
	ID, Name, Section string
	Size              int
	Data              []byte
}

// Item is one made-up item.
type Item struct {
	ID, VaultID, Title, Vault, Category string
	Fields                              []Field
	// Key is what op read gives for the item's private key.
	Key []byte
	// Files are what item get lists; without any it has no "files" at all.
	Files []File
	// Document is what document get gives.
	Document []byte
}

// Op is one stand-in with its files.
type Op struct {
	t    testing.TB
	dir  string
	Path string // the program
}

const script = `#!/bin/sh
cd "${0%/*}" || exit 1
echo "$$ $(ps -o pgid= -p $$) $(ps -o tty= -p $$) $*" >> calls
what=$1
[ "$1" = read ] || what="$1-$2"
if [ -e "hang-$what" ]; then
	(trap '' HUP; exec sleep 60) & # outlives the terminal's hang-up
	echo "$$ $!" > hung
	sleep 60
fi
if [ -e "fail-$what" ]; then
	echo "no access to Linode in Employee" >&2
	exit 1
fi
case $what in
account-list) cat accounts ;;
item-list) cat items ;;
item-get) cat "item-$3" ;;
document-get) cat "document-$5-$3" ;;
read)
	for ref; do :; done
	case $ref in
	op://*/*"/private key?ssh-format=openssh")
		ref=${ref#op://}
		vault=${ref%%/*}
		ref=${ref#*/}
		cat "key-$vault-${ref%%/*}"
		;;
	op://*/*/*)
		ref=${ref#op://}
		cat "file-$(echo "$ref" | tr / -)"
		;;
	*) exit 1 ;;
	esac
	;;
*) exit 1 ;;
esac
`

var validID = regexp.MustCompile(`^[A-Za-z0-9]{26}$`)

// New makes a stand-in that knows items and accounts (addresses mapped to
// their IDs).
func New(t testing.TB, accounts map[string]string, items ...Item) *Op {
	t.Helper()
	o := &Op{t: t, dir: t.TempDir()}
	o.Path = filepath.Join(o.dir, "op")
	var all, accs []map[string]any
	for _, i := range items {
		m := map[string]any{"id": i.ID, "title": i.Title, "category": i.Category, "vault": map[string]string{"id": i.VaultID, "name": i.Vault}}
		all = append(all, m)
		doc := map[string]any{"fields": i.Fields}
		for k, v := range m {
			doc[k] = v
		}
		var files []map[string]any
		for _, f := range i.Files {
			if f.Size == 0 {
				f.Size = len(f.Data)
			}
			m := map[string]any{"id": f.ID, "name": f.Name, "size": f.Size, "content_path": "/v1/vaults/" + i.VaultID + "/items/" + i.ID + "/files/" + f.ID + "/content"}
			if f.Section != "" {
				m["section"] = map[string]string{"id": "add more", "label": f.Section}
			}
			files = append(files, m)
			if validID.MatchString(f.ID) {
				o.write("file-"+i.VaultID+"-"+i.ID+"-"+f.ID, f.Data)
			}
		}
		if files != nil {
			doc["files"] = files
		}
		if i.Document != nil {
			o.write("document-"+i.VaultID+"-"+i.ID, i.Document)
		}
		o.json("item-"+i.ID, doc)
		if i.Key != nil {
			o.write("key-"+i.VaultID+"-"+i.ID, i.Key)
		}
	}
	for url, id := range accounts {
		accs = append(accs, map[string]any{"url": url, "email": "me@" + url, "user_uuid": id, "account_uuid": id})
	}
	o.json("items", all)
	o.json("accounts", accs)
	if err := os.WriteFile(o.Path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return o
}

func (o *Op) json(name string, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		o.t.Fatal(err)
	}
	o.write(name, b)
}

func (o *Op) write(name string, b []byte) {
	o.t.Helper()
	if err := os.WriteFile(filepath.Join(o.dir, name), b, 0o600); err != nil {
		o.t.Fatal(err)
	}
}

// Set makes a command ("item-list", "item-get", "read", …) "hang", leaving a
// child too, or "fail".
func (o *Op) Set(how, command string) { o.t.Helper(); o.write(how+"-"+command, nil) }

// Unset takes Set back.
func (o *Op) Unset(how, command string) { _ = os.Remove(filepath.Join(o.dir, how+"-"+command)) }

// Call is one start of op. Group is also its session: the leader's ID.
type Call struct {
	PID, Group, Terminal, Args string
}

// Calls returns every start since the last look, in order.
func (o *Op) Calls() []Call {
	o.t.Helper()
	calls := o.started()
	_ = os.Remove(filepath.Join(o.dir, "calls"))
	return calls
}

// Ended reports whether nothing is left of the sessions of all starts since
// the last Calls: no op, no leader and nothing they started.
func (o *Op) Ended() bool {
	for _, c := range o.started() {
		g, err := strconv.Atoi(c.Group)
		if err != nil || g < 2 {
			o.t.Errorf("group %q", c.Group)
			return false
		}
		for end := time.Now().Add(3 * time.Second); syscall.Kill(-g, 0) == nil; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(end) {
				return false
			}
		}
	}
	return true
}

func (o *Op) started() []Call {
	b, err := os.ReadFile(filepath.Join(o.dir, "calls"))
	if err != nil {
		return nil
	}
	var calls []Call
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			o.t.Errorf("op call %q", line)
			continue
		}
		calls = append(calls, Call{PID: f[0], Group: f[1], Terminal: f[2], Args: strings.Join(f[3:], " ")})
	}
	return calls
}

// Hanging waits until a command set to hang does.
func (o *Op) Hanging() {
	o.t.Helper()
	for end := time.Now().Add(10 * time.Second); len(o.hung()) != 2; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			o.t.Fatal("op does not hang")
		}
	}
}

func (o *Op) hung() []string {
	b, _ := os.ReadFile(filepath.Join(o.dir, "hung"))
	return strings.Fields(string(b))
}

// Gone waits for the op that hung, and its child, to end.
func (o *Op) Gone() {
	o.t.Helper()
	pids := o.hung()
	if len(pids) != 2 {
		o.t.Fatal("op did not hang")
	}
	_ = os.Remove(filepath.Join(o.dir, "hung"))
	for _, p := range pids {
		pid, err := strconv.Atoi(p)
		if err != nil || pid < 2 {
			o.t.Fatalf("pid %q", p)
		}
		for end := time.Now().Add(3 * time.Second); syscall.Kill(pid, 0) == nil; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(end) {
				_ = syscall.Kill(pid, syscall.SIGKILL)
				o.t.Fatal("op, or what it started, is still running")
			}
		}
	}
}
