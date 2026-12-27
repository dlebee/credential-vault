package main

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// agentKeys asks the ssh channel for its keys and tries to sign with each
// of keys. It returns the names listed and the names that signed.
func agentKeys(t *testing.T, s *keyStore, keys ...Key) (listed, signed string) {
	t.Helper()
	names := map[string]string{}
	for _, k := range keys {
		blob, err := publicBlob(k)
		if err != nil {
			t.Fatal(err)
		}
		names[string(blob)] = k.Name
		req := appendBytes([]byte{agentSignRequest}, blob)
		req = appendBytes(req, []byte("data"))
		req = append(req, 0, 0, 0, 0)
		switch got := handleAgent(req, s); got[0] {
		case agentSignResponse:
			signed += k.Name + " "
		case agentFailure:
		default:
			t.Fatalf("answer type %d", got[0])
		}
	}
	reply := handleAgent([]byte{agentRequestIdentities}, s)
	if reply[0] != agentIdentitiesAnswer {
		t.Fatalf("answer type %d", reply[0])
	}
	rest := reply[5:]
	for n := binary.BigEndian.Uint32(reply[1:5]); n > 0; n-- {
		blob, r, ok := parseBytes(rest)
		if !ok {
			t.Fatal("short list")
		}
		if _, rest, ok = parseString(r); !ok {
			t.Fatal("short list")
		}
		listed += names[string(blob)] + " "
	}
	if len(rest) != 0 {
		t.Fatalf("%d bytes after the list", len(rest))
	}
	return strings.TrimSpace(listed), strings.TrimSpace(signed)
}

// Only the key in use is listed and signs, from the first key on, and
// after the agent starts again.
func TestOnlyTheKeyInUseSigns(t *testing.T) {
	dir := t.TempDir()
	s, err := openKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	mk := func(name string) Key {
		t.Helper()
		k, err := s.make(name, "prod", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	work := mk("work")
	check := func(want string, keys ...Key) {
		t.Helper()
		again, err := openKeys(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, st := range []*keyStore{s, again} {
			if listed, signed := agentKeys(t, st, keys...); listed != want || signed != want {
				t.Fatalf("listed %q, signed %q, want %q", listed, signed, want)
			}
		}
	}
	check("", work)
	deploy := mk("deploy")
	check("", work, deploy)
	if err := s.use(work.ID); err != nil {
		t.Fatal(err)
	}
	check("work", work, deploy)
	if err := s.use("key-none"); err == nil {
		t.Fatal("an unknown key was chosen")
	}
	check("work", work, deploy)
	if err := s.use(deploy.ID); err != nil {
		t.Fatal(err)
	}
	check("deploy", work, deploy)
	if err := s.delete(deploy.ID); err != nil {
		t.Fatal(err)
	}
	check("", work, deploy)
}

// oldKeys writes keys.json as it was before keys had to be chosen.
func oldKeys(t *testing.T, use int, names ...string) (*keyStore, []Key) {
	t.Helper()
	dir := t.TempDir()
	s, err := openKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	for i, name := range names {
		if _, err := s.make(name, "prod", time.Now()); err != nil {
			t.Fatal(err)
		}
		s.keys[i].NeedsUse, s.keys[i].Sign = false, i == use
	}
	if err := s.saveLocked(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "keys.json"))
	if err != nil || strings.Contains(string(b), "needsUse") {
		t.Fatalf("not the old file (err %v)", err)
	}
	if s, err = openKeys(dir); err != nil {
		t.Fatal(err)
	}
	return s, s.list()
}

// A vault from before with one key that was never chosen keeps signing
// with it, and says nothing is chosen. With another key it has to choose.
func TestKeysFromBefore(t *testing.T) {
	s, keys := oldKeys(t, -1, "only")
	if listed, signed := agentKeys(t, s, keys...); listed != "only" || signed != "only" {
		t.Fatalf("listed %q, signed %q", listed, signed)
	}
	if _, inUse := s.signing(); inUse {
		t.Fatal("the key counts as chosen")
	}
	second, err := s.make("second", "prod", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if listed, signed := agentKeys(t, s, append(keys, second)...); listed != "" || signed != "" {
		t.Fatalf("with a second key: listed %q, signed %q", listed, signed)
	}

	s, keys = oldKeys(t, -1, "a", "b")
	if listed, signed := agentKeys(t, s, keys...); listed != "" || signed != "" {
		t.Fatalf("two keys: listed %q, signed %q", listed, signed)
	}
	s, keys = oldKeys(t, 1, "a", "b")
	if listed, signed := agentKeys(t, s, keys...); listed != "b" || signed != "b" {
		t.Fatalf("second in use: listed %q, signed %q", listed, signed)
	}
}
