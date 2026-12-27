package vz

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/guest/agent"
)

// fakeGuest answers status and takes the unlock line. It keeps the very
// slice it was given, to see what the host leaves in it afterwards.
type fakeGuest struct {
	unlocked bool
	sendErr  error
	held     []byte
	seen     []byte
}

func (g *fakeGuest) agentStatus(context.Context) (agent.Status, error) {
	return agent.Status{Unlocked: g.unlocked}, nil
}

func (g *fakeGuest) agentSend(_ context.Context, line []byte) error {
	g.held = line
	g.seen = bytes.Clone(line)
	if g.sendErr != nil {
		return g.sendErr
	}
	g.unlocked = true
	return nil
}

func (g *fakeGuest) guestStopped() bool { return false }

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

func TestDeliverDiskKeyWipesTheKey(t *testing.T) {
	for _, tc := range []struct {
		name    string
		sendErr error
	}{
		{"delivered", nil},
		{"refused by the guest", errors.New("refused")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			secret := []byte("0123456789abcdef0123456789abcdef")
			key := bytes.Clone(secret)
			g := &fakeGuest{sendErr: tc.sendErr}
			opened, err := deliverDiskKey(t.Context(), g, key, false, nil)
			if (err != nil) != (tc.sendErr != nil) {
				t.Fatalf("err %v", err)
			}
			if opened != (tc.sendErr == nil) {
				t.Fatalf("opened %v after err %v", opened, err)
			}
			if !allZero(key) {
				t.Fatal("the machine's disk key was not wiped after delivery")
			}
			if !allZero(g.held) {
				t.Fatal("the unlock line was not wiped after it was written")
			}
			var req struct {
				Op  string `json:"op"`
				Key string `json:"key"`
				New bool   `json:"new"`
			}
			if err := json.Unmarshal(g.seen, &req); err != nil {
				t.Fatal(err)
			}
			if req.Op != "unlock" || req.Key != base64.StdEncoding.EncodeToString(secret) || req.New {
				t.Fatalf("request %+v", req)
			}
		})
	}
}

func TestDeliverDiskKeyWipesWhenNothingIsSent(t *testing.T) {
	// Already unlocked: no key is sent, and none is kept.
	key := []byte("0123456789abcdef0123456789abcdef")
	g := &fakeGuest{unlocked: true}
	opened, err := deliverDiskKey(t.Context(), g, key, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The guest only said so: this start did not open the disk, and must
	// not take a new disk's mark away on its word.
	if opened {
		t.Fatal("a guest that was sent no key counts as opened by this start")
	}
	if g.seen != nil || !allZero(key) {
		t.Fatalf("sent %q, key wiped %v", g.seen, allZero(key))
	}

	// Cancelled before the guest answered.
	key = []byte("0123456789abcdef0123456789abcdef")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := deliverDiskKey(ctx, &fakeGuest{}, key, false, nil); err == nil {
		t.Fatal("cancelled delivery succeeded")
	}
	if !allZero(key) {
		t.Fatal("the key outlived a cancelled delivery")
	}
}

// The boot files are checked again once the guest is up. If they changed
// while it started, the key stays on the host.
func TestDeliverDiskKeyStopsWhenImagesChanged(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	g := &fakeGuest{}
	_, err := deliverDiskKey(t.Context(), g, key, false, func() error { return errors.New("Image changed") })
	if err == nil || !strings.Contains(err.Error(), "Image changed") {
		t.Fatalf("err %v", err)
	}
	if g.seen != nil {
		t.Fatalf("the key was sent: %q", g.seen)
	}
	if !allZero(key) {
		t.Fatal("the key was kept")
	}
}

func TestUnlockLineNew(t *testing.T) {
	line := unlockLine([]byte{1, 2, 3}, true)
	if string(line) != `{"op":"unlock","key":"AQID","new":true}`+"\n" {
		t.Fatalf("%q", line)
	}
	if string(unlockLine([]byte{1, 2, 3}, false)) != `{"op":"unlock","key":"AQID"}`+"\n" {
		t.Fatal("line without new")
	}
}

// endless is a reply that never ends: one JSON string without a close.
type endless struct{ n int }

func (e *endless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'a'
	}
	if e.n == 0 && len(p) > 0 {
		copy(p, `{"x":"`)
	}
	e.n += len(p)
	return len(p), nil
}

// A guest that answers status with a reply that never ends is cut off.
func TestStatusReplyIsCapped(t *testing.T) {
	src := &endless{}
	done := make(chan error, 1)
	go func() {
		_, err := readStatus(src)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("an endless reply was taken as a status")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("still reading an endless reply")
	}
	if src.n > statusMax+64<<10 {
		t.Fatalf("read %d bytes of a reply capped at %d", src.n, statusMax)
	}

	st, err := readStatus(strings.NewReader(`{"unlocked":true}` + "\n"))
	if err != nil || !st.Unlocked {
		t.Fatalf("status %+v, %v", st, err)
	}
}
