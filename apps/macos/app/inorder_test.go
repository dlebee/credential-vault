package main

import (
	"fmt"
	"math/rand"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestInOrder(t *testing.T) {
	const n = 1000
	var o inOrder
	got := map[string][]string{}
	var wg sync.WaitGroup
	// Two windows and a reloaded page, each a shuffled burst, all at once.
	for _, src := range [][2]string{{"main", "1"}, {"main", "2"}, {"buddy", "1"}} {
		for _, i := range rand.Perm(n) {
			wg.Add(1)
			go func() {
				defer wg.Done()
				msg := fmt.Sprintf(`%s:%d:{"n":"%d:x"}`, src[1], i+1, i+1)
				if !o.take(src[0], msg, func(m string) { k := src[0] + src[1]; got[k] = append(got[k], m) }) {
					t.Errorf("refused %q", msg)
				}
			}()
		}
	}
	wg.Wait()
	for k, msgs := range got {
		if len(msgs) != n {
			t.Fatalf("%s: %d messages", k, len(msgs))
		}
		for i, m := range msgs {
			if want := fmt.Sprintf(`{"n":"%d:x"}`, i+1); m != want {
				t.Fatalf("%s: message %d is %s", k, i+1, m)
			}
		}
	}
	if len(got) != 3 {
		t.Fatalf("sources %d", len(got))
	}
}

func TestInOrderRefuses(t *testing.T) {
	var o inOrder
	for _, m := range []string{"", "openMain", "1:openMain", ":1:openMain", "1::openMain", "1:0:openMain", "1:-1:openMain", "1:x:openMain", `{"id":"1","cmd":"vault.list"}`} {
		if o.take("main", m, func(m string) { t.Errorf("delivered %q", m) }) {
			t.Errorf("accepted %q", m)
		}
	}
	count := 0
	for range 2 {
		o.take("main", "1:1:openMain", func(string) { count++ })
	}
	if count != 1 {
		t.Fatalf("one message was delivered %d times", count)
	}
}

func TestInOrderSkipsALostMessage(t *testing.T) {
	var o inOrder
	last := ""
	for i := 2; i <= maxHeld+3; i++ {
		o.take("main", "1:"+strconv.Itoa(i)+":"+strconv.Itoa(i), func(m string) { last = m })
	}
	if want := strconv.Itoa(maxHeld + 3); last != want {
		t.Fatalf("last delivered %q, want %q", last, want)
	}
}

func TestInOrderGivesUpOnALostMessageInTime(t *testing.T) {
	old := gapWait
	gapWait = 20 * time.Millisecond
	defer func() { gapWait = old }()
	var o inOrder
	got := make(chan string, 4)
	for _, n := range []string{"3", "2", "5"} { // 1 and 4 never arrive
		o.take("main", "p:"+n+":"+n, func(m string) { got <- m })
	}
	for _, want := range []string{"2", "3", "5"} {
		select {
		case m := <-got:
			if m != want {
				t.Fatalf("got %q, want %q", m, want)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%q was never delivered", want)
		}
	}
	// The late one is refused: its turn has passed.
	if o.take("main", "p:1:1", func(string) { t.Error("delivered a skipped message") }) {
		t.Fatal("accepted a skipped message")
	}
}

func TestInOrderForgetsOldPageLoads(t *testing.T) {
	var o inOrder
	for i := range 1000 {
		o.take("main", "p"+strconv.Itoa(i)+":2:x", func(string) {})
	}
	if n := len(o.windows["main"].pages); n != maxPages {
		t.Fatalf("%d page loads kept, want %d", n, maxPages)
	}
	// The other window's page loads are its own.
	o.take("buddy", "p0:1:x", func(string) {})
	if n := len(o.windows["main"].pages); n != maxPages {
		t.Fatalf("the buddy pushed out a main page load: %d", n)
	}
	if o.take("main", strings.Repeat("p", maxPageName+1)+":1:x", func(string) {}) {
		t.Fatal("accepted an overlong page name")
	}
}
