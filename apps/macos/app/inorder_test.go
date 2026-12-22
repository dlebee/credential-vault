package main

import (
	"fmt"
	"math/rand"
	"strconv"
	"sync"
	"testing"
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
