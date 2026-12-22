package main

import (
	"strconv"
	"strings"
	"sync"
)

// maxHeld bounds the messages kept back for a missing one. Past it the gap is
// skipped, so one lost message cannot stop the page.
const maxHeld = 1024

// inOrder puts page messages back in the order the page sent them. Wails
// handles each message on its own goroutine, so a quick burst arrives
// shuffled, and typing in a vault's terminal must not. The page numbers its
// messages from 1: "<page>:<number>:<message>", page being different after
// every load.
type inOrder struct {
	mu    sync.Mutex
	pages map[string]*pageOrder
}

type pageOrder struct {
	next int
	held map[int]string
}

// take hands msg, and any later ones that were waiting for it, to deliver.
// window tells the windows apart. It returns false for a message without a
// valid page and number.
func (o *inOrder) take(window, msg string, deliver func(string)) bool {
	page, rest, ok1 := strings.Cut(msg, ":")
	num, body, ok2 := strings.Cut(rest, ":")
	n, err := strconv.Atoi(num)
	if !ok1 || !ok2 || page == "" || err != nil || n < 1 {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	key := window + ":" + page
	p := o.pages[key]
	if p == nil {
		if o.pages == nil {
			o.pages = map[string]*pageOrder{}
		}
		p = &pageOrder{next: 1, held: map[int]string{}}
		o.pages[key] = p
	}
	if n < p.next {
		return false // a number is used once
	}
	p.held[n] = body
	for len(p.held) > 0 {
		m, ok := p.held[p.next]
		if !ok {
			if len(p.held) <= maxHeld {
				return true
			}
			p.next++
			continue
		}
		delete(p.held, p.next)
		p.next++
		deliver(m)
	}
	return true
}
