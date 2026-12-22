package main

import (
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// maxHeld bounds the messages kept back for a missing one. Past it the gap
	// is skipped, so one lost message cannot stop the page.
	maxHeld = 1024
	// maxPages bounds the page loads remembered for one window. A reload
	// starts a new one; a few stay so a late message of the old one is still
	// refused or put in its place.
	maxPages = 4
	// maxPageName bounds the name a page gives its load.
	maxPageName = 64
)

// gapWait is how long messages wait for a missing one before it is skipped.
// Wails shuffles a burst within milliseconds, so a message this late is lost.
var gapWait = 2 * time.Second

// inOrder puts page messages back in the order the page sent them. Wails
// handles each message on its own goroutine, so a quick burst arrives
// shuffled, and typing in a vault's terminal must not. The page numbers its
// messages from 1: "<page>:<number>:<message>", page being different after
// every load.
type inOrder struct {
	mu      sync.Mutex
	windows map[string]*windowOrder
}

type windowOrder struct {
	pages map[string]*pageOrder
	use   int // counts messages, to find the page load used longest ago
}

type pageOrder struct {
	next    int
	held    map[int]string
	used    int
	timer   *time.Timer
	deliver func(string)
}

// take hands msg, and any later ones that were waiting for it, to deliver.
// window tells the windows apart. It returns false for a message without a
// valid page and number.
func (o *inOrder) take(window, msg string, deliver func(string)) bool {
	page, rest, ok1 := strings.Cut(msg, ":")
	num, body, ok2 := strings.Cut(rest, ":")
	n, err := strconv.Atoi(num)
	if !ok1 || !ok2 || page == "" || len(page) > maxPageName || err != nil || n < 1 {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	w := o.windows[window]
	if w == nil {
		if o.windows == nil {
			o.windows = map[string]*windowOrder{}
		}
		w = &windowOrder{pages: map[string]*pageOrder{}}
		o.windows[window] = w
	}
	p := w.pages[page]
	if p == nil {
		w.forgetOldest()
		p = &pageOrder{next: 1, held: map[int]string{}}
		w.pages[page] = p
	}
	w.use++
	p.used = w.use
	if n < p.next {
		return false // a number is used once
	}
	p.held[n] = body
	p.deliver = deliver
	p.run()
	for len(p.held) > maxHeld {
		p.skip()
	}
	if len(p.held) > 0 && p.timer == nil {
		p.timer = time.AfterFunc(gapWait, func() { o.giveUp(p) })
	}
	return true
}

// run delivers the messages that are next in line.
func (p *pageOrder) run() {
	for {
		m, ok := p.held[p.next]
		if !ok {
			return
		}
		delete(p.held, p.next)
		p.next++
		p.deliver(m)
	}
}

// skip gives up on the missing message and goes on from the earliest one held.
func (p *pageOrder) skip() {
	first := 0
	for n := range p.held {
		if first == 0 || n < first {
			first = n
		}
	}
	if first == 0 {
		return
	}
	p.next = first
	p.run()
}

// giveUp runs when a message has been missing for gapWait.
func (o *inOrder) giveUp(p *pageOrder) {
	o.mu.Lock()
	defer o.mu.Unlock()
	p.timer = nil
	if len(p.held) == 0 {
		return
	}
	p.skip()
	if len(p.held) > 0 {
		p.timer = time.AfterFunc(gapWait, func() { o.giveUp(p) })
	}
}

// forgetOldest makes room for one more page load.
func (w *windowOrder) forgetOldest() {
	for len(w.pages) >= maxPages {
		oldest := ""
		for name, p := range w.pages {
			if oldest == "" || p.used < w.pages[oldest].used {
				oldest = name
			}
		}
		if t := w.pages[oldest].timer; t != nil {
			t.Stop()
		}
		w.pages[oldest].held = nil
		delete(w.pages, oldest)
	}
}
