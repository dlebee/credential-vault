//go:build fakes && darwin && cgo

package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
)

// Web views live on the main thread, so the tests run beside it.
func TestMain(m *testing.M) {
	done := make(chan int, 1)
	go func() { done <- m.Run() }()
	for {
		select {
		case code := <-done:
			os.Exit(code)
		default:
			testPump()
		}
	}
}

// The startup check must want our own rules, not any delegate that has
// methods by the same name.
func TestStartupCheckWantsOurRules(t *testing.T) {
	if err := installGuards(); err != nil {
		t.Fatal(err)
	}
	if !testAccepts(delegateWails) {
		t.Fatal("refused a web view with Wails' delegate and our rules")
	}
	for name, d := range map[string]int{
		"another navigation delegate":  delegateOtherNav,
		"another new-window delegate":  delegateOtherUI,
		"no navigation delegate":       delegateNoNav,
		"no new-window delegate":       delegateNoUI,
		"the longer navigation method": delegateLongerNav,
	} {
		t.Run(name, func(t *testing.T) {
			if testAccepts(d) {
				t.Error("the web view was accepted")
			}
			for _, inMain := range []bool{true, false} {
				if msg := testAdopt(d, inMain); msg != "a window does not follow the web view rules" {
					t.Errorf("in main window %v: cv_adopt said %q", inMain, msg)
				}
			}
		})
	}
}

// A real web view, sent to an outside page, stays on ours and never asks the
// outside server for anything.
func TestOutsideNavigationIsCancelled(t *testing.T) {
	if err := installGuards(); err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, "outside")
	}))
	defer srv.Close()
	outside := srv.URL + "/"
	for _, byScript := range []bool{false, true} {
		hits.Store(0)
		if at := testNavigate(delegateWails, outside, byScript); at != "wails://localhost/" {
			t.Errorf("by script %v: the page is at %q", byScript, at)
		}
		if n := hits.Load(); n != 0 {
			t.Errorf("by script %v: %d requests reached the outside server", byScript, n)
		}
		// The same trip with a delegate that is not ours gets there, so the
		// result above is the work of our rules.
		if at := testNavigate(delegateOtherNav, outside, byScript); at != outside || hits.Load() == 0 {
			t.Errorf("by script %v: without our rules the page is at %q after %d requests", byScript, at, hits.Load())
		}
	}
}
