package main

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type countingRunner struct{ runs, now, peak atomic.Int32 }

func (c *countingRunner) Look(name string) (string, error) { return "/usr/bin/" + name, nil }
func (c *countingRunner) Run(context.Context, string, []string, []string, []byte) ([]byte, []byte, error) {
	c.runs.Add(1)
	n := c.now.Add(1)
	for {
		p := c.peak.Load()
		if n <= p || c.peak.CompareAndSwap(p, n) {
			break
		}
	}
	time.Sleep(150 * time.Millisecond)
	c.now.Add(-1)
	exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	return []byte(`{"status":{"token":"tok","expirationTimestamp":"` + exp + `"}}`), nil, nil
}

func testExec() *execCred {
	return &execCred{Command: "kubelogin", Args: []string{"get-token", "--login", "azurecli", "--server-id", aksServerID}}
}

// Many requests for one cluster at once run its exec credential command
// once; they all get the token.
func TestAuthorizeRunsExecOncePerCluster(t *testing.T) {
	run := &countingRunner{}
	p := &proxy{run: run}
	creds := kubeFile{Server: "https://lab-dns-1.hcp.eastus.azmk8s.io:443", Exec: testExec()}
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tok, err := p.authorize(context.Background(), "lab", creds)
			if err != nil || tok != "tok" {
				t.Errorf("got %q %v", tok, err)
			}
		}()
	}
	wg.Wait()
	if n := run.runs.Load(); n != 1 {
		t.Fatalf("exec ran %d times for 50 requests, want 1", n)
	}
	// Cached afterwards.
	if _, err := p.authorize(context.Background(), "lab", creds); err != nil || run.runs.Load() != 1 {
		t.Fatalf("cached token not used: runs %d %v", run.runs.Load(), err)
	}
	// Another cluster runs its own.
	if _, err := p.authorize(context.Background(), "prod", creds); err != nil || run.runs.Load() != 2 {
		t.Fatalf("second cluster: runs %d %v", run.runs.Load(), err)
	}
}

// Twenty clusters asking at once run at most maxExecRuns commands at a
// time, and all get their token.
func TestAuthorizeCapsExecRunsAcrossClusters(t *testing.T) {
	run := &countingRunner{}
	p := &proxy{run: run}
	creds := kubeFile{Server: "https://lab-dns-1.hcp.eastus.azmk8s.io:443", Exec: testExec()}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if tok, err := p.authorize(context.Background(), "c"+string(rune('a'+i)), creds); err != nil || tok != "tok" {
				t.Errorf("got %q %v", tok, err)
			}
		}(i)
	}
	wg.Wait()
	if run.runs.Load() != 20 || run.peak.Load() > maxExecRuns {
		t.Fatalf("runs %d, peak at once %d (cap %d)", run.runs.Load(), run.peak.Load(), maxExecRuns)
	}
}

// A request that gives up does not cancel the fetch: it finishes, and the
// next request gets the cached token without another run.
func TestAuthorizeFetchOutlivesItsRequest(t *testing.T) {
	run := &countingRunner{}
	p := &proxy{run: run}
	creds := kubeFile{Server: "https://lab-dns-1.hcp.eastus.azmk8s.io:443", Exec: testExec()}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := p.authorize(ctx, "lab", creds); err == nil {
		t.Fatal("the short request got a token before the fetch could finish")
	}
	time.Sleep(300 * time.Millisecond)
	tok, err := p.authorize(context.Background(), "lab", creds)
	if err != nil || tok != "tok" || run.runs.Load() != 1 {
		t.Fatalf("after the fetch: %q %v, runs %d", tok, err, run.runs.Load())
	}
}
