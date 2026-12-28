package main

import (
	"context"
	"sync"
	"testing"
	"time"
)

func testExec() *execCred {
	return &execCred{Command: signInCommand, Args: []string{"get-token", "--cluster", "lab"}}
}

// slowProvider is a provider plugin whose sign-in takes a while.
func slowProvider() *fakeProvider {
	return &fakeProvider{Numbered: true, delay: 150 * time.Millisecond}
}

// Many requests for one cluster at once ask its provider for one sign-in;
// they all get the token.
func TestAuthorizeAsksOncePerCluster(t *testing.T) {
	prov := slowProvider()
	p := &proxy{signIns: &signIns{integ: prov}}
	creds := kubeFile{Server: "https://lab.clusters.example:443", Exec: testExec()}
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tok, err := p.authorize(context.Background(), "lab", "cloud-cli", creds)
			if err != nil || tok != "issued-token-number-1" {
				t.Errorf("got %q %v", tok, err)
			}
		}()
	}
	wg.Wait()
	if n := prov.n.Load(); n != 1 {
		t.Fatalf("the provider signed in %d times for 50 requests, want 1", n)
	}
	// Cached afterwards.
	if _, err := p.authorize(context.Background(), "lab", "cloud-cli", creds); err != nil || prov.n.Load() != 1 {
		t.Fatalf("cached token not used: sign-ins %d %v", prov.n.Load(), err)
	}
	// Another cluster gets its own.
	if _, err := p.authorize(context.Background(), "prod", "cloud-cli", creds); err != nil || prov.n.Load() != 2 {
		t.Fatalf("second cluster: sign-ins %d %v", prov.n.Load(), err)
	}
}

// Twenty clusters asking at once have at most maxExecRuns sign-ins going
// at a time, and all get their token.
func TestAuthorizeCapsSignInsAcrossClusters(t *testing.T) {
	prov := slowProvider()
	p := &proxy{signIns: &signIns{integ: prov}}
	creds := kubeFile{Server: "https://lab.clusters.example:443", Exec: testExec()}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if tok, err := p.authorize(context.Background(), "c"+string(rune('a'+i)), "cloud-cli", creds); err != nil || tok == "" {
				t.Errorf("got %q %v", tok, err)
			}
		}(i)
	}
	wg.Wait()
	if prov.n.Load() != 20 || prov.peak.Load() > maxExecRuns {
		t.Fatalf("sign-ins %d, peak at once %d (cap %d)", prov.n.Load(), prov.peak.Load(), maxExecRuns)
	}
}

// A request that gives up does not cancel the fetch: it finishes, and the
// next request gets the cached token without another sign-in.
func TestAuthorizeFetchOutlivesItsRequest(t *testing.T) {
	prov := slowProvider()
	p := &proxy{signIns: &signIns{integ: prov}}
	creds := kubeFile{Server: "https://lab.clusters.example:443", Exec: testExec()}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := p.authorize(ctx, "lab", "cloud-cli", creds); err == nil {
		t.Fatal("the short request got a token before the fetch could finish")
	}
	time.Sleep(300 * time.Millisecond)
	tok, err := p.authorize(context.Background(), "lab", "cloud-cli", creds)
	if err != nil || tok != "issued-token-number-1" || prov.n.Load() != 1 {
		t.Fatalf("after the fetch: %q %v, sign-ins %d", tok, err, prov.n.Load())
	}
}
