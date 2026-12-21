package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// countRunner answers az like a signed-in account and counts the runs.
type countRunner struct{ runs atomic.Int32 }

func (r *countRunner) Run(_ context.Context, _ string, args, _ []string, _ []byte) (Result, error) {
	r.runs.Add(1)
	switch strings.Join(args, " ") {
	case "version -o json":
		return Result{Stdout: []byte(`{"azure-cli":"2.94.1"}`)}, nil
	case "account show -o json":
		return Result{Stdout: []byte(`{"user":{"name":"lab@example.com"},"tenantDisplayName":"Lab Tenant","tenantId":"t"}`)}, nil
	case "account list -o json":
		return Result{Stdout: []byte(`[{"id":"sub-a","name":"A","state":"Enabled"}]`)}, nil
	}
	return Result{}, nil
}

func (r *countRunner) Start(context.Context, string, []string, []string, []byte) (Process, error) {
	return nil, nil
}

// The tab must not wait on az: after the first look, and after a daemon
// restart (every unlock), the last answer comes back without running az.
func TestStatusIsInstantAfterFirstLook(t *testing.T) {
	dir := t.TempDir()
	run := &countRunner{}
	d := newDaemon(config{ConfigDir: dir, AZBin: "az", KubeloginBin: "kubelogin-missing", Runner: run})
	st, err := d.status(context.Background())
	if err != nil || st.State != "signedIn" {
		t.Fatalf("first status %+v %v", st, err)
	}
	first := run.runs.Load()
	if first == 0 {
		t.Fatal("first status ran no az")
	}
	if _, err := d.status(context.Background()); err != nil {
		t.Fatal(err)
	}
	if run.runs.Load() != first {
		t.Fatal("second look ran az again")
	}

	// A new daemon (the vault unlocked again) answers from the saved state
	// at once, then refreshes in the background.
	run2 := &countRunner{}
	d2 := newDaemon(config{ConfigDir: dir, AZBin: "az", KubeloginBin: "kubelogin-missing", Runner: run2})
	start := time.Now()
	st, err = d2.status(context.Background())
	if err != nil || st.State != "signedIn" || st.Account == "" {
		t.Fatalf("status after restart %+v %v", st, err)
	}
	if time.Since(start) > 50*time.Millisecond {
		t.Fatalf("status after restart took %s", time.Since(start))
	}
	deadline := time.Now().Add(2 * time.Second)
	for run2.runs.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if run2.runs.Load() == 0 {
		t.Fatal("no background refresh after restart")
	}

	// Signing out forgets it: the next look asks az.
	d2.forget()
	before := run2.runs.Load()
	if _, err := d2.status(context.Background()); err != nil {
		t.Fatal(err)
	}
	if run2.runs.Load() == before {
		t.Fatal("status after forget did not run az")
	}
}

// kubelogin added while the daemon runs (the app's "Add kubelogin"): a fresh
// status (forget, as Refresh and the add do) finds it in the tools folder.
// Before, the daemon kept the versions it asked at start and the page kept
// offering to add kubelogin.
func TestKubeloginAddedWhileRunningIsFound(t *testing.T) {
	t.Setenv("PATH", t.TempDir()) // no kubelogin anywhere else
	tools := t.TempDir()
	run := &countRunner{}
	d := newDaemon(config{ConfigDir: t.TempDir(), AZBin: "az", ToolsDir: tools, Runner: run})
	st, err := d.status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.KubeloginInstalled {
		t.Fatal("kubelogin reported before it was added")
	}
	if err := os.WriteFile(filepath.Join(tools, "kubelogin"), []byte("#!/bin/sh\necho kubelogin version v0.2.23\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	d.forget()
	st, err = d.status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !st.KubeloginInstalled {
		t.Fatalf("kubelogin added to the tools folder was not found: %+v", st)
	}
}
