//go:build manual

package prompt

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"testing"

	port "github.com/dlebee/credential-vault/core/ports/prompt"
)

// These tests open real AppKit panels. The owner runs them:
//
//	make -C apps/macos/native prompt
//	go test -tags manual -count=1 -timeout 3m ./apps/macos/native/prompt -run Manual
//
// They are not run by the automated suite. Each prompt says what to do.

func TestMain(m *testing.M) {
	runtime.LockOSThread()
	startMainLoop()
	done := make(chan int, 1)
	go func() { done <- m.Run() }()
	go func() {
		code := <-done
		stopMainLoop()
		os.Exit(code)
	}()
	runMainLoop()
}

func TestManualAskSecret(t *testing.T) {
	p := New()
	got, err := p.AskSecret(context.Background(), port.Request{
		Vault:  "prod",
		Plugin: "LAB TEST",
		Reason: "LAB TEST: please TOUCH is not needed. Type any value and press Save, or Cancel.",
		Label:  "API token",
	})
	if err != nil {
		t.Fatal(err)
	}
	wipe(got)
}

func TestManualAskSecretCancel(t *testing.T) {
	p := New()
	_, err := p.AskSecret(context.Background(), port.Request{
		Vault:  "prod",
		Plugin: "LAB TEST",
		Reason: "LAB TEST: please CANCEL this secret prompt",
		Label:  "API token",
	})
	if err != port.ErrCancelled {
		t.Fatalf("err %v, want cancelled", err)
	}
}

func TestManualShowRecovery(t *testing.T) {
	p := New()
	err := p.ShowRecoveryCode(context.Background(), []byte("legal winner thank year wave sausage worth useful legal winner thank yellow"))
	if err != nil {
		t.Fatal(err)
	}
}

func TestManualCheckRecovery(t *testing.T) {
	p := New()
	err := p.CheckRecoveryCode(context.Background(), []byte("legal winner thank year wave sausage worth useful legal winner thank yellow"))
	if err != nil {
		t.Fatal(err)
	}
}

func TestManualCheckRecoveryCancel(t *testing.T) {
	p := New()
	err := p.CheckRecoveryCode(context.Background(), []byte("legal winner thank year wave sausage worth useful legal winner thank yellow"))
	if err != port.ErrCancelled && err != port.ErrMismatch {
		t.Fatalf("err %v, want cancelled or mismatch after LAB TEST cancel/wrong type", err)
	}
}

func TestManualAskRecovery(t *testing.T) {
	p := New()
	got, err := p.AskRecoveryCode(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	wipe(got)
}

func TestManualShowPairing(t *testing.T) {
	p := New()
	err := p.ShowPairingCode(context.Background(), "LAB TEST", []byte("cvp_labtestpairingcode0001"))
	if err != nil {
		t.Fatal(err)
	}
}

func TestManualShowPairingCancel(t *testing.T) {
	p := New()
	err := p.ShowPairingCode(context.Background(), "LAB TEST", []byte("cvp_labtestpairingcode0001"))
	if err != port.ErrCancelled {
		t.Fatalf("err %v, want cancelled", err)
	}
}

func TestManualReviewHosts(t *testing.T) {
	p := New().(*Prompter)
	var hosts []string
	for i := 0; i < 13; i++ {
		hosts = append(hosts, fmt.Sprintf("aks-lab-%02d.hcp.eastus.azmk8s.io:443", i))
	}
	err := p.ReviewHosts(context.Background(), port.HostReview{
		Vault: "prod", Plugin: "LAB TEST", Hosts: hosts,
		Reason: "LAB TEST: please check the list scrolls, then press Continue", Fingerprint: "7F3A",
	})
	if err != nil {
		t.Fatal(err)
	}
}
