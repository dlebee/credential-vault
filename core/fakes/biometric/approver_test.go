//go:build fakes

package biometric_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	fake "github.com/dlebee/credential-vault/core/fakes/biometric"
	"github.com/dlebee/credential-vault/core/ports/biometric"
)

func TestScriptQueue(t *testing.T) {
	tests := []struct {
		name   string
		script []biometric.Result
		want   []biometric.Result
	}{
		{
			name: "empty script cancels",
			want: []biometric.Result{biometric.Cancelled},
		},
		{
			name:   "scripted then default",
			script: []biometric.Result{biometric.Approved},
			want:   []biometric.Result{biometric.Approved, biometric.Cancelled},
		},
		{
			name: "each outcome",
			script: []biometric.Result{
				biometric.Approved,
				biometric.Cancelled,
				biometric.TimedOut,
				biometric.Unavailable,
			},
			want: []biometric.Result{
				biometric.Approved,
				biometric.Cancelled,
				biometric.TimedOut,
				biometric.Unavailable,
				biometric.Cancelled,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := fake.New()
			if err := a.Script(tt.script...); err != nil {
				t.Fatal(err)
			}
			if got := a.Queued(); got != len(tt.script) {
				t.Fatalf("queued %d, want %d", got, len(tt.script))
			}
			for i, want := range tt.want {
				got, err := a.Approve(context.Background(), biometric.Request{
					Vault:  fmt.Sprintf("vault-%d", i),
					Reason: fmt.Sprintf("reason %d", i),
				})
				if err != nil {
					t.Fatalf("call %d: %v", i, err)
				}
				if got != want {
					t.Fatalf("call %d: got %s, want %s", i, got, want)
				}
			}
			got := a.Requests()
			if len(got) != len(tt.want) {
				t.Fatalf("recorded %d requests, want %d", len(got), len(tt.want))
			}
			for i, req := range got {
				wantVault := fmt.Sprintf("vault-%d", i)
				wantReason := fmt.Sprintf("reason %d", i)
				if req.Vault != wantVault || req.Reason != wantReason {
					t.Fatalf("recorded[%d] = %+v", i, req)
				}
			}
			if a.Queued() != 0 {
				t.Fatalf("queued %d after the script was consumed", a.Queued())
			}
		})
	}
}

func TestScriptRejectsUnknown(t *testing.T) {
	tests := []struct {
		name   string
		script []biometric.Result
		bad    []biometric.Result
		queued int
	}{
		{name: "unknown", script: []biometric.Result{biometric.Approved}, bad: []biometric.Result{biometric.Result("yes")}, queued: 1},
		{name: "unset", script: nil, bad: []biometric.Result{biometric.Result("")}, queued: 0},
		{name: "mixed batch", script: []biometric.Result{biometric.TimedOut}, bad: []biometric.Result{biometric.Approved, biometric.Result("no")}, queued: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := fake.New()
			if err := a.Script(tt.script...); err != nil {
				t.Fatal(err)
			}
			err := a.Script(tt.bad...)
			if !errors.Is(err, fake.ErrBadResult) {
				t.Fatalf("Script error %v, want ErrBadResult", err)
			}
			if got := a.Queued(); got != tt.queued {
				t.Fatalf("queued %d, want %d", got, tt.queued)
			}
		})
	}
}

func TestDoesNotShow(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	expired, cancelExpired := context.WithDeadline(context.Background(), time.Now().Add(-time.Millisecond))
	defer cancelExpired()

	tests := []struct {
		name   string
		reason string
		ctx    context.Context
		want   error
	}{
		{name: "empty reason", reason: "", ctx: context.Background(), want: biometric.ErrReasonEmpty},
		{name: "control character", reason: "no\nthanks", ctx: context.Background(), want: biometric.ErrReasonControl},
		{name: "too long", reason: strings.Repeat("x", biometric.MaxReasonLen+1), ctx: context.Background(), want: biometric.ErrReasonTooLong},
		{name: "bad utf-8", reason: "\xff", ctx: context.Background(), want: biometric.ErrReasonUTF8},
		{name: "already cancelled", reason: "unlock", ctx: cancelled, want: context.Canceled},
		{name: "already expired", reason: "unlock", ctx: expired, want: context.DeadlineExceeded},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := fake.New()
			if err := a.Script(biometric.Approved); err != nil {
				t.Fatal(err)
			}
			shown := false
			if err := a.SetOnPrompt(func(biometric.Request) { shown = true }); err != nil {
				t.Fatal(err)
			}
			_, err := a.Approve(tt.ctx, biometric.Request{Vault: "prod", Reason: tt.reason})
			if !errors.Is(err, tt.want) {
				t.Fatalf("Approve error %v, want %v", err, tt.want)
			}
			if shown {
				t.Fatal("dialog was shown")
			}
			if reqs := a.Requests(); len(reqs) != 0 {
				t.Fatalf("recorded %+v", reqs)
			}
			if a.Queued() != 1 {
				t.Fatalf("queued %d, want the scripted approval kept", a.Queued())
			}
			got, err := a.Approve(context.Background(), biometric.Request{Vault: "prod", Reason: "unlock"})
			if err != nil || got != biometric.Approved {
				t.Fatalf("follow-up = %s, %v", got, err)
			}
		})
	}
}

func TestNilInputs(t *testing.T) {
	var a *fake.Approver
	if _, err := a.Approve(context.Background(), biometric.Request{Reason: "unlock"}); err == nil {
		t.Fatal("nil approver returned no error")
	}
	if err := a.Script(biometric.Approved); err == nil {
		t.Fatal("nil Script returned no error")
	}
	if err := a.SetDelay(0); err == nil {
		t.Fatal("nil SetDelay returned no error")
	}
	if err := a.SetOnPrompt(func(biometric.Request) {}); err == nil {
		t.Fatal("nil SetOnPrompt returned no error")
	}
	if a.Requests() != nil || a.Queued() != 0 {
		t.Fatal("nil approver reported state")
	}

	live := fake.New()
	if _, err := live.Approve(nil, biometric.Request{Reason: "unlock"}); err == nil || !strings.Contains(err.Error(), "nil context") {
		t.Fatalf("nil context: %v", err)
	}
	if live.Queued() != 0 || len(live.Requests()) != 0 {
		t.Fatal("nil context consumed a prompt")
	}
}

func TestNegativeDelay(t *testing.T) {
	a := fake.New()
	if err := a.SetDelay(0); err != nil {
		t.Fatal(err)
	}
	if err := a.SetDelay(-time.Millisecond); err == nil {
		t.Fatal("negative delay accepted")
	}
	if err := a.Script(biometric.Approved); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	got, err := a.Approve(context.Background(), biometric.Request{Reason: "unlock"})
	if err != nil || got != biometric.Approved {
		t.Fatalf("Approve = %s, %v", got, err)
	}
	if time.Since(start) > 50*time.Millisecond {
		t.Fatalf("rejected delay still waited %s", time.Since(start))
	}
}

func TestDelayAndFullReason(t *testing.T) {
	a := fake.New()
	reason := strings.Repeat("r", biometric.MaxReasonLen)
	if err := a.Script(biometric.Approved); err != nil {
		t.Fatal(err)
	}
	if err := a.SetDelay(50 * time.Millisecond); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	got, err := a.Approve(ctx, biometric.Request{Vault: "prod", Reason: reason})
	elapsed := time.Since(start)
	if err != nil || got != biometric.Approved {
		t.Fatalf("Approve = %s, %v", got, err)
	}
	if elapsed < 30*time.Millisecond {
		t.Fatalf("delay not applied: returned in %s", elapsed)
	}
	reqs := a.Requests()
	if len(reqs) != 1 || reqs[0].Reason != reason || reqs[0].Vault != "prod" {
		t.Fatalf("recorded %+v", reqs)
	}
}

func TestWithdrawWhileShown(t *testing.T) {
	tests := []struct {
		name  string
		delay time.Duration
	}{
		{name: "during delay", delay: 100 * time.Millisecond},
		{name: "hook cancels with no delay", delay: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := fake.New()
			if err := a.Script(biometric.Approved); err != nil {
				t.Fatal(err)
			}
			if err := a.SetDelay(tt.delay); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if err := a.SetOnPrompt(func(biometric.Request) {
				_ = a.Requests()
				_ = a.Queued()
				cancel()
			}); err != nil {
				t.Fatal(err)
			}

			type outcome struct {
				res biometric.Result
				err error
			}
			ch := make(chan outcome, 1)
			go func() {
				res, err := a.Approve(ctx, biometric.Request{Vault: "prod", Reason: "unlock prod"})
				ch <- outcome{res, err}
			}()
			select {
			case got := <-ch:
				if !errors.Is(got.err, context.Canceled) {
					t.Fatalf("Approve = %s, %v", got.res, got.err)
				}
				if got.res.Valid() {
					t.Fatalf("result %s returned with an error", got.res)
				}
			case <-time.After(100 * time.Millisecond):
				t.Fatal("Approve did not return after the dialog was withdrawn")
			}
			if a.Queued() != 0 {
				t.Fatalf("queued %d; a withdrawn prompt must consume its scripted result", a.Queued())
			}
			reqs := a.Requests()
			if len(reqs) != 1 || reqs[0].Reason != "unlock prod" || reqs[0].Vault != "prod" {
				t.Fatalf("recorded %+v", reqs)
			}
			got, err := a.Approve(context.Background(), biometric.Request{Reason: "again"})
			if err != nil || got != biometric.Cancelled {
				t.Fatalf("next prompt = %s, %v; want the default cancel", got, err)
			}
		})
	}
}

func TestConcurrent(t *testing.T) {
	delays := []time.Duration{0, time.Millisecond}
	for _, delay := range delays {
		t.Run(delay.String(), func(t *testing.T) {
			a := fake.New()
			const n = 32
			var wg sync.WaitGroup
			type outcome struct {
				res biometric.Result
				err error
			}
			out := make(chan outcome, n)
			wg.Add(n * 2)
			for i := 0; i < n; i++ {
				go func() {
					defer wg.Done()
					if err := a.Script(biometric.Approved); err != nil {
						t.Errorf("Script: %v", err)
					}
				}()
				go func(i int) {
					defer wg.Done()
					res, err := a.Approve(context.Background(), biometric.Request{
						Vault:  "prod",
						Reason: fmt.Sprintf("reason %d", i),
					})
					out <- outcome{res, err}
				}(i)
			}
			wg.Add(2)
			go func() {
				defer wg.Done()
				for i := 0; i < n; i++ {
					_ = a.Requests()
					_ = a.Queued()
				}
			}()
			go func() {
				defer wg.Done()
				for i := 0; i < n; i++ {
					if err := a.SetDelay(delay); err != nil {
						t.Errorf("SetDelay: %v", err)
					}
					if err := a.SetOnPrompt(nil); err != nil {
						t.Errorf("SetOnPrompt: %v", err)
					}
				}
			}()
			wg.Wait()
			close(out)

			var approved, cancelled int
			reasons := map[string]int{}
			for got := range out {
				if got.err != nil {
					t.Errorf("call: %v", got.err)
					continue
				}
				switch got.res {
				case biometric.Approved:
					approved++
				case biometric.Cancelled:
					cancelled++
				default:
					if got.res != "" {
						t.Errorf("unexpected result %s", got.res)
					}
				}
			}
			for _, req := range a.Requests() {
				reasons[req.Reason]++
				if req.Vault != "prod" {
					t.Errorf("vault %q", req.Vault)
				}
			}
			if approved+a.Queued() != n {
				t.Errorf("approved %d + queued %d, want %d scripted approvals", approved, a.Queued(), n)
			}
			if approved+cancelled != n {
				t.Errorf("approved %d + cancelled %d, want %d prompts", approved, cancelled, n)
			}
			if len(a.Requests()) != n {
				t.Errorf("recorded %d requests, want %d", len(a.Requests()), n)
			}
			for i := 0; i < n; i++ {
				if reasons[fmt.Sprintf("reason %d", i)] != 1 {
					t.Errorf("reason %d recorded %d times", i, reasons[fmt.Sprintf("reason %d", i)])
				}
			}
		})
	}
}
