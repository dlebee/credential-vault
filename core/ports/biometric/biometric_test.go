package biometric_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/dlebee/credential-vault/core/ports/biometric"
)

func TestRequestValidate(t *testing.T) {
	longOK := strings.Repeat("a", biometric.MaxReasonLen)
	longBad := strings.Repeat("a", biometric.MaxReasonLen+1)
	emoji := strings.Repeat("😀", biometric.MaxReasonLen)
	emojiBad := strings.Repeat("😀", biometric.MaxReasonLen+1)
	accent := strings.Repeat("é", biometric.MaxReasonLen)

	tests := []struct {
		name   string
		vault  string
		reason string
		want   error
		text   string // substring required in the error, when want != nil
	}{
		{name: "plain", vault: "prod", reason: "Unlock prod for 10 minutes"},
		{name: "empty vault", reason: "Pair a client"},
		{name: "vault with newline", vault: "prod\n", reason: "Unlock prod"},
		{name: "punctuation and quotes", reason: `Unlock "prod" because Claude asked: run kubectl`},
		{name: "max ascii", reason: longOK},
		{name: "max accents", reason: accent},
		{name: "max emoji", reason: emoji},
		{name: "zwj emoji", reason: "ship 👨‍💻"},
		{name: "nbsp", reason: "unlock\u00a0prod"},
		{name: "empty", reason: "", want: biometric.ErrReasonEmpty},
		{name: "one over ascii", reason: longBad, want: biometric.ErrReasonTooLong, text: "301 characters"},
		{name: "one over emoji", reason: emojiBad, want: biometric.ErrReasonTooLong},
		{name: "huge", reason: strings.Repeat("a", 200_000), want: biometric.ErrReasonTooLong, text: "bytes"},
		{name: "nul", reason: "ab\x00c", want: biometric.ErrReasonControl, text: "U+0000 at byte 2"},
		{name: "newline", reason: "unlock\nprod", want: biometric.ErrReasonControl, text: "U+000A"},
		{name: "crlf", reason: "unlock\r\nprod", want: biometric.ErrReasonControl, text: "U+000D"},
		{name: "tab", reason: "unlock\tprod", want: biometric.ErrReasonControl, text: "U+0009"},
		{name: "esc", reason: "unlock\x1bprod", want: biometric.ErrReasonControl, text: "U+001B"},
		{name: "del", reason: "unlock\x7fprod", want: biometric.ErrReasonControl, text: "U+007F"},
		{name: "c1", reason: "unlock\u0085prod", want: biometric.ErrReasonControl, text: "U+0085"},
		{name: "bidi override", reason: "unlock \u202Eprod", want: biometric.ErrReasonControl, text: "U+202E"},
		{name: "bidi isolate", reason: "unlock \u2066prod", want: biometric.ErrReasonControl, text: "U+2066"},
		{name: "rlm", reason: "unlock\u200Fprod", want: biometric.ErrReasonControl, text: "U+200F"},
		{name: "line separator", reason: "unlock\u2028prod", want: biometric.ErrReasonControl, text: "U+2028"},
		{name: "paragraph separator", reason: "unlock\u2029prod", want: biometric.ErrReasonControl, text: "U+2029"},
		{name: "invalid utf-8", reason: "\xff", want: biometric.ErrReasonUTF8},
		{name: "overlong nul", reason: "\xc0\x80", want: biometric.ErrReasonUTF8},
		{name: "truncated utf-8", reason: "ok\xc3", want: biometric.ErrReasonUTF8},
	}

	for r := rune(0); r < 0x20; r++ {
		tests = append(tests, struct {
			name   string
			vault  string
			reason string
			want   error
			text   string
		}{
			name:   fmt.Sprintf("c0 U+%04X", r),
			reason: "x" + string(r),
			want:   biometric.ErrReasonControl,
			text:   fmt.Sprintf("U+%04X", r),
		})
	}
	for r := rune(0x7F); r <= 0x9F; r++ {
		tests = append(tests, struct {
			name   string
			vault  string
			reason string
			want   error
			text   string
		}{
			name:   fmt.Sprintf("c1 U+%04X", r),
			reason: string(r),
			want:   biometric.ErrReasonControl,
			text:   fmt.Sprintf("U+%04X", r),
		})
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := biometric.Request{Vault: tt.vault, Reason: tt.reason}.Validate()
			if tt.want == nil {
				if err != nil {
					t.Fatalf("Validate: %v", err)
				}
				if tt.reason != "" && utf8.RuneCountInString(tt.reason) > biometric.MaxReasonLen {
					t.Fatalf("accepted %d characters", utf8.RuneCountInString(tt.reason))
				}
				return
			}
			if !errors.Is(err, tt.want) {
				t.Fatalf("Validate error %v, want %v", err, tt.want)
			}
			if tt.text != "" && !strings.Contains(err.Error(), tt.text) {
				t.Fatalf("error %q does not contain %q", err.Error(), tt.text)
			}
			if !strings.Contains(err.Error(), "biometric:") {
				t.Fatalf("error %q lacks package context", err.Error())
			}
		})
	}
}

func TestResult(t *testing.T) {
	tests := []struct {
		res   biometric.Result
		str   string
		valid bool
	}{
		{biometric.Approved, "approved", true},
		{biometric.Cancelled, "cancelled", true},
		{biometric.TimedOut, "timed-out", true},
		{biometric.Unavailable, "unavailable", true},
		{biometric.Result(""), "biometric.Result(unset)", false},
		{biometric.Result("approved "), `biometric.Result("approved ")`, false},
		{biometric.Result("yes"), `biometric.Result("yes")`, false},
	}
	seen := map[biometric.Result]bool{}
	for _, tt := range tests {
		t.Run(tt.str, func(t *testing.T) {
			if got := tt.res.String(); got != tt.str {
				t.Fatalf("String = %q, want %q", got, tt.str)
			}
			if got := tt.res.Valid(); got != tt.valid {
				t.Fatalf("Valid = %v, want %v", got, tt.valid)
			}
		})
		if tt.valid {
			if seen[tt.res] {
				t.Errorf("duplicate valid result %q", tt.res)
			}
			seen[tt.res] = true
		}
	}
	if len(seen) != 4 {
		t.Errorf("got %d valid results, want 4", len(seen))
	}
	var zero biometric.Result
	if zero == biometric.Approved || zero.Valid() {
		t.Fatal("zero Result must not be an approval")
	}
}

// stub locks the Approve signature. The fake is tested in core/fakes/biometric.
type stub struct {
	got biometric.Request
	res biometric.Result
	err error
}

func (s *stub) Approve(_ context.Context, req biometric.Request) (biometric.Result, error) {
	s.got = req
	return s.res, s.err
}

func TestApproverSignature(t *testing.T) {
	s := &stub{res: biometric.Approved}
	var a biometric.Approver = s
	req := biometric.Request{Vault: "prod", Reason: "unlock prod"}
	got, err := a.Approve(context.Background(), req)
	if err != nil || got != biometric.Approved {
		t.Fatalf("Approve = %s, %v", got, err)
	}
	if s.got != req {
		t.Fatalf("approver saw %+v, want %+v", s.got, req)
	}
}
