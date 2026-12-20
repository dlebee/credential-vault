package toolsrc

import (
	"errors"
	"testing"
)

func TestParseRangeMatch(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		expr    string
		version string
		want    bool
		badExpr bool
		badVer  bool
	}{
		{name: "lower bound", expr: ">=1.36 <1.40", version: "1.36.0", want: true},
		{name: "inside range", expr: ">=1.36 <1.40", version: "1.39.2", want: true},
		{name: "v prefix", expr: ">=1.36 <1.40", version: "v1.39.2", want: true},
		{name: "upper excluded", expr: ">=1.36 <1.40", version: "1.40.0", want: false},
		{name: "below range", expr: ">=1.36 <1.40", version: "1.35.9", want: false},
		{name: "comma separator", expr: ">=1.36,<1.40", version: "1.38.1", want: true},
		{name: "spaces after operators", expr: ">= 1.36 < 1.40", version: "1.37.0", want: true},
		{name: "partial upper", expr: ">=2.94 <3", version: "2.94.1", want: true},
		{name: "partial upper end", expr: ">=2.94 <3", version: "3.0.0", want: false},
		{name: "kubelogin range", expr: ">=0.2.22 <0.3", version: "0.2.22", want: true},
		{name: "kubelogin next", expr: ">=0.2.22 <0.3", version: "0.3.0", want: false},
		{name: "gh range", expr: ">=2.108 <3", version: "2.108.0", want: true},
		{name: "git range", expr: ">=2.45 <3", version: "2.47.1", want: true},
		{name: "bash range", expr: ">=5.2 <6", version: "5.2.0", want: true},

		{name: "caret floor", expr: "^2.1", version: "2.1.0", want: true},
		{name: "caret inside", expr: "^2.1", version: "2.9.9", want: true},
		{name: "caret major", expr: "^2.1", version: "3.0.0", want: false},
		{name: "caret below", expr: "^2.1", version: "2.0.9", want: false},
		{name: "caret zero minor", expr: "^0.2.22", version: "0.2.99", want: true},
		{name: "caret zero minor cap", expr: "^0.2.22", version: "0.3.0", want: false},
		{name: "caret patch", expr: "^0.0.3", version: "0.0.3", want: true},
		{name: "caret patch cap", expr: "^0.0.3", version: "0.0.4", want: false},
		{name: "caret bare zero", expr: "^0", version: "0.9.9", want: true},
		{name: "caret bare zero cap", expr: "^0", version: "1.0.0", want: false},

		{name: "tilde floor", expr: "~1.2", version: "1.2.0", want: true},
		{name: "tilde patch", expr: "~1.2", version: "1.2.9", want: true},
		{name: "tilde cap", expr: "~1.2", version: "1.3.0", want: false},
		{name: "tilde below", expr: "~1.2", version: "1.1.9", want: false},
		{name: "tilde full floor", expr: "~1.2.3", version: "1.2.3", want: true},
		{name: "tilde full below", expr: "~1.2.3", version: "1.2.2", want: false},
		{name: "tilde full inside", expr: "~1.2.3", version: "1.2.9", want: true},
		{name: "tilde major", expr: "~1", version: "1.9.0", want: true},
		{name: "tilde major cap", expr: "~1", version: "2.0.0", want: false},

		{name: "wild floor", expr: "1.38.x", version: "1.38.0", want: true},
		{name: "wild inside", expr: "1.38.x", version: "1.38.7", want: true},
		{name: "wild cap", expr: "1.38.x", version: "1.39.0", want: false},
		{name: "wild star", expr: "1.38.*", version: "1.38.1", want: true},
		{name: "wild upper x", expr: "1.38.X", version: "1.38.2", want: true},
		{name: "minor wild", expr: "1.x", version: "1.99.0", want: true},
		{name: "minor wild cap", expr: "1.x", version: "2.0.0", want: false},
		{name: "any", expr: "*", version: "9.8.7", want: true},

		{name: "exact", expr: "3.4.1", version: "3.4.1", want: true},
		{name: "exact v", expr: "3.4.1", version: "v3.4.1", want: true},
		{name: "exact other", expr: "3.4.1", version: "3.4.2", want: false},
		{name: "exact build", expr: "3.4.1", version: "3.4.1+meta", want: true},
		{name: "exact partial means zero", expr: "3.4", version: "3.4.0", want: true},
		{name: "exact partial not later patch", expr: "3.4", version: "3.4.1", want: false},
		{name: "equals operator", expr: "=3.4.1", version: "3.4.1", want: true},

		{name: "prerelease excluded", expr: ">=1.36 <1.40", version: "1.39.0-rc.1", want: false},
		{name: "caret skips prerelease", expr: "^2.1", version: "2.2.0-rc.1", want: false},
		{name: "wild skips prerelease", expr: "1.38.x", version: "1.38.1-rc.1", want: false},
		{name: "exact skips prerelease", expr: "3.4.1", version: "3.4.1-rc.1", want: false},
		{name: "prerelease comparator allows same tuple", expr: ">=1.39.0-rc.1 <1.40", version: "1.39.0-rc.2", want: true},
		{name: "prerelease comparator rejects other tuple", expr: ">=1.39.0-rc.1 <1.40", version: "1.39.1-rc.1", want: false},

		{name: "empty", expr: "   ", badExpr: true},
		{name: "or", expr: ">=1.0 || <2.0", badExpr: true},
		{name: "bare caret", expr: "^", badExpr: true},
		{name: "bare tilde", expr: "~", badExpr: true},
		{name: "dangling op", expr: ">=", badExpr: true},
		{name: "four components", expr: "1.2.3.4", badExpr: true},
		{name: "leading zero", expr: "01.2.3", badExpr: true},
		{name: "word", expr: "foo", badExpr: true},
		{name: "wild not trailing", expr: "1.x.0", badExpr: true},
		{name: "caret combined", expr: "^2.1 >=2.2", badExpr: true},
		{name: "empty pre", expr: "1.2.3-", badExpr: true},

		{name: "bad version", expr: ">=1.36 <1.40", version: "nope", badVer: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rng, err := ParseRange(tt.expr)
			if tt.badExpr {
				if err == nil {
					t.Fatalf("ParseRange(%q) succeeded", tt.expr)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseRange(%q): %v", tt.expr, err)
			}
			if rng.String() != trimSpace(tt.expr) && rng.String() == "" {
				t.Fatalf("String() = %q", rng.String())
			}
			got, err := rng.Match(tt.version)
			if tt.badVer {
				if err == nil {
					t.Fatalf("Match(%q) succeeded", tt.version)
				}
				return
			}
			if err != nil {
				t.Fatalf("Match(%q): %v", tt.version, err)
			}
			if got != tt.want {
				t.Fatalf("Match(%q) = %v, want %v", tt.version, got, tt.want)
			}
		})
	}
}

func TestHighest(t *testing.T) {
	t.Parallel()
	rng, err := ParseRange(">=1.36 <1.40")
	if err != nil {
		t.Fatal(err)
	}
	got, err := rng.Highest([]string{"1.36.1", "v1.40.0", "1.39.2", "1.37.0", "1.39.3-rc.1"})
	if err != nil {
		t.Fatal(err)
	}
	if got != "1.39.2" {
		t.Fatalf("Highest = %s, want 1.39.2", got)
	}

	tests := []struct {
		name     string
		expr     string
		versions []string
		want     string
		wantErr  error
	}{
		{name: "caret", expr: "^2.1", versions: []string{"v2.0.9", "2.1.0", "v2.4.3", "3.0.0"}, want: "2.4.3"},
		{name: "tilde", expr: "~1.2", versions: []string{"1.1.9", "1.2.0", "1.2.9", "1.3.0"}, want: "1.2.9"},
		{name: "wild", expr: "1.38.x", versions: []string{"1.37.9", "1.38.1", "v1.38.4", "1.39.0"}, want: "1.38.4"},
		{name: "exact", expr: "3.4.1", versions: []string{"3.4.0", "v3.4.1", "3.4.2"}, want: "3.4.1"},
		{name: "tie keeps first", expr: "1.2.3", versions: []string{"1.2.3+b", "1.2.3+a"}, want: "1.2.3+b"},
		{name: "none", expr: ">=1.36 <1.40", versions: []string{"1.35.0", "1.40.0"}, wantErr: ErrNoMatch},
		{name: "empty", expr: ">=1", versions: nil, wantErr: ErrNoMatch},
		{name: "bad entry", expr: ">=1", versions: []string{"1.2.3", "nope"}, wantErr: errors.New("version")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r, err := ParseRange(tt.expr)
			if err != nil {
				t.Fatal(err)
			}
			got, err := r.Highest(tt.versions)
			if tt.wantErr != nil {
				if err == nil {
					t.Fatal("expected error")
				}
				if errors.Is(tt.wantErr, ErrNoMatch) && !errors.Is(err, ErrNoMatch) {
					t.Fatalf("error %v, want ErrNoMatch", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Fatalf("got %s, want %s", got, tt.want)
			}
		})
	}
}

func TestZeroRange(t *testing.T) {
	t.Parallel()
	var r Range
	if _, err := r.Match("1.2.3"); err == nil {
		t.Fatal("Match on zero range succeeded")
	}
	if _, err := r.Highest([]string{"1.2.3"}); err == nil {
		t.Fatal("Highest on zero range succeeded")
	}
}

func TestCompare(t *testing.T) {
	t.Parallel()
	tests := []struct {
		a, b string
		want int
	}{
		{"1.2.3", "v1.2.3", 0},
		{"1.2.3", "1.2.4", -1},
		{"1.3.0", "1.2.9", 1},
		{"1.0.0-alpha", "1.0.0-alpha.1", -1},
		{"1.0.0-alpha.1", "1.0.0-alpha.beta", -1},
		{"1.0.0-rc.1", "1.0.0", -1},
		{"1.0.0+b", "1.0.0+a", 0},
	}
	for _, tt := range tests {
		t.Run(tt.a+" vs "+tt.b, func(t *testing.T) {
			t.Parallel()
			got, err := Compare(tt.a, tt.b)
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Fatalf("Compare(%s, %s) = %d, want %d", tt.a, tt.b, got, tt.want)
			}
		})
	}
	if _, err := Compare("nope", "1.0.0"); err == nil {
		t.Fatal("expected error")
	}
}

func trimSpace(s string) string {
	for len(s) > 0 && (s[0] == ' ' || s[0] == '\t') {
		s = s[1:]
	}
	for len(s) > 0 && (s[len(s)-1] == ' ' || s[len(s)-1] == '\t') {
		s = s[:len(s)-1]
	}
	return s
}
