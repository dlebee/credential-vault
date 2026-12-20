package toolsrc

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
)

// ErrNoMatch is returned when no supplied version satisfies a range.
var ErrNoMatch = errors.New("no matching version")

// Range is a version constraint. A version matches when every part of the
// constraint matches. Ranges are built only by [ParseRange]; the zero Range
// returns an error from [Range.Match] and [Range.Highest].
//
// Supported expressions, combined with spaces or commas when a form takes
// more than one comparator:
//
//	>=1.36 <1.40
//	^2.1
//	~1.2
//	1.38.x
//	3.4.1
//
// Versions are semantic: major.minor.patch, an optional pre-release, and
// optional build metadata that is ignored when ordering. A leading "v" is
// accepted. Missing numeric components are zero, so "1.36" is 1.36.0.
// A pre-release matches only when the range itself names a pre-release of
// that same major.minor.patch.
type Range struct {
	raw      string
	parsed   bool
	any      bool
	wild     bool
	lower    version
	upper    version
	hasUpper bool
	cons     []constraint
}

type constraint struct {
	op  string
	ver version
}

type version struct {
	major, minor, patch int
	ncomp               int
	pre                 []ident
}

type ident struct {
	num     int
	str     string
	numeric bool
}

// ParseRange parses a version range. The expression is whitespace-trimmed.
// Caret and tilde expressions cannot be combined with other comparators.
func ParseRange(expr string) (Range, error) {
	raw := strings.TrimSpace(expr)
	if raw == "" {
		return Range{}, errors.New("toolsrc: empty version range")
	}
	if strings.Contains(raw, "||") {
		return Range{}, fmt.Errorf("toolsrc: range %q: or-constraints are not supported", raw)
	}
	if raw[0] == '^' || raw[0] == '~' {
		if strings.IndexFunc(raw, isSep) >= 0 {
			return Range{}, fmt.Errorf("toolsrc: range %q: caret and tilde stand alone", raw)
		}
		return parseCaretOrTilde(raw)
	}
	return parseConstraints(raw)
}

// String returns the expression passed to [ParseRange].
func (r Range) String() string {
	return r.raw
}

// Match reports whether version satisfies the range.
// An unparsable version is an error, not a failed match.
func (r Range) Match(version string) (bool, error) {
	if !r.parsed {
		return false, errors.New("toolsrc: range is zero")
	}
	v, err := parseVersion(version)
	if err != nil {
		return false, fmt.Errorf("toolsrc: range %q: %w", r.raw, err)
	}
	if len(v.pre) > 0 && !r.allowsPre(v) {
		return false, nil
	}
	if r.any {
		return true, nil
	}
	if r.wild {
		if cmpVer(v, r.lower) < 0 {
			return false, nil
		}
		if r.hasUpper && cmpVer(v, r.upper) >= 0 {
			return false, nil
		}
		return true, nil
	}
	for _, c := range r.cons {
		if !c.match(v) {
			return false, nil
		}
	}
	return true, nil
}

// Highest returns the greatest version that matches. The result is the
// matching input string with one leading "v" removed when it is followed by
// a digit. Equal versions keep the first one in the list. An empty list, a
// list with no match, or an unparsable entry returns an error.
func (r Range) Highest(versions []string) (string, error) {
	if !r.parsed {
		return "", errors.New("toolsrc: range is zero")
	}
	if len(versions) == 0 {
		return "", fmt.Errorf("%w: empty version list for %q", ErrNoMatch, r.raw)
	}
	var best version
	var bestRaw string
	found := false
	for _, raw := range versions {
		ok, err := r.Match(raw)
		if err != nil {
			return "", err
		}
		if !ok {
			continue
		}
		v, err := parseVersion(raw)
		if err != nil {
			return "", err
		}
		if !found || cmpVer(v, best) > 0 {
			found = true
			best = v
			bestRaw = strings.TrimSpace(raw)
		}
	}
	if !found {
		return "", fmt.Errorf("%w: %q", ErrNoMatch, r.raw)
	}
	return trimV(bestRaw), nil
}

// Compare orders two versions. It returns -1 when a is less than b, 0 when
// they are equal, and 1 when a is greater. Build metadata is ignored. A
// leading "v" is ignored. An unparsable version returns an error.
func Compare(a, b string) (int, error) {
	av, err := parseVersion(a)
	if err != nil {
		return 0, err
	}
	bv, err := parseVersion(b)
	if err != nil {
		return 0, err
	}
	return cmpVer(av, bv), nil
}

func (r Range) allowsPre(v version) bool {
	if r.wild || r.any {
		return false
	}
	for _, c := range r.cons {
		if len(c.ver.pre) > 0 && c.ver.major == v.major && c.ver.minor == v.minor && c.ver.patch == v.patch {
			return true
		}
	}
	return false
}

func (c constraint) match(v version) bool {
	cmp := cmpVer(v, c.ver)
	switch c.op {
	case "=":
		return cmp == 0
	case ">":
		return cmp > 0
	case ">=":
		return cmp >= 0
	case "<":
		return cmp < 0
	case "<=":
		return cmp <= 0
	default:
		return false
	}
}

func parseCaretOrTilde(raw string) (Range, error) {
	op := raw[0]
	body := strings.TrimSpace(raw[1:])
	if body == "" {
		return Range{}, fmt.Errorf("toolsrc: range %q: missing version", raw)
	}
	v, err := parseVersion(body)
	if err != nil {
		return Range{}, fmt.Errorf("toolsrc: range %q: %w", raw, err)
	}
	upper := tildeUpper(v)
	if op == '^' {
		upper = caretUpper(v)
	}
	return Range{
		raw:    raw,
		parsed: true,
		cons: []constraint{
			{op: ">=", ver: v},
			{op: "<", ver: upper},
		},
	}, nil
}

func caretUpper(v version) version {
	if v.major > 0 {
		return version{major: v.major + 1}
	}
	if v.ncomp >= 2 && v.minor > 0 {
		return version{minor: v.minor + 1}
	}
	if v.ncomp >= 3 && v.minor == 0 {
		return version{patch: v.patch + 1}
	}
	if v.ncomp == 1 {
		return version{major: v.major + 1}
	}
	return version{minor: v.minor + 1}
}

func tildeUpper(v version) version {
	if v.ncomp >= 2 {
		return version{major: v.major, minor: v.minor + 1}
	}
	return version{major: v.major + 1}
}

func parseConstraints(raw string) (Range, error) {
	var cons []constraint
	rest := raw
	for {
		rest = strings.TrimLeftFunc(rest, isSep)
		if rest == "" {
			break
		}
		if op, ok := leadingOp(rest); ok {
			rest = strings.TrimLeftFunc(rest[len(op):], isSep)
			tok, next := readToken(rest)
			if tok == "" {
				return Range{}, fmt.Errorf("toolsrc: range %q: missing version after %s", raw, op)
			}
			if looksWild(tok) {
				return Range{}, fmt.Errorf("toolsrc: range %q: wildcard %q cannot take a comparator", raw, tok)
			}
			v, err := parseVersion(tok)
			if err != nil {
				return Range{}, fmt.Errorf("toolsrc: range %q: %w", raw, err)
			}
			if op == "==" {
				op = "="
			}
			cons = append(cons, constraint{op: op, ver: v})
			rest = next
			continue
		}
		if len(cons) > 0 {
			tok, _ := readToken(rest)
			return Range{}, fmt.Errorf("toolsrc: range %q: unexpected %q", raw, tok)
		}
		tok, next := readToken(rest)
		if strings.TrimLeftFunc(next, isSep) != "" {
			return Range{}, fmt.Errorf("toolsrc: range %q: extra input after %q", raw, tok)
		}
		if r, ok, err := parseWild(raw, tok); ok || err != nil {
			return r, err
		}
		v, err := parseVersion(tok)
		if err != nil {
			return Range{}, fmt.Errorf("toolsrc: range %q: %w", raw, err)
		}
		return Range{raw: raw, parsed: true, cons: []constraint{{op: "=", ver: v}}}, nil
	}
	if len(cons) == 0 {
		return Range{}, fmt.Errorf("toolsrc: range %q: empty", raw)
	}
	return Range{raw: raw, parsed: true, cons: cons}, nil
}

func parseWild(raw, tok string) (Range, bool, error) {
	if !looksWild(tok) {
		return Range{}, false, nil
	}
	if strings.ContainsAny(tok, "-+") {
		return Range{}, false, fmt.Errorf("toolsrc: range %q: invalid wildcard %q", raw, tok)
	}
	parts := strings.Split(tok, ".")
	if len(parts) > 3 {
		return Range{}, false, fmt.Errorf("toolsrc: range %q: invalid wildcard %q", raw, tok)
	}
	nums := make([]int, len(parts))
	seenWild := false
	any := true
	for i, p := range parts {
		if p == "x" || p == "X" || p == "*" {
			seenWild = true
			nums[i] = -1
			continue
		}
		if seenWild {
			return Range{}, false, fmt.Errorf("toolsrc: range %q: wildcard %q is not trailing", raw, tok)
		}
		n, err := parseNum(p)
		if err != nil {
			return Range{}, false, fmt.Errorf("toolsrc: range %q: %w", raw, err)
		}
		nums[i] = n
		any = false
	}
	if !seenWild {
		return Range{}, false, nil
	}
	if any {
		return Range{raw: raw, parsed: true, any: true}, true, nil
	}
	lower := version{ncomp: 3}
	upper := version{ncomp: 3}
	switch len(parts) {
	case 1:
		lower.major = nums[0]
		upper.major = nums[0] + 1
	case 2:
		lower.major, lower.minor = nums[0], 0
		if nums[1] >= 0 {
			lower.minor = nums[1]
			upper.major, upper.minor = nums[0], nums[1]+1
		} else {
			upper.major = nums[0] + 1
		}
	default:
		lower.major = nums[0]
		if nums[1] < 0 {
			upper.major = nums[0] + 1
			break
		}
		lower.minor = nums[1]
		if nums[2] < 0 {
			upper.major, upper.minor = nums[0], nums[1]+1
			break
		}
		return Range{}, false, fmt.Errorf("toolsrc: range %q: invalid wildcard %q", raw, tok)
	}
	return Range{raw: raw, parsed: true, wild: true, lower: lower, upper: upper, hasUpper: true}, true, nil
}

func looksWild(tok string) bool {
	for _, p := range strings.Split(tok, ".") {
		if p == "x" || p == "X" || p == "*" {
			return true
		}
	}
	return false
}

func leadingOp(s string) (string, bool) {
	for _, op := range []string{">=", "<=", "==", ">", "<", "="} {
		if strings.HasPrefix(s, op) {
			return op, true
		}
	}
	return "", false
}

func readToken(s string) (string, string) {
	i := strings.IndexFunc(s, isSep)
	if i < 0 {
		return s, ""
	}
	return s[:i], s[i:]
}

func isSep(r rune) bool {
	return r == ',' || unicode.IsSpace(r)
}

func parseVersion(s string) (version, error) {
	orig := s
	s = trimV(s)
	if s == "" {
		return version{}, fmt.Errorf("toolsrc: version %q: empty", orig)
	}
	if i := strings.IndexByte(s, '+'); i >= 0 {
		s = s[:i]
	}
	var pre string
	if i := strings.IndexByte(s, '-'); i >= 0 {
		pre = s[i+1:]
		s = s[:i]
		if pre == "" {
			return version{}, fmt.Errorf("toolsrc: version %q: empty pre-release", orig)
		}
	}
	if s == "" {
		return version{}, fmt.Errorf("toolsrc: version %q: empty", orig)
	}
	parts := strings.Split(s, ".")
	if len(parts) > 3 {
		return version{}, fmt.Errorf("toolsrc: version %q: want major.minor.patch", orig)
	}
	var v version
	v.ncomp = len(parts)
	nums := []*int{&v.major, &v.minor, &v.patch}
	for i, p := range parts {
		n, err := parseNum(p)
		if err != nil {
			return version{}, fmt.Errorf("toolsrc: version %q: %w", orig, err)
		}
		*nums[i] = n
	}
	if pre != "" {
		for _, b := range strings.Split(pre, ".") {
			id, err := parseIdent(b)
			if err != nil {
				return version{}, fmt.Errorf("toolsrc: version %q: %w", orig, err)
			}
			v.pre = append(v.pre, id)
		}
	}
	return v, nil
}

func parseNum(s string) (int, error) {
	if s == "" || len(s) > 9 {
		return 0, fmt.Errorf("bad number %q", s)
	}
	if s[0] == '0' && len(s) > 1 {
		return 0, fmt.Errorf("leading zero in %q", s)
	}
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("bad number %q", s)
		}
		n = n*10 + int(c-'0')
	}
	return n, nil
}

func parseIdent(s string) (ident, error) {
	if s == "" {
		return ident{}, errors.New("empty pre-release identifier")
	}
	numeric := true
	for _, c := range s {
		switch {
		case c >= '0' && c <= '9':
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '-':
			numeric = false
		default:
			return ident{}, fmt.Errorf("bad pre-release identifier %q", s)
		}
	}
	if numeric {
		n, err := parseNum(s)
		if err != nil {
			return ident{}, err
		}
		return ident{num: n, numeric: true, str: s}, nil
	}
	return ident{str: s}, nil
}

func cmpVer(a, b version) int {
	if c := cmpInt(a.major, b.major); c != 0 {
		return c
	}
	if c := cmpInt(a.minor, b.minor); c != 0 {
		return c
	}
	if c := cmpInt(a.patch, b.patch); c != 0 {
		return c
	}
	if len(a.pre) == 0 && len(b.pre) == 0 {
		return 0
	}
	if len(a.pre) == 0 {
		return 1
	}
	if len(b.pre) == 0 {
		return -1
	}
	n := len(a.pre)
	if len(b.pre) < n {
		n = len(b.pre)
	}
	for i := 0; i < n; i++ {
		if c := cmpIdent(a.pre[i], b.pre[i]); c != 0 {
			return c
		}
	}
	return cmpInt(len(a.pre), len(b.pre))
}

func cmpIdent(a, b ident) int {
	if a.numeric && b.numeric {
		return cmpInt(a.num, b.num)
	}
	if a.numeric && !b.numeric {
		return -1
	}
	if !a.numeric && b.numeric {
		return 1
	}
	return strings.Compare(a.str, b.str)
}

func cmpInt(a, b int) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

func trimV(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && (s[0] == 'v' || s[0] == 'V') && s[1] >= '0' && s[1] <= '9' {
		return s[1:]
	}
	return s
}
