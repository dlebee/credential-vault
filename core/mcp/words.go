package mcp

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/dlebee/credential-vault/core/promptwords"
)

const (
	helperName    = "credential-vault"
	reasonMaxRune = 100
	nameMaxRune   = 32
)

// dialogText is the Touch ID dialog as macOS composes it from a reason.
func dialogText(localizedReason string) string {
	return fmt.Sprintf("%s is trying to %s.\nApprove to allow this.", helperName, localizedReason)
}

// unlockReason is the Touch ID sentence for an unlock a paired app asked
// for. The app name comes from the pairing record, never from the request.
//
//	unlock vault “dev” for 15 minutes because Claude Desktop asked: “run kubectl get pods”
func unlockReason(app, vault, dur, why string) string {
	r := fmt.Sprintf("unlock vault “%s” for %s because %s asked", vault, dur, app)
	if why != "" {
		r += ": “" + why + "”"
	}
	return r
}

// extendReason is the approval sentence for more time on an open vault.
// The time counts from the approval; it is not added to what is left.
//
//	keep vault “dev” open for 5 minutes from now because Claude Desktop asked: “push the branch”
func extendReason(app, vault, dur, why string) string {
	r := fmt.Sprintf("keep vault “%s” open for %s from now because %s asked", vault, dur, app)
	if why != "" {
		r += ": “" + why + "”"
	}
	return r
}

// timeLeft is d to the second, rounded down: "4 minutes 10 seconds".
func timeLeft(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	unit := func(n int, name string) string {
		if n == 1 {
			return "1 " + name
		}
		return fmt.Sprintf("%d %ss", n, name)
	}
	var parts []string
	if h := int(d / time.Hour); h > 0 {
		parts = append(parts, unit(h, "hour"))
	}
	if m := int(d % time.Hour / time.Minute); m > 0 {
		parts = append(parts, unit(m, "minute"))
	}
	if s := int(d % time.Minute / time.Second); s > 0 || len(parts) == 0 {
		parts = append(parts, unit(s, "second"))
	}
	return strings.Join(parts, " ")
}

func pairReason(name string) string {
	return "pair " + name + " with credential-vault"
}

func revealReason(name string) string {
	return "show the pairing code for " + name
}

func enableReason() string {
	return "turn MCP on"
}

// errReasonLetters refuses a reason with letters the prompt could not show
// plainly.
var errReasonLetters = errors.New("the reason can only use plain letters (a-z), digits and common punctuation: say what you will do, e.g. \"run kubectl get pods\"")

// cleanReason makes a client's words safe to show inside quotes (see
// promptwords.Clean). Words in another script are refused, not changed.
func cleanReason(s string) (string, error) {
	out, err := promptwords.Clean(s, reasonMaxRune)
	if err != nil {
		return "", errReasonLetters
	}
	return out, nil
}

var reservedNames = []string{"you", "credential-vault", "the credential-vault app", "macos", "system", "apple", "touch id", "administrator"}

// cleanAppName checks the display name the user types when pairing.
func cleanAppName(s string) (string, error) {
	n := strings.Join(strings.Fields(s), " ")
	if n == "" || len([]rune(n)) > nameMaxRune {
		return "", fmt.Errorf("mcp: an app name is 1 to %d characters", nameMaxRune)
	}
	for _, r := range n {
		if !(r < 128 && (unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune(" .-_()+", r))) {
			return "", fmt.Errorf("mcp: an app name is ASCII letters, digits, spaces and . - _ ( ) + only")
		}
	}
	for _, x := range reservedNames {
		if strings.EqualFold(n, x) {
			return "", fmt.Errorf("mcp: %q is reserved", n)
		}
	}
	return n, nil
}

func nameKey(n string) string { return strings.ToLower(strings.Join(strings.Fields(n), " ")) }

// cleanClientInfo is what an app calls itself, made safe to show and to
// record. Letters cleanReason refuses are left out.
func cleanClientInfo(s string) string {
	out, err := cleanReason(s)
	if err != nil {
		plain := strings.Map(func(r rune) rune {
			if r >= ' ' && r < 0x7f {
				return r
			}
			return ' '
		}, s)
		out, _ = cleanReason(plain)
	}
	return out
}

// errReasonNames answers a reason that names another paired app. It does
// not say which name, so the answer cannot be used to find out what is paired.
const errReasonNames = "the reason can't name an app: say what you will do, e.g. \"run kubectl get pods\""

// reasonProblem refuses a reason that reads like prompt text. Letter
// case, accents, punctuation and spacing do not hide a phrase.
func reasonProblem(clean string, others []string) string {
	if bad := promptwords.PromptPhrase(clean); bad != "" {
		return fmt.Sprintf("the reason can't contain %q: say what you will do, e.g. \"run kubectl get pods\"", bad)
	}
	for _, n := range others {
		if n != "" && promptwords.Has(clean, n) {
			return errReasonNames
		}
	}
	return ""
}

// slug is an app name as a file name: "Claude Desktop" → "claude-desktop".
func slug(n string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(n) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			dash = false
		} else if !dash && b.Len() > 0 {
			b.WriteByte('-')
			dash = true
		}
	}
	s := strings.TrimRight(b.String(), "-")
	if s == "" {
		s = "client"
	}
	return s
}

func humanDuration(d time.Duration) string {
	if d <= 0 {
		return "0 minutes"
	}
	if d%time.Hour == 0 {
		h := int(d / time.Hour)
		if h == 1 {
			return "1 hour"
		}
		return fmt.Sprintf("%d hours", h)
	}
	m := int(d / time.Minute)
	if m <= 1 && d < 2*time.Minute {
		return "1 minute"
	}
	if m < 1 {
		m = 1
	}
	return fmt.Sprintf("%d minutes", m)
}

func ago(now, t time.Time) string {
	if t.IsZero() {
		return ""
	}
	d := now.Sub(t)
	switch {
	case d < time.Minute:
		return "just now"
	case d < 2*time.Minute:
		return "1 minute ago"
	case d < time.Hour:
		return fmt.Sprintf("%d minutes ago", int(d.Minutes()))
	case d < 2*time.Hour:
		return "1 hour ago"
	case d < 48*time.Hour:
		return fmt.Sprintf("%d hours ago", int(d.Hours()))
	}
	return fmt.Sprintf("%d days ago", int(d.Hours()/24))
}
