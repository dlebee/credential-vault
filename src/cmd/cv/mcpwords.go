package main

// What MCP clients can make prompts say. macOS builds the Touch ID dialog
// from a fixed template (LocalAuthentication's UIAgent.loctable, macOS 26):
//
//	APP_ASKING_AUTH = "%@ is trying to %@."
//	TOUCH_ID_AUTH   = "Touch ID to allow this."
//
// The first %@ is the asking app (the engine helper, "credential-vault");
// the second is LAContext.localizedReason. So a reason is a verb phrase
// with no trailing period, and it can't move the app name. The client's
// name in it always comes from the pairing record, never from a request.

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
)

const (
	helperName    = "credential-vault" // CFBundleName of Contents/Helpers/credential-vault.app
	reasonMaxRune = 100                // a client's reason, after cleaning
	nameMaxRune   = 32                 // a client's display name
)

// dialogText is the Touch ID dialog as macOS composes it from a reason.
// Tests and docs use it; nothing shows it.
func dialogText(localizedReason string) string {
	return fmt.Sprintf("%s is trying to %s.\nTouch ID to allow this.", helperName, localizedReason)
}

// mcpUnlockReason is the localizedReason for an unlock a paired client asked
// for. label is vault.Label ("vault “dev”"), dur vault.Human ("10 minutes").
//
//	credential-vault is trying to unlock vault “dev” for 10 minutes because Claude asked: “run kubectl get pods”.
func mcpUnlockReason(client, label, dur, why string) string {
	r := fmt.Sprintf("unlock %s for %s because %s asked", label, dur, client)
	if why != "" {
		r += ": “" + why + "”"
	}
	return r
}

// mcpAskingLine is the app's own line while the prompt is up. The app draws
// it, so unlike the system dialog it can start with the client's name.
func mcpAskingLine(client, vaultName string) string {
	return fmt.Sprintf("%s is trying to unlock vault “%s”…", client, vaultName)
}

// pairReason is the localizedReason when the user pairs a client in the app.
//
//	credential-vault is trying to let Claude Code see your vaults and ask to unlock them.
func pairReason(client string) string {
	return fmt.Sprintf("let %s see your vaults and ask to unlock them", client)
}

// cleanReason makes a client's words safe to show inside quotes in a
// security prompt: no control or format characters (bidi overrides, zero
// width), no line breaks, no quote marks that could close ours, one space
// between words, no trailing period (macOS adds one), at most
// reasonMaxRune characters.
func cleanReason(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '“' || r == '”' || r == '"' || r == '„' || r == '‟' || r == '«' || r == '»' || r == '＂':
			b.WriteRune('\'')
		case unicode.Is(unicode.Cc, r), unicode.Is(unicode.Cf, r), unicode.Is(unicode.Co, r), unicode.Is(unicode.Cs, r),
			unicode.Is(unicode.Zl, r), unicode.Is(unicode.Zp, r), r == unicode.ReplacementChar:
			b.WriteRune(' ')
		default:
			b.WriteRune(r)
		}
	}
	out := strings.Join(strings.Fields(b.String()), " ")
	out = strings.TrimLeft(out, ".,;:'- ")
	out = strings.TrimRight(out, ". ")
	if rs := []rune(out); len(rs) > reasonMaxRune {
		cut := string(rs[:reasonMaxRune-1])
		if i := strings.LastIndexByte(cut, ' '); i > reasonMaxRune/2 {
			cut = cut[:i]
		}
		out = strings.TrimRight(cut, ".,;: ") + "…"
	}
	return out
}

var reservedNames = []string{"you", "credential-vault", "the credential-vault app", "macos", "system", "apple", "touch id", "administrator"}

// cleanClientName checks the display name the user types when pairing. It
// goes into every unlock prompt, so it must be short plain text.
func cleanClientName(s string) (string, error) {
	n := strings.Join(strings.Fields(s), " ")
	if n == "" || len([]rune(n)) > nameMaxRune {
		return "", fmt.Errorf("a client name is 1 to %d characters", nameMaxRune)
	}
	for _, r := range n {
		// ASCII only: no look-alike letters from other scripts ("Сlaude"
		// with a Cyrillic С) in a name every prompt trusts.
		if !(r < 128 && (unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune(" .-_()+", r))) {
			return "", errors.New("a client name is ASCII letters, digits, spaces and . - _ ( ) + only")
		}
	}
	for _, x := range reservedNames {
		if strings.EqualFold(n, x) {
			return "", fmt.Errorf("%q is reserved", n)
		}
	}
	return n, nil
}

// nameKey folds a name for the uniqueness check, so "Claude" and "claude "
// can't both be paired.
func nameKey(n string) string { return strings.ToLower(strings.Join(strings.Fields(n), " ")) }

// reasonProblem refuses, before any prompt, a reason that reads like prompt
// text: it only makes sense as an attempt to make the dialog say something
// else. others are the other paired clients' names.
func reasonProblem(clean string, others []string) string {
	low := strings.ToLower(clean)
	for _, bad := range []string{"is trying to", "touch id", "credential-vault", "allow this", "asked:"} {
		if strings.Contains(low, bad) {
			return fmt.Sprintf("the reason can't contain %q: say what you will do, e.g. \"run kubectl get pods\"", bad)
		}
	}
	for _, n := range others {
		if strings.Contains(low, nameKey(n)) {
			return fmt.Sprintf("the reason can't name another paired client (%q)", n)
		}
	}
	return ""
}

// slug is a client name as a file name: "Claude Code" → "claude-code".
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
