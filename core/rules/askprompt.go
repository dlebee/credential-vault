package rules

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/ports/prompt"
	"github.com/dlebee/credential-vault/core/promptwords"
)

// askWordsKeep is how many characters of the plugin's own words a prompt
// keeps room for while addresses are packed into it. Addresses come
// first: a prompt that is full of addresses drops the words.
const askWordsKeep = 60

// askWordsMin is the fewest characters of the plugin's words worth
// showing. With less room than this, the words are left out.
const askWordsMin = 16

// askPrompt is one Touch ID prompt of AskMany: the addresses it names
// and the exact text it shows. Approving it adds those addresses only.
type askPrompt struct {
	hosts []string
	text  string
}

// A rule lets every daemon in the vault connect, whichever plugin asked
// for it, so every prompt says the vault may reach the address and names
// the plugin only as the one that asked.

// askPrompts splits hosts into prompts whose text fits the Touch ID
// limit and names every address it would allow. A list that fits in one
// prompt gives one prompt. The plugin's reason goes after the addresses,
// quoted and attributed to the plugin, cut short when space is tight and
// left out before any address is. An address too long to show even on
// its own fails the whole call before any prompt is shown.
//
// listed returns the " (listed by …)" note for a group of hosts, or "".
func askPrompts(title, vault string, hosts []string, listed func([]string) string, reason string) ([]askPrompt, error) {
	if len(hosts) == 0 {
		return nil, nil
	}
	words := askWords(reason)
	wordsLen := utf8.RuneCountInString(words)
	keep := 0
	if wordsLen > 0 {
		keep = runes(wordsFrame(title)) + min(wordsLen, askWordsKeep)
	}
	// The part label of a split list is "Part i of n. "; packing assumes
	// the widest label the list could need, so the real one fits, except
	// beside an address that only fits alone, where it is left out.
	widest := len(hosts)

	var groups [][]string
	var cur []string
	for _, h := range hosts {
		next := append(append([]string(nil), cur...), h)
		if runes(askHead(title, vault, next, listed, widest, widest))+keep <= biometric.MaxReasonLen {
			cur = next
			continue
		}
		if len(cur) > 0 {
			groups = append(groups, cur)
			cur = nil
		}
		alone := []string{h}
		if runes(askHead("", vault, alone, listed, 0, 0)) > biometric.MaxReasonLen {
			return nil, fmt.Errorf("rules: ask: address %s is too long to show in an approval prompt", h)
		}
		cur = alone
	}
	if len(cur) > 0 {
		groups = append(groups, cur)
	}

	out := make([]askPrompt, 0, len(groups))
	for i, g := range groups {
		part, of := 0, 0
		if len(groups) > 1 {
			part, of = i+1, len(groups)
		}
		text := askHead(title, vault, g, listed, part, of)
		if runes(text) > biometric.MaxReasonLen {
			// An address that only just fits alone: the part label goes
			// before the address does, and then who asked.
			text = askHead(title, vault, g, listed, 0, 0)
		}
		if runes(text) > biometric.MaxReasonLen {
			text = askHead("", vault, g, listed, 0, 0)
		}
		if room := biometric.MaxReasonLen - runes(text) - runes(wordsFrame(title)); wordsLen > 0 && room >= askWordsMin {
			text += fmt.Sprintf(wordsFormat, title, clipWords(words, room))
		}
		if err := checkReason(text); err != nil {
			return nil, err
		}
		out = append(out, askPrompt{hosts: g, text: text})
	}
	return out, nil
}

// askHead is a prompt's text without the plugin's words. part and of
// number the prompt when the list is split; zero means it is not. An
// empty title leaves out who asked.
func askHead(title, vault string, hosts []string, listed func([]string) string, part, of int) string {
	var b strings.Builder
	if of > 0 {
		fmt.Fprintf(&b, "Part %d of %d. ", part, of)
	}
	fmt.Fprintf(&b, "Allow vault %s to reach ", vault)
	if len(hosts) == 1 {
		b.WriteString(hosts[0])
	} else {
		fmt.Fprintf(&b, "%d addresses: %s", len(hosts), strings.Join(hosts, ", "))
	}
	if listed != nil {
		b.WriteString(listed(hosts))
	}
	if title != "" {
		fmt.Fprintf(&b, ", asked by %s", title)
	}
	b.WriteString(".")
	return b.String()
}

// wordsFormat marks the plugin's reason as its own words, not the vault's.
const wordsFormat = ` %s says: "%s"`

func wordsFrame(title string) string {
	return fmt.Sprintf(wordsFormat, title, "")
}

// askWords makes the plugin's reason safe to quote. A plugin writes its
// reason itself, so it gets the same cleaning as a paired app's words:
// one line, nothing invisible, every mark that reads as a quotation mark
// made a plain apostrophe, plain letters only. Words that cannot be shown
// that way, or that read like the prompt's own text, are left out: the
// prompt then names the addresses and who asked, and nothing else.
func askWords(reason string) string {
	words := quotedWords(reason)
	if promptwords.PromptPhrase(words) != "" {
		return ""
	}
	return words
}

// quotedWords is reason cleaned for showing inside quotes, or "" when it
// has letters a prompt cannot show plainly.
func quotedWords(reason string) string {
	words, err := promptwords.Clean(reason, 0)
	if err != nil {
		return ""
	}
	return words
}

// clipWords cuts s to at most n characters, marking a cut with "…".
func clipWords(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return strings.TrimSpace(string(r[:n-1])) + "…"
}

func runes(s string) int { return utf8.RuneCountInString(s) }

// askOnePrompt is the single Touch ID prompt for hosts when every address
// and the plugin's whole reason fit in one text; ok is false otherwise.
func askOnePrompt(title, vault string, hosts []string, listed func([]string) string, reason string) (askPrompt, bool) {
	text := askHead(title, vault, hosts, listed, 0, 0)
	if words := askWords(reason); words != "" {
		text += fmt.Sprintf(wordsFormat, title, words)
	}
	if runes(text) > biometric.MaxReasonLen || checkReason(text) != nil {
		return askPrompt{}, false
	}
	return askPrompt{hosts: hosts, text: text}, true
}

// hostReview is the window that lists every host before one Touch ID.
// Each line is one address, with the plugin that listed it when there is
// one.
func hostReview(title, vault string, hosts []string, listed func([]string) string, reason string) prompt.HostReview {
	lines := make([]string, len(hosts))
	for i, h := range hosts {
		lines[i] = h + listed([]string{h})
	}
	words := askWords(reason)
	if runes(words) > prompt.MaxReviewReason {
		words = clipWords(words, prompt.MaxReviewReason)
	}
	return prompt.HostReview{
		Vault:       vault,
		Plugin:      title,
		Hosts:       lines,
		Reason:      words,
		Fingerprint: listFingerprint(vault, title, hosts),
	}
}

// listFingerprint is a short code for this exact list in this vault for
// this plugin, shown in the review window and in the Touch ID text that
// follows, so the person can tell the two belong together.
func listFingerprint(vault, title string, hosts []string) string {
	sum := sha256.Sum256([]byte(vault + "\x00" + title + "\x00" + strings.Join(hosts, "\n")))
	return strings.ToUpper(hex.EncodeToString(sum[:2]))
}

// reviewedText is the one Touch ID text after the review window.
func reviewedText(title, vault string, n int, fingerprint string) string {
	return fmt.Sprintf("Allow vault %s to reach the %d addresses you just reviewed (list %s), asked by %s.", vault, n, fingerprint, title)
}

// askFields is the rules.ask audit entry for hosts added by one approval.
func askFields(hosts []string, daemon, reason, via, fingerprint string) map[string]string {
	f := map[string]string{
		"host":   strings.Join(hosts, ", "),
		"daemon": daemon,
		"reason": reason,
		"via":    via,
	}
	if fingerprint != "" {
		f["list"] = fingerprint
	}
	return f
}
