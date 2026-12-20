package prompt

import (
	"fmt"
	"strings"
)

// Recovery codes are 12 words from the BIP-39 English list. This package
// does not hold the list: vaults.Recover checks the words and the
// checksum. Here a typed code only has to look like 12 words.
const recoveryWords = 12

// recoveryFields splits typed text into lowercase words. Spaces, commas,
// hyphens, line breaks, dots and digits (numbering such as "3.") are
// separators; anything else that is not a letter is refused.
func recoveryFields(typed []byte) ([]string, error) {
	var words []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			words = append(words, cur.String())
			cur.Reset()
		}
	}
	for _, r := range string(typed) {
		switch {
		case r >= 'a' && r <= 'z':
			cur.WriteRune(r)
		case r >= 'A' && r <= 'Z':
			cur.WriteRune(r - 'A' + 'a')
		case r == ' ' || r == ',' || r == '-' || r == '\t' || r == '\n' || r == '\r' || r == '.' || (r >= '0' && r <= '9'):
			flush()
		default:
			return nil, fmt.Errorf("prompt: recovery code contains a character that is not a letter")
		}
	}
	flush()
	return words, nil
}

// acceptRecovery reports whether typed looks like a 12-word recovery
// code. The word list and checksum are checked by vaults.Recover.
func acceptRecovery(typed []byte) error {
	if len(typed) == 0 {
		return fmt.Errorf("prompt: recovery code is empty")
	}
	if len(typed) > 512 {
		return fmt.Errorf("prompt: recovery code is too long")
	}
	words, err := recoveryFields(typed)
	if err != nil {
		return err
	}
	if len(words) != recoveryWords {
		return fmt.Errorf("prompt: recovery code has %d words, want %d", len(words), recoveryWords)
	}
	for i, w := range words {
		if len(w) < 3 || len(w) > 8 {
			return fmt.Errorf("prompt: recovery code word %d is not a word from the list", i+1)
		}
	}
	return nil
}

// formatRecovery returns the code as lowercase words separated by single
// spaces, the form the sheet splits into numbered words.
func formatRecovery(code []byte) string {
	words, err := recoveryFields(code)
	if err != nil {
		return ""
	}
	return strings.Join(words, " ")
}
