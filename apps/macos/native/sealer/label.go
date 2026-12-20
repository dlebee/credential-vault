package sealer

import (
	"fmt"
	"unicode"
	"unicode/utf8"

	port "github.com/dlebee/credential-vault/core/ports/sealer"
)

// MaxLabelLen is the longest key label, in Unicode code points.
// The installation key uses vaults.SealerLabel ("credential-vault").
const MaxLabelLen = 300

// checkLabel reports whether label can be stored on a keychain item.
func checkLabel(label string) error {
	if label == "" {
		return fmt.Errorf("sealer: empty key label")
	}
	if !utf8.ValidString(label) {
		return fmt.Errorf("sealer: key label is not valid UTF-8")
	}
	if utf8.RuneCountInString(label) > MaxLabelLen {
		return fmt.Errorf("sealer: key label is longer than %d characters", MaxLabelLen)
	}
	for _, r := range label {
		if r == utf8.RuneError || unicode.IsControl(r) {
			return fmt.Errorf("sealer: key label contains a control character")
		}
	}
	return nil
}

func checkRef(key port.KeyRef) error {
	if key.ID == "" || key.Label == "" {
		return port.ErrUnknownKey
	}
	if err := checkLabel(key.Label); err != nil {
		return port.ErrUnknownKey
	}
	if !utf8.ValidString(key.ID) {
		return port.ErrUnknownKey
	}
	for _, r := range key.ID {
		if unicode.IsControl(r) {
			return port.ErrUnknownKey
		}
	}
	return nil
}
