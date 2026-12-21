package passkey

import (
	"errors"
	"fmt"

	port "github.com/dlebee/credential-vault/core/ports/passkey"
)

// mapCode turns a native result into the port's errors. detail is the
// native text; it never holds PRF bytes.
func mapCode(code int32, detail string) error {
	switch code {
	case codeOK:
		return nil
	case codeNotApproved, codeWithdrawn:
		return fmt.Errorf("%w: %s", port.ErrNotApproved, detail)
	case codeUnavailable:
		return fmt.Errorf("%w: %s", port.ErrUnavailable, detail)
	case codeNoPRF:
		return fmt.Errorf("%w: %s", port.ErrNoPRF, detail)
	}
	if detail == "" {
		detail = "unknown error"
	}
	return errors.New("passkey: " + detail)
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
