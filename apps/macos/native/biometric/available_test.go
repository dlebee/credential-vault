package biometric

import (
	"context"
	"testing"

	port "github.com/dlebee/credential-vault/core/ports/biometric"
)

func TestAvailabilityMapping(t *testing.T) {
	for code, want := range map[int32]port.Availability{
		codeApproved:    port.Available,
		codeUnavailable: port.NotAvailable,
		codeLockout:     port.LockedOut,
		codeError:       port.Unknown,
		42:              port.Unknown,
	} {
		c := Checker{native: func() int32 { return code }}
		if got := c.Availability(context.Background()); got != want {
			t.Errorf("code %d: %s, want %s", code, got, want)
		}
	}
	if got := (Checker{}).Availability(context.Background()); got != port.Unknown {
		t.Errorf("no native: %s", got)
	}
}
