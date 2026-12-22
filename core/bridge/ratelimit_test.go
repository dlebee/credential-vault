package bridge

import (
	"errors"
	"fmt"
	"testing"

	"github.com/dlebee/credential-vault/core/ports/releases"
)

// The throwaway browser's download and a plugin install both say GitHub is
// limiting requests, without the wrapping around it.
func TestRateLimitIsSaidPlainly(t *testing.T) {
	limit := &releases.RateLimitError{}
	if got := boxGetError(fmt.Errorf("boximage: release loginbox/v0.1.0: %w", limit)); got != limit.Error() {
		t.Fatalf("box: %q", got)
	}
	if got := userError(fmt.Errorf("installer: fetch: releases: acme/widgets: %w", limit)); got != limit.Error() {
		t.Fatalf("install: %q", got)
	}
	if got := boxGetError(errors.New("connection reset")); got == limit.Error() {
		t.Fatalf("other failure: %q", got)
	}
}
