package biometric_test

import (
	"context"
	"os/exec"
	"testing"
	"time"
)

// TestCheckNoFakes runs scripts/check-nofakes.sh. This file has no build
// tag, so it is part of the package tests when those tests are run with
// -tags fakes. The script itself builds a sample without that tag.
func TestCheckNoFakes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sh", "scripts/check-nofakes.sh")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("scripts/check-nofakes.sh: %v\n%s", err, out)
	}
}
