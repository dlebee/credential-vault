package toolsrc

import (
	"strings"
	"testing"
)

func TestNilContext(t *testing.T) {
	t.Parallel()
	// A closed port, not a public host: a missing guard must fail here
	// rather than dial the internet.
	k := &Kubernetes{BaseURL: "http://127.0.0.1:1", MinorLookback: 1}
	if _, err := k.Versions(nil, "kubectl"); err == nil || !strings.Contains(err.Error(), "nil context") {
		t.Fatalf("Versions: %v", err)
	}
	if _, err := k.Locate(nil, "kubectl", "1.2.3", "arm64"); err == nil || !strings.Contains(err.Error(), "nil context") {
		t.Fatalf("Locate: %v", err)
	}
	if _, err := (&Resolver{}).Resolve(nil, ToolSpec{Name: "kubectl", Range: "1.2.3"}, "arm64"); err == nil || !strings.Contains(err.Error(), "nil context") {
		t.Fatalf("Resolve: %v", err)
	}
}
