package wasmhost

import (
	"fmt"
	"strings"
	"testing"
)

// What a plugin keeps between calls is bounded in every direction: how
// long a name is, how many values there are, and the bytes of names and
// values together.
func TestVarLimits(t *testing.T) {
	budget := int(kernelPages) * PageSize
	newPlugin := func() *Plugin {
		return &Plugin{vars: map[string][]byte{}, limits: Limits{MaxPages: kernelPages, MaxInput: budget}}
	}

	p := newPlugin()
	if err := p.putVar(strings.Repeat("k", MaxVarKey), []byte("v")); err != nil {
		t.Fatalf("a name of %d bytes: %v", MaxVarKey, err)
	}
	if err := p.putVar(strings.Repeat("k", MaxVarKey+1), nil); err == nil {
		t.Fatalf("a name of %d bytes was kept", MaxVarKey+1)
	}

	p = newPlugin()
	for i := 0; i < MaxVars; i++ {
		if err := p.putVar(fmt.Sprintf("key-%d", i), nil); err != nil {
			t.Fatalf("value %d: %v", i, err)
		}
	}
	if err := p.putVar("one-more", nil); err == nil {
		t.Fatalf("value %d was kept", MaxVars+1)
	}
	if err := p.putVar("key-0", []byte("changed")); err != nil {
		t.Fatalf("changing a kept value at the limit: %v", err)
	}
	p.deleteVar("key-1")
	if err := p.putVar("one-more", nil); err != nil {
		t.Fatalf("a value after one was dropped: %v", err)
	}

	// Names count toward the bytes kept.
	p = newPlugin()
	if err := p.putVar("big", make([]byte, budget-len("big")-10)); err != nil {
		t.Fatal(err)
	}
	if err := p.putVar("eleven-byte", nil); err == nil {
		t.Fatal("a name was kept past the byte limit")
	}
	if err := p.putVar("ten-bytes!", nil); err != nil {
		t.Fatalf("a name that fits: %v", err)
	}
	p.deleteVar("ten-bytes!")
	p.deleteVar("big")
	if p.varBytes != 0 || len(p.vars) != 0 {
		t.Fatalf("%d bytes and %d values left after dropping all", p.varBytes, len(p.vars))
	}
}
