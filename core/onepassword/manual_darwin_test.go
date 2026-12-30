//go:build manual

package onepassword

import (
	"bytes"
	"context"
	"os"
	"testing"
)

// TestManualRead reads one made-up item through the real 1Password, twice.
// Make a test item whose field holds FAKE-lab-e38, then, in a terminal:
//
//	CV_OP_REF=op://Employee/cv-lab-fake/password go test -tags manual -count=1 -v -timeout 6m ./core/onepassword -run Manual
//
// CV_OP_ACCOUNT names the account when there is more than one. Each read
// should make 1Password ask: that is what a terminal of its own is for.
func TestManualRead(t *testing.T) {
	const want = "FAKE-lab-e38"
	text := os.Getenv("CV_OP_REF")
	if text == "" {
		t.Skip("CV_OP_REF is not set")
	}
	b := New(func() Settings { return Settings{On: true, Account: os.Getenv("CV_OP_ACCOUNT")} })
	ref, err := b.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	var said bytes.Buffer
	opErrors = &said
	defer func() { opErrors = nil }()
	for i := 1; i <= 2; i++ {
		t.Logf("LAB TEST, read %d of 2: please TOUCH if 1Password asks", i)
		v, err := b.Read(context.Background(), ref)
		if err != nil {
			t.Fatalf("%v\nop said: %s", err, said.String())
		}
		if string(v) != want {
			t.Fatal("read something else than the made-up value (not shown)")
		}
		clear(v)
	}
	t.Log("both reads gave the made-up value; count how many times 1Password asked (expected: 2)")
}
