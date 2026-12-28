//go:build windows

package install

import (
	"testing"

	"golang.org/x/sys/windows/registry"
)

func TestWranglerVariables(t *testing.T) {
	const path = `Software\credential-vault-wrangler-test`
	k, _, err := registry.CreateKey(registry.CURRENT_USER, path, registry.ALL_ACCESS)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = k.Close()
		_ = registry.DeleteKey(registry.CURRENT_USER, path)
	}()
	env := envKey{registry.CURRENT_USER, path}
	value := func(name string) string { s, _, _ := k.GetStringValue(name); return s }

	if err := setWrangler(env, "", ""); err != nil {
		t.Fatalf("off before on: %v", err)
	}
	for _, token := range []string{"cv-vault-one", "cv-vault-two"} { // another vault takes over
		if err := setWrangler(env, "http://127.0.0.1:1/client/v4", token); err != nil {
			t.Fatal(err)
		}
		if value(wranglerToken) != token || value(wranglerBase) != "http://127.0.0.1:1/client/v4" {
			t.Fatalf("on: %q %q", value(wranglerToken), value(wranglerBase))
		}
	}
	if err := setWrangler(env, "", ""); err != nil {
		t.Fatal(err)
	}
	if names, _ := k.ReadValueNames(-1); len(names) != 0 {
		t.Fatalf("off left %q", names)
	}
	// A token of the person's own is never touched.
	if err := k.SetStringValue(wranglerToken, "mine"); err != nil {
		t.Fatal(err)
	}
	if err := setWrangler(env, "http://127.0.0.1:1/client/v4", "cv-vault-one"); err == nil {
		t.Fatal("replaced the person's token")
	}
	if err := setWrangler(env, "", ""); err != nil || value(wranglerToken) != "mine" || value(wranglerBase) != "" {
		t.Fatalf("own token: %v %q %q", err, value(wranglerToken), value(wranglerBase))
	}
	// The person put a token of their own in while the switch was on: off
	// takes the app's address away and leaves the token.
	if err := k.SetStringValue(wranglerBase, "http://127.0.0.1:1/client/v4"); err != nil {
		t.Fatal(err)
	}
	if err := setWrangler(env, "", ""); err != nil || value(wranglerToken) != "mine" || value(wranglerBase) != "" {
		t.Fatalf("own token after on: %v %q %q", err, value(wranglerToken), value(wranglerBase))
	}
	// Nor is a stand-in the person runs on this computer, when the caller
	// says which address the app had set.
	if err := k.SetStringValue(wranglerBase, "http://127.0.0.1:8787/client/v4"); err != nil {
		t.Fatal(err)
	}
	if err := setWrangler(env, "http://127.0.0.1:1/client/v4", ""); err != nil || value(wranglerBase) != "http://127.0.0.1:8787/client/v4" {
		t.Fatalf("own local address: %v %q", err, value(wranglerBase))
	}
	if err := setWrangler(env, "http://127.0.0.1:8787/client/v4", ""); err != nil || value(wranglerBase) != "" {
		t.Fatalf("the app's address, named: %v %q", err, value(wranglerBase))
	}
	// An address of the person's own is not touched either.
	if err := k.SetStringValue(wranglerBase, "https://api.example.com"); err != nil {
		t.Fatal(err)
	}
	if err := setWrangler(env, "", ""); err != nil || value(wranglerBase) != "https://api.example.com" {
		t.Fatalf("own address: %v %q", err, value(wranglerBase))
	}
}
