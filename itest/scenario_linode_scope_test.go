//go:build fakes

package itest

import (
	"context"
	"strings"
	"testing"

	inetfake "github.com/dlebee/credential-vault/core/fakes/internet"
	promptfake "github.com/dlebee/credential-vault/core/fakes/prompt"
)

// A Linode token can sign in (account works) yet lack the lke scope.
// Linode reads the token's scopes, never asks LKE, stays signed in, and
// says so quietly on its tab; Kubernetes's picker gets an empty list from
// Linode with the same muted note, not an error or a warning.
func TestScenarioLinodeTokenWithoutKubernetes(t *testing.T) {
	h := NewHarness(t)
	h.CreateAndUnlock()
	if err := h.Inet.SetLinodeNoLKE(true); err != nil {
		t.Fatal(err)
	}
	h.InstallPlugin("prod", "linode", h.Dist("linode"), nil)
	if err := h.Prompt.Script(promptfake.Answer{Value: []byte(inetfake.DefaultLinodeToken)}); err != nil {
		t.Fatal(err)
	}
	_ = h.Click("prod", "linode", "linode-signin")
	var lastLinode, lastKube string
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("last Linode view: %s\nlast Kubernetes view: %s", lastLinode, lastKube)
		}
	})
	h.WaitUntil(func() bool {
		v, err := h.Engine.PluginView(context.Background(), "prod", "linode")
		lastLinode = string(v)
		return err == nil && strings.Contains(lastLinode, inetfake.LinodeAccountEmail) &&
			strings.Contains(lastLinode, "has no Kubernetes access")
	})
	if strings.Contains(lastLinode, "Request failed") || strings.Contains(lastLinode, "clusters-list:") || strings.Contains(lastLinode, `"level":"warning"`) {
		t.Fatalf("raw linode-cli error on the tab: %s", lastLinode)
	}

	h.InstallPlugin("prod", "kubernetes", h.Dist("kubernetes"), nil)
	_ = h.Click("prod", "kubernetes", "add-clusters")
	h.WaitUntil(func() bool {
		v, err := h.Engine.PluginView(context.Background(), "prod", "kubernetes")
		lastKube = string(v)
		return err == nil && strings.Contains(lastKube, "Linode: This token has no Kubernetes access")
	})
	for _, bad := range []string{"Request failed", "some clusters could not be listed", "is not signed in", "lke-dev", `"level":"warning","text":"Linode`} {
		if strings.Contains(lastKube, bad) {
			t.Fatalf("picker shows %q: %s", bad, lastKube)
		}
	}
}
