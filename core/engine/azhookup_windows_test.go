//go:build windows

package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/spec/manifest"
	"github.com/dlebee/credential-vault/spec/protocol"
)

func TestAZHookupOnWindows(t *testing.T) {
	home, root := t.TempDir(), t.TempDir()
	appr := &stubApprover{result: biometric.Cancelled}
	asked, asPerson := 0, 0
	refuse := errors.New("no administrator")
	e := &Engine{root: root, helper: `C:\cv.exe`, approver: appr,
		home:   func() (string, error) { return home, nil },
		asUser: func(f func() error) error { asPerson++; return f() },
		azPath: func(context.Context) error { asked++; return refuse }}
	m := &manifest.Manifest{ID: "azure-cli", Repository: manifest.OfficialRepository}
	call := func(op string) string {
		t.Helper()
		r, err := protocol.NewRequest(protocol.NumberID(1), "macHookup", map[string]string{"op": op})
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := e.hostMacHookup(context.Background(), "dev", "azure-cli", m, r)
		return string(raw)
	}
	if got := call("get"); !strings.Contains(got, `"state":"off"`) || !strings.Contains(got, "system PATH") {
		t.Fatalf("get %s", got)
	}
	if got := call("on"); !strings.Contains(got, "not approved") || asked != 0 {
		t.Fatalf("not approved: %s, asked for an administrator %d times", got, asked)
	}
	appr.result = biometric.Approved
	if got := call("on"); !strings.Contains(got, "no administrator") || !strings.Contains(call("get"), `"state":"off"`) {
		t.Fatalf("without an administrator: %s", got)
	}
	refuse = nil
	if got := call("on"); !strings.Contains(got, `"state":"on"`) || !strings.Contains(call("on"), `"state":"on"`) || asked != 2 {
		t.Fatalf("on: %s, asked %d times", got, asked)
	}
	if r := appr.reqs[len(appr.reqs)-1].Reason; !strings.Contains(r, "az on this PC") || !strings.Contains(r, "system PATH") {
		t.Fatalf("reason %q", r)
	}
	app := filepath.Join(home, "AppData", "Local", "Credential Vault")
	made := filepath.Join(app, "az", "dev")
	others := []string{filepath.Join(app, "az", "prod"), filepath.Join(app, "window")}
	for _, dir := range append([]string{made}, others...) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if got := call("off"); !strings.Contains(got, `"state":"off"`) || asPerson == 0 {
		t.Fatalf("off: %s", got)
	}
	if _, err := os.Stat(made); err == nil {
		t.Fatal("az's folder for the vault is still there")
	}
	for _, dir := range others {
		if _, err := os.Stat(dir); err != nil {
			t.Fatalf("off in dev removed %s", dir)
		}
	}
}
