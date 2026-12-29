//go:build fakes

package engine_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/core/engine"
	"github.com/dlebee/credential-vault/core/installer"
	"github.com/dlebee/credential-vault/core/ports/biometric"
)

var versionLine = regexp.MustCompile(`(?m)^version: .*$`)

// publishHello replaces the release in dir with a newer version; extra is
// added to its manifest.
func publishHello(t *testing.T, dir, version, extra string) {
	t.Helper()
	next := rewriteManifest(t, dir, func(s string) string {
		return versionLine.ReplaceAllString(s, `version: "`+version+`"`) + extra
	})
	ents, err := os.ReadDir(next)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		b, err := os.ReadFile(filepath.Join(next, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, e.Name()), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// helloRuns fails the test unless Hello is installed at version and answers.
func helloRuns(t *testing.T, h *harness, version string) {
	t.Helper()
	view, err := h.eng.PluginView(context.Background(), "prod", "hello")
	if err != nil || !strings.Contains(string(view), "pong from prod") {
		t.Fatalf("hello is not running: %v %s", err, view)
	}
	recs, err := h.eng.Installed("prod")
	if err != nil || len(recs) != 1 || recs[0].Version != version {
		t.Fatalf("installed = %+v, %v; want %s", recs, err, version)
	}
}

// An update that does not go through leaves the old version running; one
// that does runs the new version.
func TestUpdateKeepsPluginRunning(t *testing.T) {
	const missingTool = "\ntools:\n  helper:\n    version: \"1.0.0\"\n    url: \"https://127.0.0.1:1/helper\"\n    sha256: \"cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\"\n"
	denied := "permission denied"
	if runtime.GOOS == "windows" {
		denied = "Access is denied"
	}
	for _, c := range []struct {
		name, extra string
		answer      biometric.Result
		// before runs between reading the new release and installing it.
		before func(t *testing.T, h *harness)
		opts   []func(*engine.Config)
		// want is the version that runs afterwards; is is the error.
		want string
		is   error
		text string
	}{
		{name: "approved", answer: biometric.Approved, want: "0.2.0"},
		{name: "cancelled", answer: biometric.Cancelled, want: "0.1.0", is: installer.ErrNotApproved},
		{
			name: "download fails", extra: missingTool, want: "0.1.0", text: "download",
			// No base URLs: the engine downloads tools itself, as in the app.
			opts: []func(*engine.Config){func(c *engine.Config) { c.Sources = nil }},
		},
		{
			name: "another update went first", answer: biometric.Approved, want: "0.2.0", is: installer.ErrConflict,
			before: func(t *testing.T, h *harness) {
				up, err := h.eng.Update(context.Background(), "prod", "hello")
				if err != nil {
					t.Fatal(err)
				}
				h.approve(1)
				if err := h.eng.Install(context.Background(), up.Plan, installer.Choices{}, "Update Hello in vault prod"); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "rules can't be saved", answer: biometric.Approved, want: "0.1.0", text: denied,
			before: func(t *testing.T, h *harness) {
				dir := filepath.Join(h.root, "rules")
				if runtime.GOOS == "windows" { // there a file is read-only, not a folder
					files, err := filepath.Glob(filepath.Join(dir, "*"))
					if err != nil || len(files) == 0 {
						t.Fatalf("rules files: %v %v", files, err)
					}
					for _, f := range files {
						if err := os.Chmod(f, 0o400); err != nil {
							t.Fatal(err)
						}
						t.Cleanup(func() { _ = os.Chmod(f, 0o600) })
					}
					return
				}
				if err := os.Chmod(dir, 0o500); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
			},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t, c.opts...)
			h.createAndUnlock()
			dir := copyDir(t, h.dist)
			if err := h.installHello(dir); err != nil {
				t.Fatal(err)
			}
			helloRuns(t, h, "0.1.0")
			publishHello(t, dir, "0.2.0", c.extra)
			up, err := h.eng.Update(context.Background(), "prod", "hello")
			if err != nil {
				t.Fatal(err)
			}
			if c.before != nil {
				c.before(t, h)
			}
			if c.answer != "" {
				if err := h.bio.Script(c.answer); err != nil {
					t.Fatal(err)
				}
			}
			err = h.eng.Install(context.Background(), up.Plan, installer.Choices{}, "Update Hello in vault prod")
			switch {
			case c.is == nil && c.text == "":
				if err != nil {
					t.Fatal(err)
				}
			case c.is != nil && !errors.Is(err, c.is), err == nil, !strings.Contains(err.Error(), c.text):
				t.Fatalf("err = %v, want %v %s", err, c.is, c.text)
			}
			helloRuns(t, h, c.want)
		})
	}
}

// Several updates take one approval. One whose download fails is left out
// of it and keeps running, as does all of them when it is refused.
func TestUpdateAll(t *testing.T) {
	for _, c := range []struct {
		name, extra, want string
		answer            []biometric.Result
		refused, failed   bool
	}{
		{name: "approved", answer: []biometric.Result{biometric.Approved}, want: "0.2.0"},
		{name: "cancelled", answer: []biometric.Result{biometric.Cancelled}, want: "0.1.0", refused: true},
		{name: "download fails", want: "0.1.0", failed: true,
			extra: "\ntools:\n  helper:\n    version: \"1.0.0\"\n    url: \"https://127.0.0.1:1/helper\"\n    sha256: \"cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\"\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t, func(cfg *engine.Config) { cfg.Sources = nil })
			h.createAndUnlock()
			dir := copyDir(t, h.dist)
			if err := h.installHello(dir); err != nil {
				t.Fatal(err)
			}
			publishHello(t, dir, "0.2.0", c.extra)
			up, err := h.eng.Update(context.Background(), "prod", "hello")
			if err != nil {
				t.Fatal(err)
			}
			if len(c.answer) > 0 {
				if err := h.bio.Script(c.answer...); err != nil {
					t.Fatal(err)
				}
			}
			failed, err := h.eng.UpdateAll(context.Background(), []installer.InstallPlan{up.Plan})
			if errors.Is(err, installer.ErrNotApproved) != c.refused || (err != nil) != c.refused {
				t.Fatalf("err = %v", err)
			}
			if !c.refused && (len(failed) != 1 || (failed[0] != nil) != c.failed) {
				t.Fatalf("failed = %v", failed)
			}
			helloRuns(t, h, c.want)
		})
	}
}
