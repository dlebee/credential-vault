package main

import (
	"errors"
	"strings"
	"testing"
)

func TestRefuseWrongMac(t *testing.T) {
	for _, c := range []struct {
		name    string
		value   uint32
		err     error
		pressed bool
		refused bool
	}{
		{name: "Intel app on Apple Silicon, Download", value: 1, pressed: true, refused: true},
		{name: "Intel app on Apple Silicon, Quit or no answer", value: 1, refused: true},
		{name: "Apple Silicon app", value: 0},
		{name: "Intel Mac, which has no such setting", err: errors.New("no such file or directory")},
		{name: "check failed with a value", value: 1, err: errors.New("failed")},
	} {
		t.Run(c.name, func(t *testing.T) {
			var asked, opened []string
			err := refuseWrongMac(
				func(name string) (uint32, error) {
					if name != "sysctl.proc_translated" {
						t.Errorf("read %q", name)
					}
					return c.value, c.err
				},
				func(title, text, button string) bool {
					asked = append(asked, title, text, button)
					return c.pressed
				},
				func(url string) error { opened = append(opened, url); return nil },
			)
			if c.refused != errors.Is(err, errWrongMac) || !c.refused && err != nil {
				t.Fatalf("err = %v, want refused %v", err, c.refused)
			}
			if shown := len(asked) > 0; shown != c.refused {
				t.Fatalf("notice shown: %v, want %v", shown, c.refused)
			}
			if c.pressed != (len(opened) == 1 && opened[0] == latestReleaseURL) || !c.pressed && len(opened) > 0 {
				t.Fatalf("opened %q", opened)
			}
		})
	}
}

func TestWrongMacStillRefusedWhenBrowserFails(t *testing.T) {
	err := refuseWrongMac(
		func(string) (uint32, error) { return 1, nil },
		func(string, string, string) bool { return true },
		func(string) error { return errors.New("no browser") },
	)
	if !errors.Is(err, errWrongMac) {
		t.Fatalf("err = %v", err)
	}
}

// The notice names the version it is, the file to download, as the release
// page shows it, and that the vaults are kept.
func TestWrongMacText(t *testing.T) {
	if !strings.Contains(wrongMacTitle, "Intel version") {
		t.Errorf("title %q", wrongMacTitle)
	}
	for _, want := range []string{"Apple Silicon", "macos-arm64.dmg", "Your vaults stay as they are"} {
		if !strings.Contains(wrongMacText, want) {
			t.Errorf("text does not say %q", want)
		}
	}
	if !ShouldOpenExternal(latestReleaseURL) {
		t.Errorf("url %q", latestReleaseURL)
	}
}
