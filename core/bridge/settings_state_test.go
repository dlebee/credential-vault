package bridge

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/core/statemac"
)

var settingsMaster = []byte("0123456789abcdef0123456789abcdef")

func keysFor(t *testing.T, unlocked bool) (*statemac.Keyring, *[]statemac.Refusal) {
	t.Helper()
	k := statemac.New()
	k.SetAdopted(true)
	var got []statemac.Refusal
	k.SetReporter(func(r statemac.Refusal) { got = append(got, r) })
	k.SetUnlocker(func(context.Context, string) error { return k.SetMaster(settingsMaster) })
	if unlocked {
		_ = k.SetMaster(settingsMaster)
	}
	return k, &got
}

func TestDeveloperFolderEditIsRefused(t *testing.T) {
	dir := t.TempDir()
	f, err := OpenFileSettings(dir)
	if err != nil {
		t.Fatal(err)
	}
	k, got := keysFor(t, true)
	f.SetKeys(k)
	path := filepath.Join(dir, "settings.json")
	raw, _ := os.ReadFile(path)
	edited := strings.Replace(string(raw), `"developerFolder": false`, `"developerFolder": true`, 1)
	if edited == string(raw) {
		t.Fatalf("settings file has no developerFolder: %s", raw)
	}
	if err := os.WriteFile(path, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := f.Get()
	if err != nil {
		t.Fatal(err)
	}
	if s.Catalog.DeveloperFolder {
		t.Fatal("a file edit turned the development folder on")
	}
	if err := f.CheckDeveloperFolder(context.Background()); !statemac.IsRefused(err) {
		t.Fatalf("installing from a folder after the edit: %v", err)
	}
	if len(*got) == 0 {
		t.Fatal("no refusal reported")
	}
}

func TestDeveloperFolderOnSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	f, err := OpenFileSettings(dir)
	if err != nil {
		t.Fatal(err)
	}
	k, got := keysFor(t, true)
	f.SetKeys(k)
	s, _ := f.Get()
	s.Catalog.DeveloperFolder = true
	if err := f.Put(s); err != nil {
		t.Fatal(err)
	}
	// Another setting changes; the switch keeps its MAC.
	s.General.Appearance = "light"
	if err := f.Put(s); err != nil {
		t.Fatal(err)
	}

	f2, err := OpenFileSettings(dir)
	if err != nil {
		t.Fatal(err)
	}
	k2, _ := keysFor(t, false)
	f2.SetKeys(k2)
	s2, _ := f2.Get()
	if !s2.Catalog.DeveloperFolder || s2.General.Appearance != "light" {
		t.Fatalf("after restart: %+v", s2)
	}
	// Installing from a folder first gets the key (one Touch ID), then checks.
	if err := f2.CheckDeveloperFolder(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(*got) != 0 {
		t.Fatalf("refusals: %+v", *got)
	}
	s2.Catalog.DeveloperFolder = false
	if err := f2.Put(s2); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, "settings.json")); strings.Contains(string(raw), "integrity") {
		t.Fatalf("off still carries a MAC: %s", raw)
	}
}
