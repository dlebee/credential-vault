package main

import (
	"path/filepath"
	"testing"
)

func TestLayoutFromBundle(t *testing.T) {
	exe := "/Apps/Credential Vault.app/Contents/MacOS/CredentialVault"
	lay := layoutFromExe(exe)
	if lay.Helper != "/Apps/Credential Vault.app/Contents/MacOS/cv" {
		t.Fatalf("helper %q", lay.Helper)
	}
	if lay.UI != "/Apps/Credential Vault.app/Contents/Resources/ui" {
		t.Fatalf("ui %q", lay.UI)
	}
	if lay.Images != "/Apps/Credential Vault.app/Contents/Resources/images" {
		t.Fatalf("images %q", lay.Images)
	}
	if filepath.Base(lay.Helper) != "cv" {
		t.Fatal(lay.Helper)
	}
}
