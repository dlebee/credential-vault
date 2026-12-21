package main

import (
	"os"
	"path/filepath"
)

// appVersion is "dev" in development builds; the release build sets it with
// -ldflags "-X main.appVersion=0.2.0".
var appVersion = "dev"

// passkeyRP is the relying party domain the iPhone passkey method registers
// passkeys for, set at link time with -ldflags "-X main.passkeyRP=<domain>".
// The domain must serve /.well-known/apple-app-site-association listing this
// app, and the app must be signed with a provisioning profile that has the
// matching associated domain. Empty keeps registration off: the Unlock
// methods page then says it is not set up in this build.
var passkeyRP = ""

// moreMethods turns on the unlock methods that are not released yet: the
// iPhone passkey. Off unless a build sets -ldflags "-X main.moreMethods=1".
// Off, the app gives the core no port for it, so it is not offered anywhere
// (setup, Unlock methods, another method, MCP) and no installation can come
// to rely on one. The security key is not behind it any more.
var moreMethods = ""

// DefaultRoot is ~/.cv, or CV_ROOT when it is an absolute path (to run a
// development build next to another copy's data). Tests pass their own root
// and never call this against a live home when they can avoid it.
func DefaultRoot() (string, error) {
	if v := os.Getenv("CV_ROOT"); v != "" && filepath.IsAbs(v) {
		return filepath.Clean(v), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".cv"), nil
}

// BundleLayout is the on-disk layout of Credential Vault.app, or of a
// development tree when the process is not inside a bundle.
type BundleLayout struct {
	Exe       string
	Helper    string
	Resources string
	UI        string
	Images    string
}

// ResolveLayout finds the helper, UI, and images from the running executable.
func ResolveLayout() (BundleLayout, error) {
	exe, err := os.Executable()
	if err != nil {
		return BundleLayout{}, err
	}
	exe, err = filepath.EvalSymlinks(exe)
	if err != nil {
		exe, _ = os.Executable()
	}
	return layoutFromExe(exe), nil
}

func layoutFromExe(exe string) BundleLayout {
	dir := filepath.Dir(exe)
	lay := BundleLayout{
		Exe:    exe,
		Helper: filepath.Join(dir, "cv"),
	}
	if filepath.Base(dir) == "MacOS" {
		res := filepath.Join(filepath.Dir(dir), "Resources")
		lay.Resources = res
		lay.UI = filepath.Join(res, "ui")
		lay.Images = filepath.Join(res, "images")
		return lay
	}
	if v := os.Getenv("CV_UI_DIR"); v != "" && filepath.IsAbs(v) {
		lay.UI = v
	}
	if v := os.Getenv("CV_IMAGES"); v != "" && filepath.IsAbs(v) {
		lay.Images = v
	}
	return lay
}
