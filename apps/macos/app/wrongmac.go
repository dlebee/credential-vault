package main

import "errors"

// The Intel build starts on an Apple Silicon Mac (macOS translates it), but
// no vault can: Apple's virtualization does not start a machine for a
// translated app, and says only "Internal Virtualization error". So the app
// says it at launch instead.
const (
	wrongMacTitle  = "This is the Intel version of Credential Vault"
	wrongMacText   = "Your Mac has Apple Silicon, so vaults can't start in this version. Download the Apple Silicon version, the file whose name ends in macos-arm64.dmg, and replace this app with it. Your vaults stay as they are."
	wrongMacButton = "Download"

	// latestReleaseURL is the newest Mac app: plugin and Windows releases
	// are never marked as the latest.
	latestReleaseURL = "https://github.com/dlebee/credential-vault/releases/latest"
)

var errWrongMac = errors.New("this is the Intel version, and this Mac has Apple Silicon: install the macos-arm64 version")

// translated reports whether macOS is translating this Intel build on an
// Apple Silicon Mac. An Intel Mac does not have the setting and a native
// build reads 0. If it cannot be read, the app starts as usual.
func translated(sysctl func(name string) (uint32, error)) bool {
	v, err := sysctl("sysctl.proc_translated")
	return err == nil && v == 1
}

// refuseWrongMac stops the start of a translated Intel build with a notice.
// ask shows it and reports whether its button was pressed; open opens a page
// in the browser.
func refuseWrongMac(sysctl func(string) (uint32, error), ask func(title, text, button string) bool, open func(url string) error) error {
	if !translated(sysctl) {
		return nil
	}
	if ask(wrongMacTitle, wrongMacText, wrongMacButton) {
		if err := open(latestReleaseURL); err != nil {
			return errors.Join(errWrongMac, err)
		}
	}
	return errWrongMac
}
