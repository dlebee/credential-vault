package gitconfig_test

import "runtime"

// testHelper is a helper path as the app installs it on this system.
var testHelper = func() string {
	if runtime.GOOS == "windows" {
		return `C:\Program Files\Credential Vault\cv.exe`
	}
	return "/Applications/Credential Vault.app/Contents/MacOS/cv-helper"
}()
