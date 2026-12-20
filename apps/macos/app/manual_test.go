//go:build manual

package main

import (
	"os"
	"testing"
)

// TestManualOpenApp starts the real app. It opens windows and may show
// Touch ID. The owner runs it; automated test runs never include this file.
//
// The test binary is not inside Credential Vault.app, so layoutFromExe
// leaves UI and Images empty unless these absolute paths are set:
//
//	CV_MANUAL_APP=1 \
//	CV_UI_DIR=<absolute path to ui/dist> \
//	CV_IMAGES=<absolute path to apps/macos/images/out> \
//	go test -tags manual -count=1 -timeout 0 ./apps/macos/app -run TestManualOpenApp
//
// Or open the built bundle yourself (do not do this from the automated
// suite):
//
//	open "apps/macos/packaging/out/Credential Vault.app"
//
// Quit from the menu bar item. Do not run this while the old credential-vault
// app needs ~/.cv; this rewrite uses the same root.
func TestManualOpenApp(t *testing.T) {
	if os.Getenv("CV_MANUAL_APP") != "1" {
		t.Skip("set CV_MANUAL_APP=1 to open the app")
	}
	if os.Getenv("CV_UI_DIR") == "" {
		t.Fatal("set CV_UI_DIR to the absolute path of ui/dist")
	}
	main()
}
