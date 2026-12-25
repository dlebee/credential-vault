//go:build windows && !testbuild

package main

import "github.com/dlebee/credential-vault/apps/windows/keys"

func testKeys(real keys.Desk) keys.Desk { return real }
