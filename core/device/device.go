// Package device is what the app calls the computer it runs on.
package device

import "runtime"

// This is "this Mac", or "this PC" on Windows.
var This = map[bool]string{false: "this Mac", true: "this PC"}[runtime.GOOS == "windows"]
