//go:build linux && cgo

package fido2

// Tests run on Linux CI with the distribution's libfido2. The app is macOS.

/*
#cgo pkg-config: libfido2
*/
import "C"
