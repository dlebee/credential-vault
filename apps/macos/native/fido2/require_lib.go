//go:build darwin && cgo

package fido2

/*
#cgo CFLAGS: -I${SRCDIR}/libs/include
#if !__has_include("libs/lib/libfido2.a")
#error "apps/macos/native/fido2: libfido2.a missing; run make -C apps/macos/native fido2"
#endif
*/
import "C"
