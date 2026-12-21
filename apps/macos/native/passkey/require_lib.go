//go:build darwin && cgo

package passkey

/*
#cgo CFLAGS: -I${SRCDIR}
#if !__has_include("libcvpasskey.a")
#error "apps/macos/native/passkey: libcvpasskey.a missing; run make -C apps/macos/native passkey"
#endif
*/
import "C"
