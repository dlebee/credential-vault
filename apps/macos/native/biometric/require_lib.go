//go:build darwin && cgo

package biometric

/*
#cgo CFLAGS: -I${SRCDIR}
#if !__has_include("libcvbiometric.a")
#error "apps/macos/native/biometric: libcvbiometric.a missing; run make -C apps/macos/native biometric"
#endif
*/
import "C"
