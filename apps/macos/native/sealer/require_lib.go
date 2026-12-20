//go:build darwin && cgo

package sealer

/*
#cgo CFLAGS: -I${SRCDIR}
#if !__has_include("libcvsealer.a")
#error "apps/macos/native/sealer: libcvsealer.a missing; run make -C apps/macos/native sealer"
#endif
*/
import "C"
