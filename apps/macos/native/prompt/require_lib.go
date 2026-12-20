//go:build darwin && cgo

package prompt

/*
#cgo CFLAGS: -I${SRCDIR}
#if !__has_include("libcvprompt.a")
#error "apps/macos/native/prompt: libcvprompt.a missing; run make -C apps/macos/native prompt"
#endif
*/
import "C"
