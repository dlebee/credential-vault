//go:build darwin && cgo

package fido2

// libfido2, libcbor and OpenSSL's libcrypto are linked statically from
// libs/ (built by third_party/fido2/build.sh). Nothing but system
// frameworks and libraries is loaded at run time.

/*
#cgo CFLAGS: -mmacosx-version-min=13.3
#cgo LDFLAGS: ${SRCDIR}/libs/lib/libfido2.a ${SRCDIR}/libs/lib/libcbor.a ${SRCDIR}/libs/lib/libcrypto.a -framework IOKit -framework CoreFoundation -lz -mmacosx-version-min=13.3
*/
import "C"
