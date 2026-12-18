// Package enclave wraps the Secure Enclave and Touch ID code in enclave.swift,
// which is built into a static library (make build) and linked into cv. There
// is no helper process: the ECDH result stays in this process's memory.
package enclave

/*
#cgo LDFLAGS: -L${SRCDIR} -lcvenclave -L/usr/lib/swift -Wl,-rpath,/usr/lib/swift -framework Foundation -framework CryptoKit -framework LocalAuthentication -framework Security
#include <stdint.h>
#include <stdlib.h>
int cv_enclave_create(uint8_t **handle, long *hlen, uint8_t **pub, long *plen, char **err);
int cv_enclave_agree(const uint8_t *handle, long hlen, const uint8_t *peer, long plen, const char *reason, uint8_t *out, char **err);
*/
import "C"

import (
	"errors"
	"fmt"
	"unsafe"
)

// Key is a Secure Enclave key as stored on disk: an opaque handle that only
// this Mac's Secure Enclave can use, plus its public key (X9.63, 65 bytes).
type Key struct {
	Handle    []byte
	PublicKey []byte
}

// ErrDenied means Touch ID was cancelled or failed.
var ErrDenied = errors.New("Touch ID was not approved")

// ErrInvalidated means the key can never be used again: the Mac's Touch ID
// fingerprints changed after the key was made. The vault must be destroyed.
var ErrInvalidated = errors.New("this vault's key is permanently invalidated because Touch ID fingerprints changed; destroy it with cv destroy and create a new one")

func takeErr(p *C.char) string {
	if p == nil {
		return "unknown error"
	}
	s := C.GoString(p)
	C.free(unsafe.Pointer(p))
	return s
}

// Create makes a new Touch ID-only Secure Enclave key. No prompt is shown.
func Create() (*Key, error) {
	var h, p *C.uint8_t
	var hl, pl C.long
	var cerr *C.char
	if rc := C.cv_enclave_create(&h, &hl, &p, &pl, &cerr); rc != 0 {
		return nil, fmt.Errorf("secure enclave: %s", takeErr(cerr))
	}
	k := &Key{
		Handle:    C.GoBytes(unsafe.Pointer(h), C.int(hl)),
		PublicKey: C.GoBytes(unsafe.Pointer(p), C.int(pl)),
	}
	C.free(unsafe.Pointer(h))
	C.free(unsafe.Pointer(p))
	if len(k.PublicKey) != 65 {
		return nil, errors.New("secure enclave: bad public key")
	}
	return k, nil
}

// Agree shows a Touch ID prompt with reason, then returns the ECDH shared
// secret between the enclave key and peer (an X9.63 P-256 public key).
// The caller should wipe the result after use.
func Agree(k *Key, peer []byte, reason string) ([]byte, error) {
	if len(k.Handle) == 0 || len(peer) == 0 {
		return nil, errors.New("secure enclave: empty key")
	}
	cr := C.CString(reason)
	defer C.free(unsafe.Pointer(cr))
	out := make([]byte, 32)
	var cerr *C.char
	rc := C.cv_enclave_agree(
		(*C.uint8_t)(unsafe.Pointer(&k.Handle[0])), C.long(len(k.Handle)),
		(*C.uint8_t)(unsafe.Pointer(&peer[0])), C.long(len(peer)),
		cr, (*C.uint8_t)(unsafe.Pointer(&out[0])), &cerr)
	switch rc {
	case 0:
		return out, nil
	case 3:
		return nil, fmt.Errorf("%w (%s)", ErrDenied, takeErr(cerr))
	case 4:
		takeErr(cerr)
		return nil, ErrInvalidated
	default:
		return nil, fmt.Errorf("secure enclave: %s", takeErr(cerr))
	}
}
