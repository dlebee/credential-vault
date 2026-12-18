//go:build darwin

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

	"github.com/dlebee/credential-vault/src/core/keystore"
)

// Store is the macOS keystore: Secure Enclave keys behind Touch ID.
type Store struct{}

var _ keystore.Store = Store{}

// Name implements keystore.Store.
func (Store) Name() string { return "Touch ID" }

func takeErr(p *C.char) string {
	if p == nil {
		return "unknown error"
	}
	s := C.GoString(p)
	C.free(unsafe.Pointer(p))
	return s
}

// Create makes a new Touch ID-only Secure Enclave key. No prompt is shown.
func (Store) Create() (*keystore.Key, error) {
	var h, p *C.uint8_t
	var hl, pl C.long
	var cerr *C.char
	if rc := C.cv_enclave_create(&h, &hl, &p, &pl, &cerr); rc != 0 {
		return nil, fmt.Errorf("secure enclave: %s", takeErr(cerr))
	}
	k := &keystore.Key{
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
func (Store) Agree(k *keystore.Key, peer []byte, reason string) ([]byte, error) {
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
		return nil, fmt.Errorf("%w (%s)", keystore.ErrDenied, takeErr(cerr))
	case 4:
		takeErr(cerr)
		return nil, keystore.ErrInvalidated
	default:
		return nil, fmt.Errorf("secure enclave: %s", takeErr(cerr))
	}
}
