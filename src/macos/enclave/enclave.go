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
int cv_enclave_agree_ctx(const uint8_t *handle, long hlen, const uint8_t *peer, long plen, const char *reason, int64_t token, uint8_t *out, char **err);
int cv_enclave_verify(const char *reason, int64_t token, char **err);
void cv_enclave_cancel(int64_t token);
*/
import "C"

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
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
func (s Store) Agree(k *keystore.Key, peer []byte, reason string) ([]byte, error) {
	return s.AgreeContext(context.Background(), k, peer, reason)
}

var nextToken atomic.Int64

// withdrawOnDone calls cv_enclave_cancel(token) if ctx ends before stop is
// called, so a waiting prompt goes away (LAContext.invalidate).
func withdrawOnDone(ctx context.Context) (token int64, stop func()) {
	token = nextToken.Add(1)
	if ctx.Done() == nil {
		return token, func() {}
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			C.cv_enclave_cancel(C.int64_t(token))
		case <-done:
		}
	}()
	return token, func() { close(done) }
}

// AgreeContext is Agree whose prompt is withdrawn when ctx ends.
func (Store) AgreeContext(ctx context.Context, k *keystore.Key, peer []byte, reason string) ([]byte, error) {
	if len(k.Handle) == 0 || len(peer) == 0 {
		return nil, errors.New("secure enclave: empty key")
	}
	if ctx.Err() != nil {
		return nil, keystore.ErrCancelled
	}
	cr := C.CString(reason)
	defer C.free(unsafe.Pointer(cr))
	out := make([]byte, 32)
	var cerr *C.char
	token, stop := withdrawOnDone(ctx)
	rc := C.cv_enclave_agree_ctx(
		(*C.uint8_t)(unsafe.Pointer(&k.Handle[0])), C.long(len(k.Handle)),
		(*C.uint8_t)(unsafe.Pointer(&peer[0])), C.long(len(peer)),
		cr, C.int64_t(token), (*C.uint8_t)(unsafe.Pointer(&out[0])), &cerr)
	stop()
	switch rc {
	case 0:
		return out, nil
	case 3:
		return nil, fmt.Errorf("%w (%s)", keystore.ErrDenied, takeErr(cerr))
	case 4:
		takeErr(cerr)
		return nil, keystore.ErrInvalidated
	case 5:
		takeErr(cerr)
		return nil, keystore.ErrCancelled
	default:
		return nil, fmt.Errorf("secure enclave: %s", takeErr(cerr))
	}
}

// Verify shows a biometric-only Touch ID prompt with reason, tied to no
// key and with no passcode fallback.
func (Store) Verify(ctx context.Context, reason string) error {
	if ctx.Err() != nil {
		return keystore.ErrCancelled
	}
	cr := C.CString(reason)
	defer C.free(unsafe.Pointer(cr))
	var cerr *C.char
	token, stop := withdrawOnDone(ctx)
	rc := C.cv_enclave_verify(cr, C.int64_t(token), &cerr)
	stop()
	switch rc {
	case 0:
		return nil
	case 3:
		return fmt.Errorf("%w (%s)", keystore.ErrDenied, takeErr(cerr))
	case 5:
		takeErr(cerr)
		return keystore.ErrCancelled
	default:
		return fmt.Errorf("touch id: %s", takeErr(cerr))
	}
}
