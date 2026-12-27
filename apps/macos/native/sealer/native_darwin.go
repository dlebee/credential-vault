//go:build darwin && cgo

package sealer

/*
#cgo LDFLAGS: -L${SRCDIR} -lcvsealer -L/usr/lib/swift -Wl,-rpath,/usr/lib/swift -framework Foundation -framework CryptoKit -framework LocalAuthentication -framework Security
#include <stdint.h>
#include <stdlib.h>
int cv_sealer_create(int32_t policy, uint8_t **handle, long *hlen, uint8_t **pub, long *plen, char **err);
int cv_sealer_agree(const uint8_t *handle, long hlen, const uint8_t *peer, long plen, const char *reason, int32_t allowPassword, int64_t token, uint8_t *out, char **err);
void cv_sealer_cancel(int64_t token);
*/
import "C"

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"unsafe"
)

type realNative struct{}

var nextToken atomic.Int64

func (realNative) create(id, label string, policy Policy) ([]byte, error) {
	np, err := policy.native()
	if err != nil {
		return nil, err
	}
	var h, p *C.uint8_t
	var hl, pl C.long
	var cerr *C.char
	rc := C.cv_sealer_create(C.int32_t(np), &h, &hl, &p, &pl, &cerr)
	if rc != 0 {
		return nil, fmt.Errorf("sealer: create: %s", takeErr(cerr))
	}
	handle := C.GoBytes(unsafe.Pointer(h), C.int(hl))
	pub := C.GoBytes(unsafe.Pointer(p), C.int(pl))
	C.free(unsafe.Pointer(h))
	C.free(unsafe.Pointer(p))
	defer wipe(handle)
	if len(pub) != wrapPubLen {
		return nil, errors.New("sealer: create: bad public key")
	}
	if err := writeKeyFile(id, label, policy, handle, pub); err != nil {
		return nil, err
	}
	// The enclave's answer, kept in memory: never the file read back.
	return pub, nil
}

func (realNative) wrap(id, label string, want, plaintext []byte) ([]byte, int32, string) {
	handle, pub, err := readKeyFile(id, label)
	wipe(handle)
	if err != nil {
		if errors.Is(err, errUnknownFile) {
			return nil, codeUnknownKey, "unknown key"
		}
		return nil, codeError, err.Error()
	}
	if len(want) != wrapPubLen {
		return nil, codeNoPublicKey, "no public key to seal to"
	}
	// The file is only asked whether it still names the expected key. The
	// seal goes to the expected key, whatever the file says.
	if !bytes.Equal(pub, want) {
		return nil, codeKeyMismatch, "the key file names another public key"
	}
	blob, err := sealTo(want, plaintext, []byte(label))
	if err != nil {
		return nil, codeError, err.Error()
	}
	return blob, codeOK, ""
}

func (realNative) unwrap(ctx context.Context, id, label string, wrapped []byte, reason string) ([]byte, []byte, int32, string) {
	handle, pub, policy, err := readKeyRecord(id, label)
	if err != nil {
		if errors.Is(err, errUnknownFile) {
			return nil, nil, codeUnknownKey, "unknown key"
		}
		return nil, nil, codeError, err.Error()
	}
	defer wipe(handle)
	eph, _, _, err := splitBlob(wrapped)
	if err != nil {
		return nil, nil, codeError, err.Error()
	}
	shared, code, detail := agree(ctx, handle, eph, reason, policy.AllowsPassword())
	if code != codeOK {
		wipe(shared)
		return nil, nil, code, detail
	}
	defer wipe(shared)
	// pub is the one read with the handle above, before the prompt: the
	// file is not read again, so what is returned is what opened the blob.
	plain, err := openWith(shared, pub, wrapped, []byte(label))
	if err != nil {
		return nil, nil, codeError, err.Error()
	}
	return plain, pub, codeOK, ""
}

func (realNative) public(id, label string) ([]byte, int32, string) {
	handle, pub, err := readKeyFile(id, label)
	wipe(handle)
	if err != nil {
		if errors.Is(err, errUnknownFile) {
			return nil, codeUnknownKey, "unknown key"
		}
		return nil, codeError, err.Error()
	}
	return pub, codeOK, ""
}

func (realNative) delete(id, label string) (int32, string) {
	if err := removeKeyFile(id, label); err != nil {
		if errors.Is(err, errUnknownFile) {
			return codeUnknownKey, "unknown key"
		}
		return codeError, err.Error()
	}
	return codeOK, ""
}

func agree(ctx context.Context, handle, peer []byte, reason string, allowPassword bool) ([]byte, int32, string) {
	if len(handle) == 0 || len(peer) == 0 {
		return nil, codeError, "empty key"
	}
	creason := C.CString(reason)
	defer C.free(unsafe.Pointer(creason))
	allow := C.int32_t(0)
	if allowPassword {
		allow = 1
	}
	token := nextToken.Add(1)
	stop := withdrawOnDone(ctx, token)
	out := make([]byte, 32)
	var cerr *C.char
	rc := C.cv_sealer_agree(
		(*C.uint8_t)(unsafe.Pointer(&handle[0])), C.long(len(handle)),
		(*C.uint8_t)(unsafe.Pointer(&peer[0])), C.long(len(peer)),
		creason, allow, C.int64_t(token),
		(*C.uint8_t)(unsafe.Pointer(&out[0])),
		&cerr,
	)
	stop()
	detail := takeErr(cerr)
	if ctx.Err() != nil {
		wipe(out)
		return nil, codeWithdrawn, detail
	}
	if rc != 0 {
		wipe(out)
		return nil, int32(rc), detail
	}
	return out, codeOK, ""
}

func withdrawOnDone(ctx context.Context, token int64) func() {
	if ctx.Done() == nil {
		return func() {}
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			C.cv_sealer_cancel(C.int64_t(token))
		case <-done:
		}
	}()
	return func() { close(done) }
}

func takeErr(p *C.char) string {
	if p == nil {
		return ""
	}
	s := C.GoString(p)
	C.free(unsafe.Pointer(p))
	return s
}
