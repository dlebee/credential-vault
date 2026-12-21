//go:build darwin && cgo

package passkey

/*
#cgo LDFLAGS: -L${SRCDIR} -lcvpasskey -L/usr/lib/swift -Wl,-rpath,/usr/lib/swift -framework Foundation -framework AppKit -framework AuthenticationServices -framework Security
#include <stdint.h>
#include <stdlib.h>
int cv_passkey_available(char **err);
int cv_passkey_register(const char *rp, const char *name, int64_t token, uint8_t **id, long *idlen, char **err);
int cv_passkey_assert(const char *rp, const uint8_t *id, long idlen, const uint8_t *salt1, long salt1len, const uint8_t *salt2, long salt2len, int64_t token, uint8_t *out1, uint8_t *out2, char **err);
void cv_passkey_cancel(int64_t token);
*/
import "C"

import (
	"context"
	"sync/atomic"
	"unsafe"

	port "github.com/dlebee/credential-vault/core/ports/passkey"
)

type realNative struct{}

var nextToken atomic.Int64

func (realNative) available() (int32, string) {
	var cerr *C.char
	rc := C.cv_passkey_available(&cerr)
	return int32(rc), takeErr(cerr)
}

func (realNative) register(ctx context.Context, rp, name string) ([]byte, int32, string) {
	crp, cname := C.CString(rp), C.CString(name)
	defer C.free(unsafe.Pointer(crp))
	defer C.free(unsafe.Pointer(cname))
	token := nextToken.Add(1)
	stop := withdrawOnDone(ctx, token)
	var id *C.uint8_t
	var idl C.long
	var cerr *C.char
	rc := C.cv_passkey_register(crp, cname, C.int64_t(token), &id, &idl, &cerr)
	stop()
	detail := takeErr(cerr)
	if ctx.Err() != nil {
		return nil, codeWithdrawn, detail
	}
	if rc != 0 {
		return nil, int32(rc), detail
	}
	out := C.GoBytes(unsafe.Pointer(id), C.int(idl))
	C.free(unsafe.Pointer(id))
	return out, codeOK, ""
}

func (realNative) assert(ctx context.Context, rp string, id []byte, salts [][]byte) ([][]byte, int32, string) {
	crp := C.CString(rp)
	defer C.free(unsafe.Pointer(crp))
	token := nextToken.Add(1)
	stop := withdrawOnDone(ctx, token)
	out1, out2 := make([]byte, port.OutputLen), make([]byte, port.OutputLen)
	var s2 *C.uint8_t
	var s2l C.long
	var o2 *C.uint8_t
	if len(salts) == 2 {
		s2, s2l, o2 = (*C.uint8_t)(unsafe.Pointer(&salts[1][0])), C.long(len(salts[1])), (*C.uint8_t)(unsafe.Pointer(&out2[0]))
	}
	var cerr *C.char
	rc := C.cv_passkey_assert(crp,
		(*C.uint8_t)(unsafe.Pointer(&id[0])), C.long(len(id)),
		(*C.uint8_t)(unsafe.Pointer(&salts[0][0])), C.long(len(salts[0])),
		s2, s2l, C.int64_t(token), (*C.uint8_t)(unsafe.Pointer(&out1[0])), o2, &cerr)
	stop()
	detail := takeErr(cerr)
	if ctx.Err() != nil {
		wipe(out1)
		wipe(out2)
		return nil, codeWithdrawn, detail
	}
	if rc != 0 {
		wipe(out1)
		wipe(out2)
		return nil, int32(rc), detail
	}
	if len(salts) == 2 {
		return [][]byte{out1, out2}, codeOK, ""
	}
	wipe(out2)
	return [][]byte{out1}, codeOK, ""
}

func withdrawOnDone(ctx context.Context, token int64) func() {
	if ctx.Done() == nil {
		return func() {}
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			C.cv_passkey_cancel(C.int64_t(token))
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
