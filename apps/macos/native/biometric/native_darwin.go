//go:build darwin && cgo

package biometric

/*
#cgo LDFLAGS: -L${SRCDIR} -lcvbiometric -L/usr/lib/swift -Wl,-rpath,/usr/lib/swift -framework Foundation -framework LocalAuthentication
#include <stdint.h>
#include <stdlib.h>
int cv_biometric_evaluate(const char *reason, int32_t allowPassword, int64_t token, char **err);
void cv_biometric_cancel(int64_t token);
int cv_biometric_available(void);
*/
import "C"

import (
	"context"
	"fmt"
	"sync/atomic"
	"unsafe"
)

type nativeEvaluator struct{}

var nextToken atomic.Int64

func (nativeEvaluator) evaluate(ctx context.Context, reason string, allowPassword bool) (int32, string, error) {
	if ctx.Err() != nil {
		return codeWithdrawn, "", ctx.Err()
	}
	cr := C.CString(reason)
	defer C.free(unsafe.Pointer(cr))

	allow := C.int32_t(0)
	if allowPassword {
		allow = 1
	}
	token := nextToken.Add(1)
	stop := withdrawOnDone(ctx, token)
	var cerr *C.char
	rc := C.cv_biometric_evaluate(cr, allow, C.int64_t(token), &cerr)
	stop()
	detail := takeErr(cerr)
	if ctx.Err() != nil {
		return codeWithdrawn, detail, nil
	}
	if int32(rc) == codeError && detail != "" {
		return int32(rc), detail, fmt.Errorf("biometric: approve: %s", detail)
	}
	return int32(rc), detail, nil
}

func withdrawOnDone(ctx context.Context, token int64) func() {
	if ctx.Done() == nil {
		return func() {}
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			C.cv_biometric_cancel(C.int64_t(token))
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

func nativeAvailable() int32 { return int32(C.cv_biometric_available()) }
