//go:build fakes && darwin && cgo

package main

/*
#include <stdlib.h>
#include "webview_darwin.h"
#include "webview_fakes.h"
*/
import "C"

import "unsafe"

// What the tests of the web view rules need from C, which a _test.go file
// cannot use itself. Test builds only.

const (
	delegateWails     = C.cvDelegateWails
	delegateOtherNav  = C.cvDelegateOtherNav
	delegateOtherUI   = C.cvDelegateOtherUI
	delegateNoNav     = C.cvDelegateNoNav
	delegateNoUI      = C.cvDelegateNoUI
	delegateLongerNav = C.cvDelegateLongerNav
)

func testPump() { C.cv_test_pump() }

func testAccepts(delegates int) bool { return C.cv_test_accepts(C.int(delegates)) != 0 }

func testAdopt(delegates int, inMain bool) string {
	in := C.int(0)
	if inMain {
		in = 1
	}
	return C.GoString(C.cv_test_adopt(C.int(delegates), in))
}

func testNavigate(delegates int, url string, byScript bool) string {
	u := C.CString(url)
	defer C.free(unsafe.Pointer(u))
	by := C.int(0)
	if byScript {
		by = 1
	}
	at := C.cv_test_navigate(C.int(delegates), u, by)
	defer C.free(unsafe.Pointer(at))
	return C.GoString(at)
}
