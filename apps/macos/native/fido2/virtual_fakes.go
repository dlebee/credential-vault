//go:build fakes && (darwin || linux) && cgo

package fido2

/*
#include <fido.h>
#include <stdlib.h>
extern const fido_dev_io_t cv_virtual_io;
*/
import "C"

import (
	"fmt"
	"sync"
	"unsafe"

	"github.com/dlebee/credential-vault/apps/macos/native/fido2/internal/virt"
)

// Virtual keys reach libfido2 through its I/O hooks (fido_dev_set_io_functions):
// libfido2 itself does the CTAPHID framing, CBOR, ECDH and PIN protocol; only
// the key on the other end is software. Test builds only (tag fakes).

var (
	vmu     sync.Mutex
	vdevs   = map[string]*virt.Device{}
	handles = map[unsafe.Pointer]*virt.Device{}
)

// NewVirtual returns a token over software keys, in order. A key whose
// pointer is not in the list is "unplugged".
func NewVirtual(keys ...*virt.Device) *Token {
	return newVirtualList(func() []*virt.Device { return keys })
}

// newVirtualFrom is a token over whichever key current returns at each
// call; nil means none is plugged in.
func newVirtualFrom(current func() *virt.Device) *Token {
	return newVirtualList(func() []*virt.Device {
		if d := current(); d != nil {
			return []*virt.Device{d}
		}
		return nil
	})
}

func newVirtualList(keysNow func() []*virt.Device) *Token {
	initOnceDo()
	t := &Token{}
	t.list = func() ([]source, error) {
		var out []source
		keys := keysNow()
		for i, k := range keys {
			if k == nil {
				continue
			}
			name := fmt.Sprintf("virtual:%p:%d", k, i)
			vmu.Lock()
			vdevs[name] = k
			vmu.Unlock()
			out = append(out, source{path: name, open: func() (*C.fido_dev_t, error) {
				d := C.fido_dev_new()
				if r := C.fido_dev_set_io_functions(d, &C.cv_virtual_io); r != C.FIDO_OK {
					C.fido_dev_free(&d)
					return nil, fmt.Errorf("fido2: io hooks: %s", C.GoString(C.fido_strerr(r)))
				}
				cs := C.CString(name)
				defer C.free(unsafe.Pointer(cs))
				if r := C.fido_dev_open(d, cs); r != C.FIDO_OK {
					C.fido_dev_free(&d)
					return nil, fmt.Errorf("fido2: opening a virtual key: %s", C.GoString(C.fido_strerr(r)))
				}
				return d, nil
			}})
		}
		return out, nil
	}
	return t
}

func initOnceDo() { initOnce.Do(func() { C.fido_init(0) }) }

//export goVOpen
func goVOpen(p *C.char) unsafe.Pointer {
	vmu.Lock()
	defer vmu.Unlock()
	d := vdevs[C.GoString(p)]
	if d == nil {
		return nil
	}
	h := C.malloc(1)
	handles[h] = d
	return h
}

//export goVClose
func goVClose(h unsafe.Pointer) { vmu.Lock(); delete(handles, h); vmu.Unlock(); C.free(h) }

func vdev(h unsafe.Pointer) *virt.Device { vmu.Lock(); defer vmu.Unlock(); return handles[h] }

//export goVRead
func goVRead(h unsafe.Pointer, b *C.uchar, n C.size_t, ms C.int) C.int {
	d := vdev(h)
	if d == nil {
		return -1
	}
	buf := make([]byte, int(n))
	r := d.Read(buf)
	if r > 0 {
		copy(unsafe.Slice((*byte)(unsafe.Pointer(b)), r), buf[:r])
	}
	return C.int(r)
}

//export goVWrite
func goVWrite(h unsafe.Pointer, b *C.uchar, n C.size_t) C.int {
	d := vdev(h)
	if d == nil {
		return -1
	}
	return C.int(d.Write(C.GoBytes(unsafe.Pointer(b), C.int(n))))
}
