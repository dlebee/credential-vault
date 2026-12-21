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
	"net"
	"os"
	"path/filepath"
	"sort"
	"time"
	"unsafe"
)

// A key behind a socket: the simulator (or any process that carries 64-byte
// CTAPHID reports over a stream socket) is reached through libfido2's I/O
// hooks, so libfido2 does all the framing and protocol and only the
// transport is ours. Test builds only (tag fakes).

type sockKey struct {
	c   net.Conn
	buf []byte
}

func (k *sockKey) Write(p []byte) int {
	if len(p) != 65 { // leading report id, then the 64-byte report
		return -1
	}
	if _, err := k.c.Write(p[1:]); err != nil {
		return -1
	}
	return len(p)
}

func (k *sockKey) Read(b []byte, ms int) int {
	if ms < 0 {
		k.c.SetReadDeadline(time.Time{})
	} else {
		k.c.SetReadDeadline(time.Now().Add(time.Duration(ms) * time.Millisecond))
	}
	for len(k.buf) < 64 {
		tmp := make([]byte, 64-len(k.buf))
		n, err := k.c.Read(tmp)
		k.buf = append(k.buf, tmp[:n]...)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				return 0 // keep the partial report for the next read
			}
			return -1
		}
	}
	n := copy(b, k.buf[:64])
	k.buf = k.buf[64:]
	return n
}

func (k *sockKey) Close() { k.c.Close() }

// socketSource is the key behind the socket at path, or nothing when no key
// is plugged in there (nothing accepts connections).
func socketSource(path string) *source {
	if fi, err := os.Stat(path); err != nil || fi.Mode()&os.ModeSocket == 0 {
		return nil
	}
	probe, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		return nil
	}
	probe.Close()
	name := "socket:" + path
	vmu.Lock()
	vdevs[name] = func() vio {
		c, err := net.DialTimeout("unix", path, 2*time.Second)
		if err != nil {
			return nil
		}
		return &sockKey{c: c}
	}
	vmu.Unlock()
	return &source{path: name, open: func() (*C.fido_dev_t, error) {
		d := C.fido_dev_new()
		if r := C.fido_dev_set_io_functions(d, &C.cv_virtual_io); r != C.FIDO_OK {
			C.fido_dev_free(&d)
			return nil, fmt.Errorf("fido2: io hooks: %s", C.GoString(C.fido_strerr(r)))
		}
		cs := C.CString(name)
		defer C.free(unsafe.Pointer(cs))
		if r := C.fido_dev_open(d, cs); r != C.FIDO_OK {
			C.fido_dev_free(&d)
			return nil, fmt.Errorf("fido2: opening the key on %s: %s", path, C.GoString(C.fido_strerr(r)))
		}
		return d, nil
	}}
}

// NewSocket is a token over a key reached on a Unix socket. The key is
// "plugged in" while something accepts connections there, so stopping the
// simulator unplugs it.
func NewSocket(path string) *Token {
	initOnceDo()
	t := &Token{}
	t.list = func() ([]source, error) {
		if src := socketSource(path); src != nil {
			return []source{*src}, nil
		}
		return nil, nil
	}
	return t
}

// NewSocketDir is a token over every key plugged in a folder: each *.sock file
// that accepts connections is one key, listed in name order. Plugging a key
// in or out (a simulator creating or removing its socket) changes the list.
func NewSocketDir(dir string) *Token {
	initOnceDo()
	t := &Token{}
	t.list = func() ([]source, error) {
		paths, _ := filepath.Glob(filepath.Join(dir, "*.sock"))
		sort.Strings(paths)
		var out []source
		for _, p := range paths {
			if src := socketSource(p); src != nil {
				out = append(out, *src)
			}
		}
		return out, nil
	}
	return t
}
