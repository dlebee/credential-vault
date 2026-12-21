//go:build fakes && (darwin || linux) && cgo

#include <fido.h>
#include "_cgo_export.h"

static void *v_open(const char *p) { return goVOpen((char *)p); }
static void v_close(void *h) { goVClose(h); }
static int v_read(void *h, unsigned char *b, size_t n, int ms) { return goVRead(h, b, n, ms); }
static int v_write(void *h, const unsigned char *b, size_t n) { return goVWrite(h, (unsigned char *)b, n); }

// The virtual key's transport: libfido2's own CTAPHID framing runs on top.
const fido_dev_io_t cv_virtual_io = { v_open, v_close, v_read, v_write };
