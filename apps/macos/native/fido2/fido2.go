//go:build (darwin || linux) && cgo

// Package fido2 is the libfido2 implementation of core/ports/fido2: it
// talks to YubiKeys and other FIDO2 keys over USB HID, with the hmac-secret
// extension. libfido2 is linked statically on macOS.
//
// Build the libraries first:
//
//	make -C apps/macos/native fido2
package fido2

/*
#include <fido.h>
#include <stdlib.h>
#include <string.h>
*/
import "C"

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"github.com/dlebee/credential-vault/core/ports/waiting"
	"sync"
	"syscall"
	"unsafe"

	port "github.com/dlebee/credential-vault/core/ports/fido2"
)

// source is one openable key.
type source struct {
	path string
	open func() (*C.fido_dev_t, error)
}

// Token is the libfido2 token. Construct with New.
type Token struct {
	// list returns the keys to try. Real: every HID FIDO device. Tests
	// replace it with virtual keys.
	list func() ([]source, error)
	// timeoutMS is how long a touch may take. Zero means 30 s.
	timeoutMS int
	mu        sync.Mutex // libfido2 allows one operation per key; one at a time is simpler
	// held are the PIN/UV auth tokens the keys gave (by device path), in locked
	// memory. The key decides how long each stays valid; the PIN is asked again
	// only when the key refuses a token. Wiped by Clear, and when a key leaves.
	held map[string]*lockedToken
}

var _ port.Token = (*Token)(nil)
var _ port.Clearer = (*Token)(nil)

var initOnce sync.Once

// New returns a token over the plugged-in security keys.
func New() *Token {
	initOnce.Do(func() { C.fido_init(0) })
	return &Token{list: hidSources}
}

func hidSources() ([]source, error) {
	const max = 16
	l := C.fido_dev_info_new(max)
	defer C.fido_dev_info_free(&l, max)
	var n C.size_t
	if r := C.fido_dev_info_manifest(l, max, &n); r != C.FIDO_OK {
		return nil, fmt.Errorf("fido2: listing keys: %s", C.GoString(C.fido_strerr(r)))
	}
	var out []source
	for i := C.size_t(0); i < n; i++ {
		path := C.GoString(C.fido_dev_info_path(C.fido_dev_info_ptr(l, i)))
		out = append(out, source{path: path, open: func() (*C.fido_dev_t, error) {
			d := C.fido_dev_new()
			cs := C.CString(path)
			defer C.free(unsafe.Pointer(cs))
			if r := C.fido_dev_open(d, cs); r != C.FIDO_OK {
				C.fido_dev_free(&d)
				return nil, fmt.Errorf("fido2: opening a key: %s", C.GoString(C.fido_strerr(r)))
			}
			return d, nil
		}})
	}
	return out, nil
}

func (t *Token) Present(context.Context) bool {
	s, err := t.list()
	return err == nil && len(s) > 0
}

// libfido2 status codes this package acts on.
const (
	codePINInvalid   = C.FIDO_ERR_PIN_INVALID
	codePINBlocked   = C.FIDO_ERR_PIN_BLOCKED
	codePINAuthBlock = C.FIDO_ERR_PIN_AUTH_BLOCKED
	codeNoCred       = C.FIDO_ERR_NO_CREDENTIALS
)

// mapCode turns a libfido2 status into the port's errors. Anything else is
// returned as text only: it never carries input or output bytes.
func mapCode(what string, r C.int) error {
	switch r {
	case C.FIDO_OK:
		return nil
	case C.FIDO_ERR_OPERATION_DENIED:
		return fmt.Errorf("%w: %w", port.ErrNotTouched, port.ErrDeclined)
	case C.FIDO_ERR_USER_ACTION_TIMEOUT, C.FIDO_ERR_ACTION_TIMEOUT, C.FIDO_ERR_TIMEOUT,
		C.FIDO_ERR_KEEPALIVE_CANCEL:
		return port.ErrNotTouched
	case codeNoCred:
		return port.ErrNoCredential
	case codePINInvalid:
		return port.ErrPINInvalid
	case codePINBlocked:
		return port.ErrPINBlocked
	case codePINAuthBlock:
		return port.ErrPINAuthBlocked
	case C.FIDO_ERR_PIN_REQUIRED:
		return port.ErrPINNeeded
	}
	return fmt.Errorf("fido2: %s: %s", what, C.GoString(C.fido_strerr(r)))
}

// watch cancels the key's pending touch when ctx ends. The returned func
// must be called when the operation returns.
func watch(ctx context.Context, d *C.fido_dev_t) func() {
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		select {
		case <-ctx.Done():
			C.fido_dev_cancel(d)
		case <-done:
		}
	}()
	return func() { close(done); <-finished }
}

func (t *Token) setTimeout(d *C.fido_dev_t) {
	ms := t.timeoutMS
	if ms == 0 {
		ms = 30000
	}
	C.fido_dev_set_timeout(d, C.int(ms))
}

func retries(d *C.fido_dev_t) int {
	var n C.int
	if C.fido_dev_get_retry_count(d, &n) != C.FIDO_OK {
		return 0
	}
	return int(n)
}

// supportsHMACSecret says whether the key is a FIDO2 key that offers the
// hmac-secret extension. Without it a credential would enrol and then never
// give a secret.
func supportsHMACSecret(d *C.fido_dev_t) bool {
	if !bool(C.fido_dev_is_fido2(d)) {
		return false
	}
	ci := C.fido_cbor_info_new()
	defer C.fido_cbor_info_free(&ci)
	if C.fido_dev_get_cbor_info(d, ci) != C.FIDO_OK {
		return false
	}
	n := int(C.fido_cbor_info_extensions_len(ci))
	if n == 0 {
		return false
	}
	for _, e := range unsafe.Slice(C.fido_cbor_info_extensions_ptr(ci), n) {
		if C.GoString(e) == "hmac-secret" {
			return true
		}
	}
	return false
}

// openFirst opens the first key that opens. A key that is plugged in but
// cannot be opened (another program holds it) is reported with its reason, so
// the person is not told "no key" while one is in the port.
func openFirst(srcs []source) (*C.fido_dev_t, error) {
	var last error
	for _, s := range srcs {
		d, err := s.open()
		if err == nil {
			return d, nil
		}
		last = err
	}
	return nil, fmt.Errorf("%w: %w", port.ErrNoKey, last)
}

// lockedToken is a PIN/UV auth token in memory that is locked (not swapped to
// disk) and wiped when dropped.
type lockedToken struct{ b []byte }

func newLockedToken(src []byte) *lockedToken {
	b := make([]byte, len(src))
	copy(b, src)
	_ = syscall.Mlock(b) // best effort: a refusal is not fatal
	return &lockedToken{b: b}
}

func (l *lockedToken) wipe() {
	for i := range l.b {
		l.b[i] = 0
	}
	_ = syscall.Munlock(l.b)
	l.b = nil
}

// Clear wipes every held token (the vaults locked, or the installation went).
func (t *Token) Clear() {
	t.mu.Lock()
	defer t.mu.Unlock()
	for p, h := range t.held {
		h.wipe()
		delete(t.held, p)
	}
}

// dropHeld forgets the token held for a key.
func (t *Token) dropHeld(path string) {
	if h, ok := t.held[path]; ok {
		h.wipe()
		delete(t.held, path)
	}
}

// pruneHeld forgets tokens of keys that are no longer plugged in.
func (t *Token) pruneHeld(srcs []source) {
	present := map[string]bool{}
	for _, s := range srcs {
		present[s.path] = true
	}
	for p := range t.held {
		if !present[p] {
			t.dropHeld(p)
		}
	}
}

// withToken runs op (a makeCredential or getAssertion called with no PIN) under
// the key's PIN/UV auth token. A held token is tried first, so an operation is
// just a confirmation; when the key refuses it (expired, or the key was
// unplugged), the PIN is asked once and a fresh token is taken. A fresh-PIN
// operation always asks. The key decides the token's lifetime.
func (t *Token) withToken(ctx context.Context, d *C.fido_dev_t, path string, rp *C.char, need bool, ask port.PINFunc, op func() C.int) error {
	if !need {
		return mapCode("operation", op())
	}
	if t.held == nil {
		t.held = map[string]*lockedToken{}
	}
	if port.FreshPIN(ctx) {
		t.dropHeld(path)
	}
	if h, ok := t.held[path]; ok {
		if r := C.fido_dev_set_puat(d, (*C.uchar)(&h.b[0]), C.size_t(len(h.b))); r == C.FIDO_OK {
			r = op()
			if r != C.FIDO_ERR_PIN_AUTH_INVALID && r != C.FIDO_ERR_PIN_TOKEN_EXPIRED {
				return mapCode("operation", r)
			}
		}
		// The key no longer accepts it: forget it and ask for the PIN.
		t.dropHeld(path)
		C.fido_dev_set_puat(d, nil, 0)
	}
	if ask == nil {
		return port.ErrPINNeeded
	}
	for {
		pin, err := ask(ctx, retries(d))
		if err != nil {
			return fmt.Errorf("%w: %w", port.ErrPINInvalid, err)
		}
		cp := C.CString(pin)
		r := C.fido_dev_get_puat(d, C.FIDO_PUAT_MAKECRED|C.FIDO_PUAT_GETASSERT, rp, cp)
		C.memset(unsafe.Pointer(cp), 0, C.size_t(len(pin)))
		C.free(unsafe.Pointer(cp))
		if r == codePINInvalid {
			continue
		}
		if r != C.FIDO_OK {
			return mapCode("operation", r)
		}
		break
	}
	// Keep only the token, in locked memory.
	if n := int(C.fido_dev_puat_len(d)); n > 0 {
		tok := C.GoBytes(unsafe.Pointer(C.fido_dev_puat_ptr(d)), C.int(n))
		t.held[path] = newLockedToken(tok)
		for i := range tok {
			tok[i] = 0
		}
	}
	return mapCode("operation", op())
}

func (t *Token) Enroll(ctx context.Context, rp string, ask port.PINFunc) (port.Credential, error) {
	return t.EnrollExcluding(ctx, rp, ask, nil)
}

// heldBy reports, without a touch, whether the key certainly holds one of the
// credentials (a silent assertion that succeeds). A key that cannot answer
// silently counts as not holding them.
func heldBy(d *C.fido_dev_t, rp *C.char, exclude []port.Credential) bool {
	for _, c := range exclude {
		if len(c.ID) == 0 {
			continue
		}
		a := C.fido_assert_new()
		hash := make([]byte, 32)
		ok := C.fido_assert_set_rp(a, rp) == C.FIDO_OK &&
			C.fido_assert_set_clientdata_hash(a, (*C.uchar)(&hash[0]), 32) == C.FIDO_OK &&
			C.fido_assert_allow_cred(a, (*C.uchar)(&c.ID[0]), C.size_t(len(c.ID))) == C.FIDO_OK &&
			C.fido_assert_set_up(a, C.FIDO_OPT_FALSE) == C.FIDO_OK
		held := ok && C.fido_dev_get_assert(d, a, nil) == C.FIDO_OK
		C.fido_assert_free(&a)
		if held {
			return true
		}
	}
	return false
}

// PresentOther reports whether a plugged-in key holds none of the credentials.
func (t *Token) PresentOther(ctx context.Context, rp string, exclude []port.Credential) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	srcs, err := t.list()
	if err != nil || len(srcs) == 0 {
		return false
	}
	crp := C.CString(rp)
	defer C.free(unsafe.Pointer(crp))
	for _, src := range srcs {
		d, err := src.open()
		if err != nil {
			continue
		}
		held := heldBy(d, crp, exclude)
		C.fido_dev_close(d)
		C.fido_dev_free(&d)
		if !held {
			return true
		}
	}
	return false
}

// Warm reports whether the plugged-in key that holds the credential has a held
// token (so using it needs no PIN).
func (t *Token) Warm(ctx context.Context, rp string, c port.Credential) bool {
	if len(c.ID) == 0 {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.held) == 0 {
		return false
	}
	srcs, err := t.list()
	if err != nil {
		return false
	}
	crp := C.CString(rp)
	defer C.free(unsafe.Pointer(crp))
	for _, src := range srcs {
		if _, ok := t.held[src.path]; !ok {
			continue
		}
		d, err := src.open()
		if err != nil {
			continue
		}
		ok := holds(d, crp, c.ID) && t.tokenLive(d, crp, c.ID, src.path)
		C.fido_dev_close(d)
		C.fido_dev_free(&d)
		if ok {
			return true
		}
	}
	return false
}

// tokenLive asks the key, silently (no touch), whether it still accepts the
// token held for it. A token it refuses (expired, or the key was reset) is
// forgotten. Called with t.mu held.
func (t *Token) tokenLive(d *C.fido_dev_t, rp *C.char, id []byte, path string) bool {
	h, ok := t.held[path]
	if !ok {
		return false
	}
	a := C.fido_assert_new()
	defer C.fido_assert_free(&a)
	hash := make([]byte, 32)
	for _, r := range []C.int{
		C.fido_assert_set_rp(a, rp),
		C.fido_assert_set_clientdata_hash(a, (*C.uchar)(&hash[0]), 32),
		C.fido_assert_allow_cred(a, (*C.uchar)(&id[0]), C.size_t(len(id))),
		C.fido_assert_set_up(a, C.FIDO_OPT_FALSE),
	} {
		if r != C.FIDO_OK {
			return false
		}
	}
	if C.fido_dev_set_puat(d, (*C.uchar)(&h.b[0]), C.size_t(len(h.b))) != C.FIDO_OK {
		return false
	}
	r := C.fido_dev_get_assert(d, a, nil)
	C.fido_dev_set_puat(d, nil, 0)
	if r == C.FIDO_ERR_PIN_AUTH_INVALID || r == C.FIDO_ERR_PIN_TOKEN_EXPIRED {
		t.dropHeld(path)
		return false
	}
	return r == C.FIDO_OK
}

// EnrollExcluding registers a key that holds none of the excluded
// credentials. If every plugged-in key holds one, it is port.ErrAlreadyRegistered.
func (t *Token) EnrollExcluding(ctx context.Context, rp string, ask port.PINFunc, exclude []port.Credential) (port.Credential, error) {
	waiting.Notify()
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return port.Credential{}, fmt.Errorf("%w: %w", port.ErrNotTouched, err)
	}
	srcs, err := t.list()
	if err != nil {
		return port.Credential{}, err
	}
	if len(srcs) == 0 {
		return port.Credential{}, port.ErrNoKey
	}
	var d *C.fido_dev_t
	var lastOpen error
	var devPath string
	skipped := false
	t.pruneHeld(srcs)
	rpc := C.CString(rp)
	for _, src := range srcs {
		dev, err := src.open()
		if err != nil {
			lastOpen = err
			continue
		}
		if heldBy(dev, rpc, exclude) {
			C.fido_dev_close(dev)
			C.fido_dev_free(&dev)
			skipped = true
			continue
		}
		d, devPath = dev, src.path
		break
	}
	C.free(unsafe.Pointer(rpc))
	if d == nil {
		if skipped {
			return port.Credential{}, port.ErrAlreadyRegistered
		}
		return port.Credential{}, fmt.Errorf("%w: %w", port.ErrNoKey, lastOpen)
	}
	defer func() { C.fido_dev_close(d); C.fido_dev_free(&d) }()
	if !supportsHMACSecret(d) {
		return port.Credential{}, port.ErrNoHMACSecret
	}
	t.setTimeout(d)
	stop := watch(ctx, d)
	defer stop()

	c := C.fido_cred_new()
	defer C.fido_cred_free(&c)
	hash, uid := make([]byte, 32), make([]byte, 16)
	if _, err := rand.Read(hash); err != nil {
		return port.Credential{}, err
	}
	if _, err := rand.Read(uid); err != nil {
		return port.Credential{}, err
	}
	crp, name := C.CString(rp), C.CString("Credential Vault")
	defer C.free(unsafe.Pointer(crp))
	defer C.free(unsafe.Pointer(name))
	for _, r := range []C.int{
		C.fido_cred_set_type(c, C.COSE_ES256),
		C.fido_cred_set_clientdata_hash(c, (*C.uchar)(&hash[0]), 32),
		C.fido_cred_set_rp(c, crp, name),
		C.fido_cred_set_user(c, (*C.uchar)(&uid[0]), 16, name, nil, nil),
		C.fido_cred_set_extensions(c, C.FIDO_EXT_HMAC_SECRET),
	} {
		if err := mapCode("credential setup", r); err != nil {
			return port.Credential{}, err
		}
	}
	uv := bool(C.fido_dev_has_pin(d))
	if err := t.withToken(ctx, d, devPath, crp, uv, ask, func() C.int { return C.fido_dev_make_cred(d, c, nil) }); err != nil {
		return port.Credential{}, err
	}
	id := C.GoBytes(unsafe.Pointer(C.fido_cred_id_ptr(c)), C.int(C.fido_cred_id_len(c)))
	return port.Credential{ID: id, UV: uv}, nil
}

// holds asks a key, without a touch, whether it holds cred ("up=false").
func holds(d *C.fido_dev_t, rp *C.char, id []byte) bool {
	a := C.fido_assert_new()
	defer C.fido_assert_free(&a)
	hash := make([]byte, 32)
	for _, r := range []C.int{
		C.fido_assert_set_rp(a, rp),
		C.fido_assert_set_clientdata_hash(a, (*C.uchar)(&hash[0]), 32),
		C.fido_assert_allow_cred(a, (*C.uchar)(&id[0]), C.size_t(len(id))),
		C.fido_assert_set_up(a, C.FIDO_OPT_FALSE),
	} {
		if r != C.FIDO_OK {
			return false
		}
	}
	// No PIN: a silent check needs none. Any error but "no credentials"
	// (for instance a key that insists on a touch) counts as maybe.
	r := C.fido_dev_get_assert(d, a, nil)
	return r != codeNoCred
}

func (t *Token) Secret(ctx context.Context, rp string, c port.Credential, ask port.PINFunc, salt []byte) ([]byte, error) {
	waiting.Notify()
	if len(c.ID) == 0 || len(salt) != port.SaltLen {
		return nil, errors.New("fido2: a credential and a 32-byte salt are needed")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("%w: %w", port.ErrNotTouched, err)
	}
	srcs, err := t.list()
	if err != nil {
		return nil, err
	}
	if len(srcs) == 0 {
		return nil, port.ErrNoKey
	}
	crp := C.CString(rp)
	defer C.free(unsafe.Pointer(crp))
	t.pruneHeld(srcs)
	var opened bool
	var lastOpen error
	for _, src := range srcs {
		d, err := src.open()
		if err != nil {
			lastOpen = err
			continue
		}
		opened = true
		out, err := t.secretOn(ctx, d, src.path, crp, c, ask, salt)
		C.fido_dev_close(d)
		C.fido_dev_free(&d)
		if errors.Is(err, port.ErrNoCredential) {
			continue // another key: try the next
		}
		return out, err
	}
	if !opened {
		return nil, fmt.Errorf("%w: %w", port.ErrNoKey, lastOpen)
	}
	return nil, port.ErrNoCredential
}

func (t *Token) secretOn(ctx context.Context, d *C.fido_dev_t, path string, rp *C.char, c port.Credential, ask port.PINFunc, salt []byte) ([]byte, error) {
	if !holds(d, rp, c.ID) {
		return nil, port.ErrNoCredential
	}
	t.setTimeout(d)
	stop := watch(ctx, d)
	defer stop()
	a := C.fido_assert_new()
	defer C.fido_assert_free(&a)
	hash := make([]byte, 32)
	if _, err := rand.Read(hash); err != nil {
		return nil, err
	}
	for _, r := range []C.int{
		C.fido_assert_set_rp(a, rp),
		C.fido_assert_set_clientdata_hash(a, (*C.uchar)(&hash[0]), 32),
		C.fido_assert_allow_cred(a, (*C.uchar)(&c.ID[0]), C.size_t(len(c.ID))),
		C.fido_assert_set_extensions(a, C.FIDO_EXT_HMAC_SECRET),
		C.fido_assert_set_hmac_salt(a, (*C.uchar)(&salt[0]), C.size_t(len(salt))),
	} {
		if err := mapCode("assertion setup", r); err != nil {
			return nil, err
		}
	}
	if err := t.withToken(ctx, d, path, rp, c.UV, ask, func() C.int { return C.fido_dev_get_assert(d, a, nil) }); err != nil {
		return nil, err
	}
	n := int(C.fido_assert_hmac_secret_len(a, 0))
	if n != port.SaltLen {
		return nil, fmt.Errorf("fido2: the key returned %d secret bytes, want %d", n, port.SaltLen)
	}
	return C.GoBytes(unsafe.Pointer(C.fido_assert_hmac_secret_ptr(a, 0)), C.int(n)), nil
}
