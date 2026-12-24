//go:build windows

// Package webauthn asks Windows Hello and security keys through Windows' own
// webauthn.dll. It is the keys.Desk of the real app. It works only in the
// person's own session; Windows draws every prompt and asks for PINs itself.
package webauthn

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/dlebee/credential-vault/apps/windows/keys"
)

var (
	dll             = windows.NewLazySystemDLL("webauthn.dll")
	procVersion     = dll.NewProc("WebAuthNGetApiVersionNumber")
	procAvailable   = dll.NewProc("WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable")
	procMake        = dll.NewProc("WebAuthNAuthenticatorMakeCredential")
	procGet         = dll.NewProc("WebAuthNAuthenticatorGetAssertion")
	procFreeAtt     = dll.NewProc("WebAuthNFreeCredentialAttestation")
	procFreeAssert  = dll.NewProc("WebAuthNFreeAssertion")
	procDelete      = dll.NewProc("WebAuthNDeletePlatformCredential")
	procCancelID    = dll.NewProc("WebAuthNGetCancellationId")
	procCancel      = dll.NewProc("WebAuthNCancelCurrentOperation")
	timeoutMS       = uint32(120_000)
	attachments     = map[string]uint32{keys.Hello: 1, keys.Key: 2}
	publicKey       = wide("public-key")
	errOld          = errors.New("this Windows is too old for passkey secrets; install Windows updates")
	minAPI          = uintptr(6) // PRF secrets
	required        = uint32(1)
	preferred       = uint32(2)
	discouraged     = uint32(3)
	noAttestation   = uint32(1)
	errNoAuthData   = errors.New("Windows gave no answer")
	errWrongRequest = errors.New("webauthn: bad request")
)

func wide(s string) *uint16 { p, _ := windows.UTF16PtrFromString(s); return p }

// Desk is Windows' own authenticator prompts. Owner is the window they belong
// to; nil or 0 uses the window in front.
type Desk struct {
	Owner func() windows.HWND
}

var _ keys.Desk = (*Desk)(nil)

func (d *Desk) owner() uintptr {
	if d.Owner != nil {
		if h := d.Owner(); h != 0 {
			return uintptr(h)
		}
	}
	return uintptr(windows.GetForegroundWindow())
}

// hresult turns a result of webauthn.dll into a Desk's error.
func hresult(what string, r uintptr) error {
	c := uint32(r)
	if int32(c) >= 0 {
		return nil
	}
	switch c {
	case 0x80090036, 0x800704C7, 0x80004004: // NTE_USER_CANCELLED, ERROR_CANCELLED, E_ABORT
		return keys.ErrCancelled
	case 0x800705B4: // ERROR_TIMEOUT
		return keys.ErrTimeout
	case 0x8009000F: // NTE_EXISTS
		return keys.ErrExcluded
	case 0x80090011: // NTE_NOT_FOUND
		return keys.ErrOther
	case 0x80090035: // NTE_DEVICE_NOT_FOUND
		return keys.ErrNone
	}
	return fmt.Errorf("%s: 0x%08X %w", what, c, windows.Errno(c))
}

// Ready implements keys.Desk. Windows does not say which keys are plugged in,
// but its own window asks for one, so a security key counts as ready.
func (d *Desk) Ready(_ context.Context, kind, _ string, _ [][]byte) error {
	if procVersion.Find() != nil {
		return keys.ErrNone
	}
	if v, _, _ := procVersion.Call(); v < minAPI {
		return errOld
	}
	if kind == keys.Key {
		return nil
	}
	var yes int32
	r, _, _ := procAvailable.Call(uintptr(unsafe.Pointer(&yes)))
	if err := hresult("ask about Windows Hello", r); err != nil {
		return err
	}
	if yes == 0 {
		return keys.ErrNone
	}
	return nil
}

func data(j []byte) *clientData {
	return &clientData{Version: 1, JSONLen: uint32(len(j)), JSON: &j[0], HashAlg: wide("SHA-256")}
}

func list(ids [][]byte, pin *runtime.Pinner) credentials {
	var cs []credential
	for _, id := range ids {
		if len(id) > 0 {
			pin.Pin(&id[0])
			cs = append(cs, credential{Version: 1, IDLen: uint32(len(id)), ID: &id[0], Type: publicKey})
		}
	}
	if len(cs) == 0 {
		return credentials{}
	}
	pin.Pin(&cs[0])
	return credentials{Count: uint32(len(cs)), Creds: &cs[0]}
}

// cancellable gives an id for one prompt, and closes the prompt when ctx ends.
func cancellable(ctx context.Context) (*windows.GUID, func()) {
	id := new(windows.GUID)
	if r, _, _ := procCancelID.Call(uintptr(unsafe.Pointer(id))); int32(r) < 0 {
		return nil, func() {}
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-done:
		case <-ctx.Done():
			_, _, _ = procCancel.Call(uintptr(unsafe.Pointer(id)))
		}
	}()
	return id, func() { close(done) }
}

func (d *Desk) check(ctx context.Context, kind string, clientData []byte) (uint32, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	a := attachments[kind]
	if a == 0 || len(clientData) == 0 {
		return 0, errWrongRequest
	}
	return a, d.Ready(ctx, kind, "", nil)
}

// Make implements keys.Desk.
func (d *Desk) Make(ctx context.Context, r keys.MakeRequest) (keys.MakeResult, error) {
	attach, err := d.check(ctx, r.Kind, r.ClientData)
	if err != nil {
		return keys.MakeResult{}, err
	}
	var pin runtime.Pinner
	defer pin.Unpin()
	uid := make([]byte, 16)
	_, _ = rand.Read(uid)
	name := wide(r.User)
	rp := &rpInfo{Version: 1, ID: wide(r.RP), Name: wide("Credential Vault")}
	user := &userInfo{Version: 1, IDLen: uint32(len(uid)), ID: &uid[0], Name: name, DisplayName: name}
	params := []coseParam{{Version: 1, Type: publicKey, Alg: -7}, {Version: 1, Type: publicKey, Alg: -257}}
	algs := &coseParams{Count: uint32(len(params)), Params: &params[0]}
	verify := required
	if r.Kind == keys.Key {
		verify = preferred // a key without a PIN is allowed, as on a Mac
	}
	cancelID, done := cancellable(ctx)
	defer done()
	opts := &makeOptions{Version: 6, TimeoutMS: timeoutMS, Exclude: list(r.Exclude, &pin), Attachment: attach,
		UserVerification: verify, Attestation: noAttestation, CancellationID: cancelID, EnablePRF: 1}
	if v, _, _ := procVersion.Call(); v >= 8 {
		// EnablePRF alone does not reach Windows Hello: it then makes a
		// passkey without a secret. With a salt it does.
		first := bytes.Clone(r.Salt)
		if len(first) != 32 {
			first = make([]byte, 32)
			_, _ = rand.Read(first)
		}
		pin.Pin(&first[0])
		eval := &salt{FirstLen: 32, First: &first[0]}
		pin.Pin(eval)
		opts.Version, opts.PRFGlobalEval = 8, eval
	}
	cd := data(r.ClientData)
	var att *attestation
	h, _, _ := procMake.Call(d.owner(), uintptr(unsafe.Pointer(rp)), uintptr(unsafe.Pointer(user)), uintptr(unsafe.Pointer(algs)),
		uintptr(unsafe.Pointer(cd)), uintptr(unsafe.Pointer(opts)), uintptr(unsafe.Pointer(&att)))
	runtime.KeepAlive(params)
	if err := hresult("add the key", h); err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return keys.MakeResult{}, err
	}
	if att == nil {
		return keys.MakeResult{}, errNoAuthData
	}
	defer procFreeAtt.Call(uintptr(unsafe.Pointer(att)))
	out := keys.MakeResult{AuthData: bytes.Clone(unsafe.Slice(att.AuthData, att.AuthDataLen))}
	if att.Version >= 7 && att.Secret != nil && att.Secret.First != nil {
		s := unsafe.Slice(att.Secret.First, att.Secret.FirstLen)
		if len(r.Salt) == 32 {
			out.Secret = bytes.Clone(s)
		}
		clear(s)
	}
	if att.Version < 5 || att.PRFEnabled == 0 {
		if r.Kind == keys.Hello && att.CredIDLen > 0 && procDelete.Find() == nil { // of no use, so not left behind
			_, _, _ = procDelete.Call(uintptr(att.CredIDLen), uintptr(unsafe.Pointer(att.CredID)))
		}
		return keys.MakeResult{}, keys.ErrNoSecret
	}
	return out, nil
}

// Get implements keys.Desk.
func (d *Desk) Get(ctx context.Context, r keys.GetRequest) (keys.GetResult, error) {
	attach, err := d.check(ctx, r.Kind, r.ClientData)
	if err != nil {
		return keys.GetResult{}, err
	}
	if len(r.ID) == 0 || r.Salt != nil && len(r.Salt) != 32 {
		return keys.GetResult{}, errWrongRequest
	}
	var pin runtime.Pinner
	defer pin.Unpin()
	verify := discouraged
	if r.UV {
		verify = required
	}
	cancelID, done := cancellable(ctx)
	defer done()
	opts := &getOptions{Version: 6, TimeoutMS: timeoutMS, Allow: list([][]byte{r.ID}, &pin), Attachment: attach,
		UserVerification: verify, CancellationID: cancelID}
	if r.Salt != nil {
		opts.Salts = &saltValues{Global: &salt{FirstLen: 32, First: &r.Salt[0]}}
	}
	cd := data(r.ClientData)
	var as *assertion
	h, _, _ := procGet.Call(d.owner(), uintptr(unsafe.Pointer(wide(r.RP))), uintptr(unsafe.Pointer(cd)),
		uintptr(unsafe.Pointer(opts)), uintptr(unsafe.Pointer(&as)))
	if err := hresult("approve", h); err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return keys.GetResult{}, err
	}
	if as == nil {
		return keys.GetResult{}, errNoAuthData
	}
	defer procFreeAssert.Call(uintptr(unsafe.Pointer(as)))
	out := keys.GetResult{AuthData: bytes.Clone(unsafe.Slice(as.AuthData, as.AuthDataLen)), Sig: bytes.Clone(unsafe.Slice(as.Sig, as.SigLen))}
	if r.Salt != nil {
		if as.Version < 3 || as.Secret == nil || as.Secret.First == nil {
			return keys.GetResult{}, keys.ErrNoSecret
		}
		s := unsafe.Slice(as.Secret.First, as.Secret.FirstLen)
		out.Secret = bytes.Clone(s)
		clear(s)
	}
	return out, nil
}
