//go:build fakes

// Package virt is a software FIDO2 authenticator for tests: CTAPHID framing
// and CTAP 2.0 commands (getInfo, clientPin, makeCredential, getAssertion)
// with the hmac-secret extension and pinUvAuthProtocol 2. It is handed to
// libfido2 through fido_dev_set_io_functions, so the real library does the
// platform side. Lab code: no persistence, one credential store in memory.
package virt

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"sync"

	"github.com/fxamacker/cbor/v2"
)

// libfido2 rejects non-canonical CBOR (ctap_check_cbor), so every reply is
// encoded with CTAP2 canonical rules: sorted keys, definite lengths.
var em, _ = cbor.CTAP2EncOptions().EncMode()

// CTAP status bytes used here.
const (
	ErrOK             = 0x00
	ErrInvalidCmd     = 0x01
	ErrInvalidParam   = 0x02
	ErrMissingParam   = 0x14
	ErrNoCredentials  = 0x2E
	ErrActionTimeout  = 0x2F // no touch
	ErrPinInvalid     = 0x31
	ErrPinBlocked     = 0x32
	ErrPinAuthInvalid = 0x33
	ErrPinNotSet      = 0x35
	ErrPinRequired    = 0x36
	ErrOther          = 0x7F
)

type cred struct {
	id       []byte
	rpHash   [32]byte
	key      *ecdsa.PrivateKey
	randNoUV []byte
	randUV   []byte
}

// Device is one virtual key. Touch decides whether the user touched it.
type Device struct {
	// mu serialises the device: libfido2 may cancel from another thread.
	mu sync.Mutex

	Touch func() bool

	// NoHMAC leaves hmac-secret out of getInfo (a key without the extension).
	// U2FOnly answers INIT without CBOR support (a U2F-only key). Set them
	// before the first use.
	NoHMAC, U2FOnly bool

	// Counters the tests read.
	Touches, Assertions int

	cid      uint32
	aaguid   [16]byte
	kaKey    *ecdh.PrivateKey // authenticator key agreement key
	pinHash  []byte           // LEFT(SHA-256(pin), 16); nil = no PIN
	retries  int
	pinToken []byte
	creds    []*cred
	in       []byte // reassembly of the current message
	inCmd    byte
	inLen    int
	inSeq    byte
	out      [][]byte
}

// New returns a key that counts every touch it grants.
func New(touch func() bool) *Device {
	d := &Device{Touch: touch, retries: 8}
	rand.Read(d.aaguid[:])
	d.kaKey, _ = ecdh.P256().GenerateKey(rand.Reader)
	return d
}

// SetPIN sets the PIN out of band (a test shortcut; the real flow is also covered).
func (d *Device) SetPIN(pin string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.setPIN(pin)
}

func (d *Device) setPIN(pin string) {
	h := sha256.Sum256([]byte(pin))
	d.pinHash = h[:16]
	d.retries = 8
}

func (d *Device) Retries() int { d.mu.Lock(); defer d.mu.Unlock(); return d.retries }

// Snapshot returns the PIN tries left, touches asked and assertions made,
// without waiting: ok is false while the key is mid-operation.
func (d *Device) Snapshot() (retries, touches, assertions int, ok bool) {
	if !d.mu.TryLock() {
		return 0, 0, 0, false
	}
	defer d.mu.Unlock()
	return d.retries, d.Touches, d.Assertions, true
}

// ---- CTAPHID framing ----

// Write takes one 65-byte report (leading report id 0) from libfido2.
func (d *Device) Write(p []byte) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(p) < 65 {
		return -1
	}
	r := p[1:65]
	cid := binary.BigEndian.Uint32(r[0:4])
	if r[4]&0x80 != 0 { // init packet
		d.inCmd = r[4] & 0x7f
		d.inLen = int(binary.BigEndian.Uint16(r[5:7]))
		d.in = append([]byte{}, r[7:min(64, 7+d.inLen)]...)
		d.inSeq = 0
		d.cid = cid
	} else { // continuation
		rest := d.inLen - len(d.in)
		d.in = append(d.in, r[5:min(64, 5+rest)]...)
		d.inSeq++
	}
	if len(d.in) >= d.inLen {
		d.handle(cid, d.inCmd, d.in[:d.inLen])
	}
	return len(p)
}

// Read returns the next queued 64-byte report, or 0 when none (timeout).
func (d *Device) Read(b []byte) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.out) == 0 {
		return 0
	}
	n := copy(b, d.out[0])
	d.out = d.out[1:]
	return n
}

func (d *Device) send(cid uint32, cmd byte, data []byte) {
	pkt := make([]byte, 64)
	binary.BigEndian.PutUint32(pkt[0:4], cid)
	pkt[4] = 0x80 | cmd
	binary.BigEndian.PutUint16(pkt[5:7], uint16(len(data)))
	n := copy(pkt[7:], data)
	d.out = append(d.out, pkt)
	for seq := byte(0); n < len(data); seq++ {
		c := make([]byte, 64)
		binary.BigEndian.PutUint32(c[0:4], cid)
		c[4] = seq
		n += copy(c[5:], data[n:])
		d.out = append(d.out, c)
	}
}

func (d *Device) handle(cid uint32, cmd byte, data []byte) {
	switch cmd {
	case 0x06: // INIT
		if len(data) != 8 {
			return
		}
		newCID := uint32(0xC0DE0001)
		caps := byte(0x0c) // CBOR + NMSG
		if d.U2FOnly {
			caps = 0
		}
		resp := append(append([]byte{}, data...), 0, 0, 0, 0, 2, 1, 0, 0, caps) // proto 2, v1.0.0
		binary.BigEndian.PutUint32(resp[8:12], newCID)
		d.send(cid, 0x06, resp)
	case 0x10: // CBOR
		if len(data) == 0 {
			d.send(cid, 0x10, []byte{ErrInvalidParam})
			return
		}
		status, body := d.ctap(data[0], data[1:])
		d.send(cid, 0x10, append([]byte{status}, body...))
	default:
		d.send(cid, 0x3f, []byte{ErrInvalidCmd}) // CTAPHID_ERROR
	}
}

// ---- CTAP2 ----

type cose struct {
	Kty int    `cbor:"1,keyasint"`
	Alg int    `cbor:"3,keyasint"`
	Crv int    `cbor:"-1,keyasint"`
	X   []byte `cbor:"-2,keyasint"`
	Y   []byte `cbor:"-3,keyasint"`
}

func coseOf(pub []byte, alg int) cose { // pub = 0x04||X||Y
	return cose{Kty: 2, Alg: alg, Crv: 1, X: pub[1:33], Y: pub[33:65]}
}

func (d *Device) ctap(cmd byte, body []byte) (byte, []byte) {
	enc := func(v any) []byte { b, _ := em.Marshal(v); return b }
	switch cmd {
	case 0x04: // getInfo
		return 0, enc(map[int]any{
			1: []string{"FIDO_2_0"},
			2: d.extensions(),
			3: d.aaguid[:],
			4: map[string]bool{"rk": false, "up": true, "plat": false, "clientPin": d.pinHash != nil},
			5: 1200,
			6: []int{2},
		})
	case 0x06:
		return d.clientPin(body)
	case 0x01:
		return d.makeCredential(body)
	case 0x02:
		return d.getAssertion(body)
	}
	return ErrInvalidCmd, nil
}

// pinUvAuthProtocol 2.
type shared struct{ hmacKey, aesKey []byte }

func (d *Device) agree(c cose) (*shared, bool) {
	raw := append([]byte{4}, append(append([]byte{}, c.X...), c.Y...)...)
	pub, err := ecdh.P256().NewPublicKey(raw)
	if err != nil {
		return nil, false
	}
	z, err := d.kaKey.ECDH(pub)
	if err != nil {
		return nil, false
	}
	zero := make([]byte, 32)
	h, _ := hkdf.Key(sha256.New, z, zero, "CTAP2 HMAC key", 32)
	a, _ := hkdf.Key(sha256.New, z, zero, "CTAP2 AES key", 32)
	return &shared{h, a}, true
}

func (s *shared) auth(msg []byte) []byte {
	m := hmac.New(sha256.New, s.hmacKey)
	m.Write(msg)
	return m.Sum(nil)
}
func (s *shared) encrypt(p []byte) []byte {
	iv := make([]byte, 16)
	rand.Read(iv)
	b, _ := aes.NewCipher(s.aesKey)
	out := make([]byte, len(p))
	cipher.NewCBCEncrypter(b, iv).CryptBlocks(out, p)
	return append(iv, out...)
}
func (s *shared) decrypt(c []byte) ([]byte, bool) {
	if len(c) < 32 || (len(c)-16)%16 != 0 {
		return nil, false
	}
	b, _ := aes.NewCipher(s.aesKey)
	out := make([]byte, len(c)-16)
	cipher.NewCBCDecrypter(b, c[:16]).CryptBlocks(out, c[16:])
	return out, true
}

func (d *Device) clientPin(body []byte) (byte, []byte) {
	var req struct {
		Proto  int    `cbor:"1,keyasint"`
		Sub    int    `cbor:"2,keyasint"`
		KA     *cose  `cbor:"3,keyasint"`
		Auth   []byte `cbor:"4,keyasint"`
		NewPin []byte `cbor:"5,keyasint"`
		PinEnc []byte `cbor:"6,keyasint"`
	}
	if cbor.Unmarshal(body, &req) != nil {
		return ErrInvalidParam, nil
	}
	enc := func(v any) []byte { b, _ := em.Marshal(v); return b }
	switch req.Sub {
	case 1: // getPinRetries
		return 0, enc(map[int]int{3: d.retries})
	case 2: // getKeyAgreement
		return 0, enc(map[int]cose{1: coseOf(d.kaKey.PublicKey().Bytes(), -25)})
	case 3: // setPIN
		if d.pinHash != nil || req.KA == nil {
			return ErrInvalidParam, nil
		}
		s, ok := d.agree(*req.KA)
		if !ok || !hmac.Equal(s.auth(req.NewPin), req.Auth) {
			return ErrPinAuthInvalid, nil
		}
		pin, ok := s.decrypt(req.NewPin)
		if !ok || len(pin) != 64 {
			return ErrInvalidParam, nil
		}
		n := 0
		for n < 64 && pin[n] != 0 {
			n++
		}
		h := sha256.Sum256(pin[:n])
		d.pinHash = h[:16]
		return 0, nil
	case 5: // getPinToken
		if d.pinHash == nil {
			return ErrPinNotSet, nil
		}
		if d.retries == 0 {
			return ErrPinBlocked, nil
		}
		if req.KA == nil {
			return ErrMissingParam, nil
		}
		s, ok := d.agree(*req.KA)
		if !ok {
			return ErrInvalidParam, nil
		}
		got, ok := s.decrypt(req.PinEnc)
		d.retries--
		if !ok || subtle.ConstantTimeCompare(got, d.pinHash) != 1 {
			if d.retries == 0 {
				return ErrPinBlocked, nil
			}
			return ErrPinInvalid, nil
		}
		d.retries = 8
		d.pinToken = make([]byte, 32)
		rand.Read(d.pinToken)
		return 0, enc(map[int][]byte{2: s.encrypt(d.pinToken)})
	}
	return ErrInvalidParam, nil
}

func (d *Device) uvOK(param, clientDataHash []byte) (uv bool, status byte) {
	if d.pinHash == nil {
		return false, 0
	}
	if param == nil {
		return false, ErrPinRequired
	}
	m := hmac.New(sha256.New, d.pinToken)
	m.Write(clientDataHash)
	if d.pinToken == nil || !hmac.Equal(m.Sum(nil), param) {
		return false, ErrPinAuthInvalid
	}
	return true, 0
}

func (d *Device) makeCredential(body []byte) (byte, []byte) {
	var req struct {
		Hash []byte `cbor:"1,keyasint"`
		RP   struct {
			ID string `cbor:"id"`
		} `cbor:"2,keyasint"`
		Ext   map[string]any `cbor:"6,keyasint"`
		PAuth []byte         `cbor:"8,keyasint"`
	}
	if cbor.Unmarshal(body, &req) != nil || req.Hash == nil {
		return ErrInvalidParam, nil
	}
	uv, st := d.uvOK(req.PAuth, req.Hash)
	if st != 0 {
		return st, nil
	}
	d.Touches++
	if !d.Touch() {
		return ErrActionTimeout, nil
	}
	c := &cred{id: make([]byte, 48), rpHash: sha256.Sum256([]byte(req.RP.ID)), randNoUV: make([]byte, 32), randUV: make([]byte, 32)}
	rand.Read(c.id)
	rand.Read(c.randNoUV)
	rand.Read(c.randUV)
	c.key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	d.creds = append(d.creds, c)
	pub := elliptic.Marshal(elliptic.P256(), c.key.X, c.key.Y)
	flags := byte(0x01 | 0x40)
	if uv {
		flags |= 0x04
	}
	var ext []byte
	if _, ok := req.Ext["hmac-secret"]; ok {
		flags |= 0x80
		ext, _ = em.Marshal(map[string]bool{"hmac-secret": true})
	}
	ad := append(c.rpHash[:], flags, 0, 0, 0, 0)
	ad = append(ad, d.aaguid[:]...)
	ad = binary.BigEndian.AppendUint16(ad, uint16(len(c.id)))
	ad = append(ad, c.id...)
	k, _ := em.Marshal(coseOf(pub, -7))
	ad = append(append(ad, k...), ext...)
	out, _ := em.Marshal(map[int]any{1: "none", 2: ad, 3: map[string]any{}})
	return 0, out
}

func (d *Device) getAssertion(body []byte) (byte, []byte) {
	var req struct {
		RP    string `cbor:"1,keyasint"`
		Hash  []byte `cbor:"2,keyasint"`
		Allow []struct {
			ID []byte `cbor:"id"`
		} `cbor:"3,keyasint"`
		Ext struct {
			HS *struct {
				KA    cose   `cbor:"1,keyasint"`
				Enc   []byte `cbor:"2,keyasint"`
				Auth  []byte `cbor:"3,keyasint"`
				Proto int    `cbor:"4,keyasint"`
			} `cbor:"hmac-secret"`
		} `cbor:"4,keyasint"`
		Opts  map[string]bool `cbor:"5,keyasint"`
		PAuth []byte          `cbor:"6,keyasint"`
	}
	if cbor.Unmarshal(body, &req) != nil || req.Hash == nil {
		return ErrInvalidParam, nil
	}
	uv, st := d.uvOK(req.PAuth, req.Hash)
	if st != 0 && req.PAuth != nil { // a wrong token is an error; no token just means no UV
		return st, nil
	}
	rpHash := sha256.Sum256([]byte(req.RP))
	var c *cred
	for _, a := range req.Allow {
		for _, x := range d.creds {
			if hmac.Equal(x.id, a.ID) && x.rpHash == rpHash {
				c = x
			}
		}
	}
	if c == nil {
		return ErrNoCredentials, nil
	}
	flags := byte(0x01)
	if up, ok := req.Opts["up"]; ok && !up {
		flags = 0 // a silent check that the credential is here: no touch
	} else {
		d.Touches++
		if !d.Touch() {
			return ErrActionTimeout, nil
		}
	}
	d.Assertions++
	if uv {
		flags |= 0x04
	}
	ad := append(rpHash[:], flags, 0, 0, 0, 1)
	if hs := req.Ext.HS; hs != nil {
		s, ok := d.agree(hs.KA)
		if !ok || len(hs.Enc) != 48 && len(hs.Enc) != 80 {
			return ErrInvalidParam, nil
		}
		if !hmac.Equal(s.auth(hs.Enc), hs.Auth) {
			return ErrPinAuthInvalid, nil
		}
		salts, _ := s.decrypt(hs.Enc)
		cr := c.randNoUV
		if uv {
			cr = c.randUV
		}
		var res []byte
		for i := 0; i < len(salts); i += 32 {
			m := hmac.New(sha256.New, cr)
			m.Write(salts[i : i+32])
			res = append(res, m.Sum(nil)...)
		}
		ext, _ := em.Marshal(map[string][]byte{"hmac-secret": s.encrypt(res)})
		ad[32] |= 0x80
		ad = append(ad, ext...)
	}
	digest := sha256.Sum256(append(append([]byte{}, ad...), req.Hash...))
	sig, _ := ecdsa.SignASN1(rand.Reader, c.key, digest[:])
	out, _ := em.Marshal(map[int]any{1: map[string]any{"id": c.id, "type": "public-key"}, 2: ad, 3: sig})
	return 0, out
}

func (d *Device) extensions() []string {
	if d.NoHMAC {
		return []string{}
	}
	return []string{"hmac-secret"}
}

// Reset erases every credential and the PIN, as a factory reset of a real key
// does: non-resident credential ids stop working.
func (d *Device) Reset() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.creds, d.pinHash, d.pinToken, d.retries = nil, nil, nil, 8
}
