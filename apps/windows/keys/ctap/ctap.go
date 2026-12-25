//go:build fakes || testbuild

// Package ctap is a keys.Desk over a software security key behind a socket:
// github.com/dlebee/fido2-simulator. TEST BUILDS ONLY (tags fakes and testbuild). Real keys
// go through Windows' own webauthn.dll, which no socket can reach.
//
// The same key can stand in for Windows Hello, so the whole process can be
// tested with nobody at the PC.
package ctap

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"sort"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/dlebee/credential-vault/apps/windows/keys"
)

// Desk is every key plugged into the simulator's folder (its -dir), or one
// socket. Hello is the key that plays Windows Hello, with its PIN; empty means
// Hello is not set up.
type Desk struct {
	Dir      string
	Socket   string
	Hello    string
	HelloPIN string
}

var _ keys.Desk = (*Desk)(nil)

func (d *Desk) sockets(kind string) []string {
	if kind == keys.Hello {
		if d.Hello == "" {
			return nil
		}
		return []string{d.Hello}
	}
	if d.Socket != "" {
		return []string{d.Socket}
	}
	all, _ := filepath.Glob(filepath.Join(d.Dir, "*.sock"))
	sort.Strings(all)
	return all
}

func (d *Desk) pin(kind, pin string) string {
	if kind == keys.Hello {
		return d.HelloPIN
	}
	return pin
}

// each opens the plugged-in keys one after another until f says it is done.
func (d *Desk) each(ctx context.Context, kind string, f func(*conn) (bool, error)) error {
	seen := false
	for _, s := range d.sockets(kind) {
		c, err := open(ctx, s)
		if err != nil {
			continue // unplugged
		}
		seen = true
		done, err := f(c)
		c.close()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		if done {
			return nil
		}
	}
	if !seen {
		return keys.ErrNone
	}
	return keys.ErrOther
}

// Ready implements keys.Desk.
func (d *Desk) Ready(ctx context.Context, kind, rp string, without [][]byte) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	return d.each(ctx, kind, func(c *conn) (bool, error) {
		has, err := c.hasAny(rp, without)
		return !has, err
	})
}

// Make implements keys.Desk.
func (d *Desk) Make(ctx context.Context, r keys.MakeRequest) (keys.MakeResult, error) {
	var out keys.MakeResult
	err := d.each(ctx, r.Kind, func(c *conn) (bool, error) {
		if has, err := c.hasAny(r.RP, r.Exclude); has || err != nil {
			return false, err
		}
		hash := sha256.Sum256(r.ClientData)
		req := map[int]any{
			1: hash[:],
			2: map[string]any{"id": r.RP, "name": r.User},
			3: map[string]any{"id": random(16), "name": r.User},
			4: []any{map[string]any{"alg": -7, "type": "public-key"}},
			6: map[string]any{"hmac-secret": true},
		}
		if err := c.authorise(d.pin(r.Kind, r.PIN), r.RP, hash[:], req, 8, 9); err != nil {
			return false, err
		}
		var resp struct {
			AuthData []byte `cbor:"2,keyasint"`
		}
		if err := c.call(1, req, &resp); err != nil {
			return false, err
		}
		if len(resp.AuthData) < 37 || resp.AuthData[32]&0x80 == 0 {
			return false, keys.ErrNoSecret
		}
		out.AuthData = resp.AuthData
		return true, nil
	})
	if errors.Is(err, keys.ErrOther) {
		err = keys.ErrExcluded
	}
	return out, err
}

// Get implements keys.Desk.
func (d *Desk) Get(ctx context.Context, r keys.GetRequest) (keys.GetResult, error) {
	var out keys.GetResult
	err := d.each(ctx, r.Kind, func(c *conn) (bool, error) {
		if has, err := c.hasAny(r.RP, [][]byte{r.ID}); !has || err != nil {
			return false, err
		}
		hash := sha256.Sum256(r.ClientData)
		req := map[int]any{
			1: r.RP, 2: hash[:],
			3: []any{map[string]any{"id": r.ID, "type": "public-key"}},
		}
		var sh *shared
		if r.Salt != nil {
			var err error
			if sh, err = c.agree(); err != nil {
				return false, err
			}
			enc := sh.encrypt(r.Salt)
			req[4] = map[string]any{"hmac-secret": map[int]any{1: sh.pub, 2: enc, 3: mac(sh.hmacKey, enc), 4: 2}}
		}
		if r.UV {
			if err := c.authorise(d.pin(r.Kind, r.PIN), r.RP, hash[:], req, 6, 7); err != nil {
				return false, err
			}
		}
		var resp struct {
			AuthData []byte `cbor:"2,keyasint"`
			Sig      []byte `cbor:"3,keyasint"`
		}
		if err := c.call(2, req, &resp); err != nil {
			return false, err
		}
		out = keys.GetResult{AuthData: resp.AuthData, Sig: resp.Sig}
		if sh != nil {
			var ext struct {
				Secret []byte `cbor:"hmac-secret"`
			}
			if len(resp.AuthData) < 38 || cbor.Unmarshal(resp.AuthData[37:], &ext) != nil {
				return false, keys.ErrNoSecret
			}
			s, err := sh.decrypt(ext.Secret)
			if err != nil {
				return false, err
			}
			out.Secret = s
		}
		return true, nil
	})
	return out, err
}

func random(n int) []byte { b := make([]byte, n); _, _ = rand.Read(b); return b }

func mac(key, msg []byte) []byte { m := hmac.New(sha256.New, key); m.Write(msg); return m.Sum(nil) }

// conn is one CTAPHID channel.
type conn struct {
	c    net.Conn
	cid  [4]byte
	stop func() bool
}

func open(ctx context.Context, sock string) (*conn, error) {
	nc, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", sock)
	if err != nil {
		return nil, err
	}
	c := &conn{c: nc, cid: [4]byte{0xff, 0xff, 0xff, 0xff}}
	c.stop = context.AfterFunc(ctx, func() { nc.Close() }) // pulling the plug cancels a waiting key
	nonce := random(8)
	out, err := c.hid(0x06, nonce)
	if err != nil || len(out) < 12 || !bytes.Equal(out[:8], nonce) {
		c.close()
		return nil, errors.New("ctap: no answer to INIT")
	}
	copy(c.cid[:], out[8:12])
	return c, nil
}

func (c *conn) close() { c.stop(); c.c.Close() }

// hid sends one message in 64-byte reports and reads the answer.
func (c *conn) hid(cmd byte, msg []byte) ([]byte, error) {
	r := append(append(make([]byte, 0, 64), c.cid[:]...), cmd|0x80, byte(len(msg)>>8), byte(len(msg)))
	n := min(len(msg), 57)
	r = append(r, msg[:n]...)
	msg = msg[n:]
	for seq := byte(0); ; seq++ {
		if _, err := c.c.Write(append(r, make([]byte, 64-len(r))...)); err != nil {
			return nil, err
		}
		if len(msg) == 0 {
			break
		}
		n = min(len(msg), 59)
		r = append(append(append(make([]byte, 0, 64), c.cid[:]...), seq), msg[:n]...)
		msg = msg[n:]
	}
	var in [64]byte
	for {
		if _, err := io.ReadFull(c.c, in[:]); err != nil {
			return nil, err
		}
		if !bytes.Equal(in[:4], c.cid[:]) || in[4] == 0xbb { // keep-alive: waiting for a touch
			continue
		}
		if in[4] == 0xbf {
			return nil, fmt.Errorf("ctap: HID error 0x%02x", in[7])
		}
		if in[4] != cmd|0x80 {
			return nil, fmt.Errorf("ctap: unexpected answer 0x%02x", in[4])
		}
		break
	}
	want := int(binary.BigEndian.Uint16(in[5:]))
	out := append([]byte(nil), in[7:]...)
	for len(out) < want {
		if _, err := io.ReadFull(c.c, in[:]); err != nil {
			return nil, err
		}
		out = append(out, in[5:]...)
	}
	return out[:want], nil
}

var canonical, _ = cbor.CTAP2EncOptions().EncMode()

type status byte

func (s status) Error() string { return fmt.Sprintf("ctap: the key answered 0x%02x", byte(s)) }

func (c *conn) call(cmd byte, req, resp any) error {
	msg := []byte{cmd}
	if req != nil {
		b, err := canonical.Marshal(req)
		if err != nil {
			return err
		}
		msg = append(msg, b...)
	}
	out, err := c.hid(0x10, msg)
	if err != nil {
		return err
	}
	if len(out) == 0 {
		return errors.New("ctap: empty answer")
	}
	switch out[0] {
	case 0:
		if resp == nil {
			return nil
		}
		return cbor.Unmarshal(out[1:], resp)
	case 0x27:
		return keys.ErrCancelled
	case 0x2e:
		return keys.ErrOther
	case 0x2f, 0x3a:
		return keys.ErrTimeout
	case 0x32:
		return keys.ErrBlocked
	}
	return status(out[0])
}

// hasAny asks, without a touch, whether the key has one of the credentials.
func (c *conn) hasAny(rp string, ids [][]byte) (bool, error) {
	for _, id := range ids {
		err := c.call(2, map[int]any{
			1: rp, 2: make([]byte, 32),
			3: []any{map[string]any{"id": id, "type": "public-key"}},
			5: map[string]bool{"up": false},
		}, nil)
		if err == nil {
			return true, nil
		}
		if !errors.Is(err, keys.ErrOther) {
			return false, err
		}
	}
	return false, nil
}

// authorise adds proof of the PIN to req, when the key has a PIN.
func (c *conn) authorise(pin, rp string, hash []byte, req map[int]any, param, proto int) error {
	var info struct {
		Options map[string]bool `cbor:"4,keyasint"`
	}
	if err := c.call(4, nil, &info); err != nil {
		return err
	}
	if !info.Options["clientPin"] {
		return nil
	}
	var tries struct {
		N int `cbor:"3,keyasint"`
	}
	if err := c.call(6, map[int]any{1: 2, 2: 1}, &tries); err != nil {
		return err
	}
	if pin == "" {
		return keys.ErrPIN{Retries: tries.N}
	}
	sh, err := c.agree()
	if err != nil {
		return err
	}
	h := sha256.Sum256([]byte(pin))
	var tok struct {
		Enc []byte `cbor:"2,keyasint"`
	}
	err = c.call(6, map[int]any{1: 2, 2: 9, 3: sh.pub, 6: sh.encrypt(h[:16]), 9: 3, 10: rp}, &tok)
	if err == status(0x31) {
		return keys.ErrPIN{Retries: tries.N - 1, Wrong: true}
	}
	if err != nil {
		return err
	}
	token, err := sh.decrypt(tok.Enc)
	if err != nil {
		return err
	}
	req[param], req[proto] = mac(token, hash), 2
	return nil
}

// shared is one PIN protocol 2 agreement with the key.
type shared struct {
	hmacKey, aesKey []byte
	pub             map[int]any
}

func (c *conn) agree() (*shared, error) {
	var resp struct {
		Key struct {
			X []byte `cbor:"-2,keyasint"`
			Y []byte `cbor:"-3,keyasint"`
		} `cbor:"1,keyasint"`
	}
	if err := c.call(6, map[int]any{1: 2, 2: 2}, &resp); err != nil {
		return nil, err
	}
	theirs, err := ecdh.P256().NewPublicKey(append(append([]byte{4}, resp.Key.X...), resp.Key.Y...))
	if err != nil {
		return nil, err
	}
	mine, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	z, err := mine.ECDH(theirs)
	if err != nil {
		return nil, err
	}
	p := mine.PublicKey().Bytes()
	s := &shared{pub: map[int]any{1: 2, 3: -25, -1: 1, -2: p[1:33], -3: p[33:]}}
	s.hmacKey, _ = hkdf.Key(sha256.New, z, make([]byte, 32), "CTAP2 HMAC key", 32)
	s.aesKey, _ = hkdf.Key(sha256.New, z, make([]byte, 32), "CTAP2 AES key", 32)
	return s, nil
}

func (s *shared) encrypt(p []byte) []byte {
	iv := random(16)
	b, _ := aes.NewCipher(s.aesKey)
	out := make([]byte, len(p))
	cipher.NewCBCEncrypter(b, iv).CryptBlocks(out, p)
	return append(iv, out...)
}

func (s *shared) decrypt(c []byte) ([]byte, error) {
	if len(c) < 32 || len(c)%16 != 0 {
		return nil, errors.New("ctap: bad ciphertext")
	}
	b, _ := aes.NewCipher(s.aesKey)
	out := make([]byte, len(c)-16)
	cipher.NewCBCDecrypter(b, c[:16]).CryptBlocks(out, c[16:])
	return out, nil
}
