package keys

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"

	"github.com/fxamacker/cbor/v2"
)

const (
	flagUP = 0x01 // somebody was there
	flagUV = 0x04 // and was checked: PIN, face or finger
	flagAT = 0x40 // a new credential is inside
)

// clientData is a fresh challenge as the JSON the key signs.
func clientData(kind, rp string) []byte {
	n := make([]byte, 32)
	if _, err := rand.Read(n); err != nil {
		panic(err)
	}
	return fmt.Appendf(nil, `{"type":%q,"challenge":%q,"origin":"https://%s"}`, kind, base64.RawURLEncoding.EncodeToString(n), rp)
}

func checkFlags(ad []byte, rp string, uv bool) error {
	want := sha256.Sum256([]byte(rp))
	switch {
	case len(ad) < 37:
		return errors.New("keys: the answer is too short")
	case !bytes.Equal(ad[:32], want[:]):
		return errors.New("keys: the answer is for another app")
	case ad[32]&flagUP == 0:
		return errors.New("keys: nobody was there")
	case uv && ad[32]&flagUV == 0:
		return errors.New("keys: no face, finger or PIN was checked")
	}
	return nil
}

// made reads a new credential out of its authenticator data.
func made(ad []byte, rp string) (id, pub []byte, uv bool, err error) {
	if err := checkFlags(ad, rp, false); err != nil {
		return nil, nil, false, err
	}
	if ad[32]&flagAT == 0 || len(ad) < 55 {
		return nil, nil, false, errors.New("keys: no new credential in the answer")
	}
	n := int(binary.BigEndian.Uint16(ad[53:]))
	if n == 0 || n > 1023 || len(ad) < 55+n {
		return nil, nil, false, errors.New("keys: bad credential id")
	}
	var raw cbor.RawMessage
	if _, err := cbor.UnmarshalFirst(ad[55+n:], &raw); err != nil {
		return nil, nil, false, errors.New("keys: unreadable public key")
	}
	if _, err := publicKey(raw); err != nil {
		return nil, nil, false, err
	}
	return bytes.Clone(ad[55 : 55+n]), bytes.Clone(raw), ad[32]&flagUV != 0, nil
}

// publicKey reads a COSE key: ES256 (security keys) or RS256 (most Hello).
func publicKey(b []byte) (crypto.PublicKey, error) {
	bad := errors.New("keys: unsupported public key")
	var k struct {
		Kty int             `cbor:"1,keyasint"`
		Alg int             `cbor:"3,keyasint"`
		A   cbor.RawMessage `cbor:"-1,keyasint"`
		B   []byte          `cbor:"-2,keyasint"`
		C   []byte          `cbor:"-3,keyasint"`
	}
	if cbor.Unmarshal(b, &k) != nil {
		return nil, bad
	}
	switch {
	case k.Kty == 2 && k.Alg == -7 && len(k.B) == 32 && len(k.C) == 32:
		var crv int
		if cbor.Unmarshal(k.A, &crv) != nil || crv != 1 {
			return nil, bad
		}
		p, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, k.B...), k.C...))
		if err != nil {
			return nil, bad
		}
		return p, nil
	case k.Kty == 3 && k.Alg == -257 && len(k.B) == 3:
		var n []byte
		if cbor.Unmarshal(k.A, &n) != nil || len(n) < 256 || len(n) > 512 {
			return nil, bad
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(k.B[0])<<16 | int(k.B[1])<<8 | int(k.B[2])}, nil
	}
	return nil, bad
}

// checkSigned accepts an answer only when the stored key signed this
// request's own challenge.
func checkSigned(r GetRequest, out GetResult, pub []byte) error {
	if err := checkFlags(out.AuthData, r.RP, r.UV); err != nil {
		return err
	}
	cd := sha256.Sum256(r.ClientData)
	d := sha256.Sum256(append(bytes.Clone(out.AuthData), cd[:]...))
	k, err := publicKey(pub)
	if err != nil {
		return err
	}
	ok := false
	switch k := k.(type) {
	case *ecdsa.PublicKey:
		ok = ecdsa.VerifyASN1(k, d[:], out.Sig)
	case *rsa.PublicKey:
		ok = rsa.VerifyPKCS1v15(k, crypto.SHA256, d[:], out.Sig) == nil
	}
	if !ok {
		return errors.New("keys: the answer is not signed by this key")
	}
	return nil
}
