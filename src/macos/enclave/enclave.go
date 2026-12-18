// Package enclave talks to cv-enclave, the small Swift helper that holds the
// only native code: Secure Enclave key creation and Touch ID-gated ECDH.
package enclave

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

// Key is a Secure Enclave key as stored on disk: an opaque handle that only
// this Mac's Secure Enclave can use, plus its public key (X9.63, 65 bytes).
type Key struct {
	Handle    []byte
	PublicKey []byte
}

// ErrDenied means Touch ID was cancelled or failed.
var ErrDenied = errors.New("Touch ID was not approved")

// ErrInvalidated means the key can never be used again: the Mac's Touch ID
// fingerprints changed after the key was made. The vault must be destroyed.
var ErrInvalidated = errors.New("this vault's key is permanently invalidated because Touch ID fingerprints changed; destroy it with cv destroy and create a new one")

// helperPath finds cv-enclave next to the running executable, unless
// CV_ENCLAVE overrides it (used by tests).
func helperPath() (string, error) {
	if p := os.Getenv("CV_ENCLAVE"); p != "" {
		return p, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	exe, _ = filepath.EvalSymlinks(exe)
	return filepath.Join(filepath.Dir(exe), "cv-enclave"), nil
}

func run(cmd string, in any) (map[string]string, int, error) {
	p, err := helperPath()
	if err != nil {
		return nil, 0, err
	}
	c := exec.Command(p, cmd)
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return nil, 0, err
		}
		c.Stdin = bytes.NewReader(b)
	}
	var out bytes.Buffer
	c.Stdout = &out
	c.Stderr = os.Stderr
	runErr := c.Run()
	code := 0
	if ee, ok := runErr.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if runErr != nil {
		return nil, 0, fmt.Errorf("cv-enclave: %w", runErr)
	}
	res := map[string]string{}
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		return nil, code, fmt.Errorf("cv-enclave: bad output")
	}
	if e, ok := res["error"]; ok {
		return nil, code, fmt.Errorf("cv-enclave: %s", e)
	}
	return res, code, nil
}

// Create makes a new Touch ID-only Secure Enclave key. No prompt is shown.
func Create() (*Key, error) {
	res, _, err := run("create", nil)
	if err != nil {
		return nil, err
	}
	h, err1 := base64.StdEncoding.DecodeString(res["handle"])
	pk, err2 := base64.StdEncoding.DecodeString(res["publicKey"])
	if err1 != nil || err2 != nil || len(pk) != 65 {
		return nil, errors.New("cv-enclave: bad key output")
	}
	return &Key{Handle: h, PublicKey: pk}, nil
}

// Agree shows a Touch ID prompt with reason, then returns the ECDH shared
// secret between the enclave key and peer (an X9.63 P-256 public key).
func Agree(k *Key, peer []byte, reason string) ([]byte, error) {
	res, code, err := run("agree", map[string]string{
		"handle":        base64.StdEncoding.EncodeToString(k.Handle),
		"peerPublicKey": base64.StdEncoding.EncodeToString(peer),
		"reason":        reason,
	})
	switch code {
	case 3:
		return nil, fmt.Errorf("%w (%v)", ErrDenied, err)
	case 4:
		return nil, ErrInvalidated
	}
	if err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(res["sharedSecret"])
}
