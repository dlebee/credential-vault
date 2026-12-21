package sealer

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"testing"
)

// legacyReadKeyFile is readKeyFile exactly as it was on origin/main before
// key policies (apps/macos/native/sealer/store.go at 1b28ff6), minus
// nothing: it ignores every JSON field it does not know. It stands for a
// build the person may downgrade to.
func legacyReadKeyFile(id, label string) (handle, pub []byte, err error) {
	path, err := keyPath(id)
	if err != nil {
		return nil, nil, errUnknownFile
	}
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil, errUnknownFile
		}
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, nil, errUnknownFile
	}
	body, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil, errUnknownFile
		}
		return nil, nil, err
	}
	var rec struct {
		Label     string `json:"label"`
		Handle    string `json:"handle"`
		PublicKey string `json:"publicKey"`
	}
	if err := json.Unmarshal(body, &rec); err != nil {
		return nil, nil, errUnknownFile
	}
	if rec.Label != label {
		return nil, nil, errUnknownFile
	}
	handle, err = base64.StdEncoding.DecodeString(rec.Handle)
	if err != nil || len(handle) == 0 {
		return nil, nil, errUnknownFile
	}
	pub, err = base64.StdEncoding.DecodeString(rec.PublicKey)
	if err != nil || len(pub) != wrapPubLen {
		return nil, nil, errUnknownFile
	}
	return handle, pub, nil
}

func TestOlderBuildStillReadsTouchIDKeys(t *testing.T) {
	t.Setenv("CV_HOME", t.TempDir())
	pub := bytes.Repeat([]byte{7}, wrapPubLen)
	if err := writeKeyFile("cc01", "prod", PolicyTouchID, []byte("touch-handle"), pub); err != nil {
		t.Fatal(err)
	}
	h, p, err := legacyReadKeyFile("cc01", "prod")
	if err != nil || string(h) != "touch-handle" || !bytes.Equal(p, pub) {
		t.Fatalf("older build lost a Touch ID key: %q %v", h, err)
	}
	// And this build reads it as Touch ID.
	_, _, pol, err := readKeyRecord("cc01", "prod")
	if err != nil || pol != PolicyTouchID {
		t.Fatalf("%q %v", pol, err)
	}
}

func TestOlderBuildCannotReadAPasswordKeyAsTouchID(t *testing.T) {
	t.Setenv("CV_HOME", t.TempDir())
	pub := bytes.Repeat([]byte{7}, wrapPubLen)
	if err := writeKeyFile("cc02", "prod", PolicyPassword, []byte("password-handle"), pub); err != nil {
		t.Fatal(err)
	}
	h, _, err := legacyReadKeyFile("cc02", "prod")
	if err == nil || len(h) != 0 {
		t.Fatalf("older build accepted a password key: handle=%q err=%v", h, err)
	}
	if !errors.Is(err, errUnknownFile) {
		t.Fatalf("older build failed in a different way: %v", err)
	}
	// This build reads it back as a password key with the same handle.
	h2, p2, pol, err := readKeyRecord("cc02", "prod")
	if err != nil || pol != PolicyPassword || string(h2) != "password-handle" || !bytes.Equal(p2, pub) {
		t.Fatalf("%q %q %v", h2, pol, err)
	}
	// The file has no "handle" key at all: that is what the older reader trips on.
	path, _ := keyPath("cc02")
	body, _ := os.ReadFile(path)
	var raw map[string]any
	_ = json.Unmarshal(body, &raw)
	if _, has := raw["handle"]; has {
		t.Fatalf("password key file still has a handle field: %s", body)
	}
	if raw["version"] != float64(2) {
		t.Fatalf("version %v", raw["version"])
	}
}

func TestMalformedVersionedFilesAreRefused(t *testing.T) {
	t.Setenv("CV_HOME", t.TempDir())
	pub := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, wrapPubLen))
	h := base64.StdEncoding.EncodeToString([]byte("h"))
	cases := map[string]struct {
		body string
		want error
	}{
		"development format: policy beside the old handle": {`{"label":"prod","handle":"` + h + `","publicKey":"` + pub + `","policy":"password"}`, errUnsupportedPolicy},
		"version 3 from a newer build":                     {`{"label":"prod","version":3,"enclaveHandle":"` + h + `","publicKey":"` + pub + `","policy":"password"}`, errUnsupportedPolicy},
		"version 2 with a handle too":                      {`{"label":"prod","version":2,"handle":"` + h + `","enclaveHandle":"` + h + `","publicKey":"` + pub + `","policy":"password"}`, errUnknownFile},
		"version 2 without a policy":                       {`{"label":"prod","version":2,"enclaveHandle":"` + h + `","publicKey":"` + pub + `"}`, errUnknownFile},
		"version 2 with an empty handle":                   {`{"label":"prod","version":2,"enclaveHandle":"","publicKey":"` + pub + `","policy":"password"}`, errUnknownFile},
	}
	for name, c := range cases {
		path, _ := keyPath("cc03")
		_ = os.Remove(path)
		if err := os.WriteFile(path, []byte(c.body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := readKeyRecord("cc03", "prod"); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
	}
}

// Recovery never reads these files (it wraps the master key with the
// recovery code), and one unusable key file must not take the others with it.
func TestAnUnusablePasswordKeyDoesNotAffectTheTouchIDKey(t *testing.T) {
	t.Setenv("CV_HOME", t.TempDir())
	pub := bytes.Repeat([]byte{7}, wrapPubLen)
	_ = writeKeyFile("cc04", "prod", PolicyTouchID, []byte("touch-handle"), pub)
	_ = writeKeyFile("cc05", "prod", PolicyPassword, []byte("password-handle"), pub)
	path, _ := keyPath("cc05")
	_ = os.WriteFile(path, []byte("{not json"), 0o600)
	if _, _, _, err := readKeyRecord("cc05", "prod"); !errors.Is(err, errUnknownFile) {
		t.Fatalf("corrupt file: %v", err)
	}
	if h, _, _, err := readKeyRecord("cc04", "prod"); err != nil || string(h) != "touch-handle" {
		t.Fatalf("Touch ID key damaged: %q %v", h, err)
	}
}
