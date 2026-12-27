//go:build darwin && cgo

package sealer

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// The key file is a plain file of the user. When another program rewrites
// its public key, wrap must not seal to the new one: whoever holds the
// matching private key would open the blob with no enclave and no prompt.
func TestWrapRefusesAKeyFileThatNamesAnotherPublicKey(t *testing.T) {
	root := t.TempDir()
	t.Setenv("CV_HOME", root)
	id := "aabbccddeeff00112233445566778899"
	real, err := ecdh.P256().GenerateKey(rand.Reader) // stands in for the enclave key
	if err != nil {
		t.Fatal(err)
	}
	recorded := real.PublicKey().Bytes()
	if err := writeKeyFile(id, "credential-vault", PolicyTouchID, []byte("enclave-handle"), recorded); err != nil {
		t.Fatal(err)
	}
	secret := []byte("0123456789abcdef0123456789abcdef")
	if _, code, detail := (realNative{}).wrap(id, "credential-vault", recorded, secret); code != codeOK {
		t.Fatalf("wrap to the recorded key: %d %s", code, detail)
	}
	if pub, code, _ := (realNative{}).public(id, "credential-vault"); code != codeOK || string(pub) != string(recorded) {
		t.Fatalf("public: %d", code)
	}

	// Another program swaps only publicKey in the file.
	other, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "sealer", id)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var rec map[string]any
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatal(err)
	}
	rec["publicKey"] = other.PublicKey().Bytes() // marshals as base64
	out, _ := json.Marshal(rec)
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}

	blob, code, _ := (realNative{}).wrap(id, "credential-vault", recorded, secret)
	if code != codeKeyMismatch || blob != nil {
		t.Fatalf("wrap with a swapped key file: code %d, blob %d bytes", code, len(blob))
	}
	// With nothing recorded there is nothing to seal to, whatever the file says.
	if blob, code, _ := (realNative{}).wrap(id, "credential-vault", nil, secret); code != codeNoPublicKey || blob != nil {
		t.Fatalf("wrap without a recorded key: code %d", code)
	}
}
