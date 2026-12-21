package sealer

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode"
)

// keyFile is the on-disk record KeyRef.ID names. Handle is the CryptoKit
// dataRepresentation; only this Mac's Secure Enclave can use it.
type keyFile struct {
	Label     string `json:"label"`
	Handle    string `json:"handle,omitempty"`
	PublicKey string `json:"publicKey"`

	// Version 2 files are written for every key that is not a Touch ID key.
	// They carry the enclave blob as EnclaveHandle and leave Handle out, so
	// a build that predates policies reads an empty Handle and refuses the
	// file ("unknown key") instead of treating a password key as a Touch ID
	// key and hiding the password button. Touch ID keys keep the original
	// shape, so older builds still read them.
	Version       int    `json:"version,omitempty"`
	EnclaveHandle string `json:"enclaveHandle,omitempty"`
	Policy        string `json:"policy,omitempty"`
}

// keyFileVersion is the newest file version this build reads.
const keyFileVersion = 2

func appRoot() (string, error) {
	if h := os.Getenv("CV_HOME"); h != "" {
		if !filepath.IsAbs(h) {
			return "", errors.New("sealer: CV_HOME must be an absolute path")
		}
		return h, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("sealer: home: %w", err)
	}
	return filepath.Join(home, ".cv"), nil
}

func sealerDir() (string, error) {
	root, err := appRoot()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(root, "sealer")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("sealer: mkdir: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return "", fmt.Errorf("sealer: chmod: %w", err)
	}
	return dir, nil
}

func keyPath(id string) (string, error) {
	if err := checkID(id); err != nil {
		return "", err
	}
	dir, err := sealerDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, id), nil
}

func checkID(id string) error {
	if id == "" || len(id) > 64 {
		return errUnknownFile
	}
	for _, r := range id {
		if r > unicode.MaxASCII || !strings.ContainsRune("0123456789abcdef", r) {
			return errUnknownFile
		}
	}
	if _, err := hex.DecodeString(id); err != nil || len(id)%2 != 0 {
		return errUnknownFile
	}
	return nil
}

var errUnknownFile = errors.New("unknown key")

// errUnsupportedPolicy means the key file names a policy this build does
// not know (a newer build wrote it). The key cannot be used here, but it can
// still be deleted.
var errUnsupportedPolicy = errors.New("sealer: key policy is not supported by this version")

func writeKeyFile(id, label string, policy Policy, handle, pub []byte) error {
	path, err := keyPath(id)
	if err != nil {
		return err
	}
	rec := keyFile{
		Label:     label,
		PublicKey: base64.StdEncoding.EncodeToString(pub),
	}
	if policy == "" || policy == PolicyTouchID {
		rec.Handle = base64.StdEncoding.EncodeToString(handle)
	} else {
		rec.Version = keyFileVersion
		rec.EnclaveHandle = base64.StdEncoding.EncodeToString(handle)
		rec.Policy = string(policy)
	}
	body, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("sealer: encode key: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("sealer: write key: %w", err)
	}
	_, werr := f.Write(body)
	cerr := f.Close()
	if werr != nil {
		_ = os.Remove(path)
		return fmt.Errorf("sealer: write key: %w", werr)
	}
	if cerr != nil {
		_ = os.Remove(path)
		return fmt.Errorf("sealer: write key: %w", cerr)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("sealer: chmod key: %w", err)
	}
	return nil
}

func readKeyFile(id, label string) (handle, pub []byte, err error) {
	handle, pub, _, err = readKeyRecord(id, label)
	return handle, pub, err
}

// readKeyRecord is readKeyFile plus the key's policy.
func readKeyRecord(id, label string) (handle, pub []byte, policy Policy, err error) {
	path, err := keyPath(id)
	if err != nil {
		return nil, nil, "", errUnknownFile
	}
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil, "", errUnknownFile
		}
		return nil, nil, "", err
	}
	if !info.Mode().IsRegular() {
		return nil, nil, "", errUnknownFile
	}
	body, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil, "", errUnknownFile
		}
		return nil, nil, "", err
	}
	var rec keyFile
	if err := json.Unmarshal(body, &rec); err != nil {
		return nil, nil, "", errUnknownFile
	}
	if rec.Label != label {
		return nil, nil, "", errUnknownFile
	}
	switch {
	case rec.Version > keyFileVersion:
		return nil, nil, "", fmt.Errorf("%w: file version %d", errUnsupportedPolicy, rec.Version)
	case rec.Version == 0 && (rec.Policy != "" || rec.EnclaveHandle != ""):
		// Only a development build wrote a policy beside the old handle.
		return nil, nil, "", fmt.Errorf("%w: %q without a file version", errUnsupportedPolicy, rec.Policy)
	case rec.Version == 2 && (rec.Handle != "" || rec.Policy == ""):
		return nil, nil, "", errUnknownFile
	}
	encoded := rec.Handle
	if rec.Version == 2 {
		encoded = rec.EnclaveHandle
	}
	handle, err = base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(handle) == 0 {
		return nil, nil, "", errUnknownFile
	}
	pub, err = base64.StdEncoding.DecodeString(rec.PublicKey)
	if err != nil || len(pub) != wrapPubLen {
		wipe(handle)
		return nil, nil, "", errUnknownFile
	}
	policy = Policy(rec.Policy)
	if policy == "" {
		policy = PolicyTouchID
	}
	if !policy.valid() {
		wipe(handle)
		return nil, nil, "", fmt.Errorf("%w: %q", errUnsupportedPolicy, rec.Policy)
	}
	return handle, pub, policy, nil
}

func removeKeyFile(id, label string) error {
	if _, _, err := readKeyFile(id, label); err != nil && !errors.Is(err, errUnsupportedPolicy) {
		return err
	}
	path, err := keyPath(id)
	if err != nil {
		return errUnknownFile
	}
	if err := os.Remove(path); err != nil {
		if os.IsNotExist(err) {
			return errUnknownFile
		}
		return err
	}
	return nil
}
