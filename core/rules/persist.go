package rules

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/spec/manifest"
)

func (s *Store) path(vault string) (string, error) {
	if err := checkVault(vault); err != nil {
		return "", err
	}
	name := vault + ".json"
	if filepath.Base(name) != name {
		return "", fmt.Errorf("vault name %q is invalid", vault)
	}
	return filepath.Join(s.dir, name), nil
}

func (s *Store) load(vault string) (*fileState, error) {
	path, err := s.path(vault)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &fileState{
			Version: stateVersion,
			Vault:   vault,
			Plugins: map[string]*pluginState{},
			Rules:   []storedRule{},
		}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("rules: load %s: %w", vault, err)
	}
	st, err := unmarshalState(raw)
	if err != nil {
		return nil, fmt.Errorf("rules: load %s: %w", vault, err)
	}
	if st.Vault != vault {
		return nil, fmt.Errorf("rules: load %s: file says vault %s", vault, st.Vault)
	}
	st.normalize()
	if err := st.validate(); err != nil {
		return nil, fmt.Errorf("rules: load %s: %w", vault, err)
	}
	return st, nil
}

// commit writes st and appends an audit entry. If the audit append fails,
// the previous file bytes are restored. before is nil when the vault has
// no file yet; restore then removes the file just written.
func (s *Store) commit(vault string, st *fileState, e audit.Entry) error {
	path, err := s.path(vault)
	if err != nil {
		return err
	}
	before, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		before = nil
	} else if err != nil {
		return fmt.Errorf("rules: save %s: %w", vault, err)
	}
	st.Version = stateVersion
	st.Vault = vault
	st.normalize()
	if err := st.validate(); err != nil {
		return fmt.Errorf("rules: save %s: %w", vault, err)
	}
	if err := writeAtomic(path, st); err != nil {
		return fmt.Errorf("rules: save %s: %w", vault, err)
	}
	if err := s.append(vault, e); err != nil {
		if rerr := restore(path, before); rerr != nil {
			return fmt.Errorf("rules: audit: %w; restore: %v", err, rerr)
		}
		return fmt.Errorf("rules: audit: %w", err)
	}
	return nil
}

func (s *Store) append(vault string, e audit.Entry) error {
	if s.logs == nil {
		return errors.New("nil audit log")
	}
	lg, err := s.logs(vault)
	if err != nil {
		return err
	}
	if lg == nil {
		return errors.New("nil audit log")
	}
	if e.Vault == "" {
		e.Vault = vault
	}
	if _, err := lg.Append(e); err != nil {
		return err
	}
	return nil
}

func restore(path string, before []byte) error {
	if before == nil {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return syncDir(filepath.Dir(path))
	}
	return writeBytes(path, before)
}

func writeAtomic(path string, st *fileState) error {
	raw, err := marshalState(st)
	if err != nil {
		return err
	}
	return writeBytes(path, raw)
}

func writeBytes(path string, raw []byte) error {
	dir := filepath.Dir(path)
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(raw); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	cleanup = false
	if err := os.Chmod(path, 0o600); err != nil {
		return err
	}
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil && !ignorableDirSync(syncErr) {
		return syncErr
	}
	return closeErr
}

func ignorableDirSync(err error) bool {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return false
	}
	return errno == syscall.EINVAL || errno == syscall.EPERM
}

func marshalState(st *fileState) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(st); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func unmarshalState(raw []byte) (*fileState, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var st fileState
	if err := dec.Decode(&st); err != nil {
		return nil, err
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errors.New("trailing data")
	}
	return &st, nil
}

func cloneManifest(m *manifest.Manifest) (*manifest.Manifest, error) {
	if m == nil {
		return nil, errors.New("nil manifest")
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	var out manifest.Manifest
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	if err := out.Validate(); err != nil {
		return nil, err
	}
	return &out, nil
}

func (st *fileState) clone() (*fileState, error) {
	st.normalize()
	raw, err := marshalState(st)
	if err != nil {
		return nil, err
	}
	cp, err := unmarshalState(raw)
	if err != nil {
		return nil, err
	}
	cp.normalize()
	return cp, nil
}
