package rules

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/dirsync"
	"github.com/dlebee/credential-vault/core/statemac"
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

func stateFile(vault string) string { return "rules/" + vault + ".json" }

// needKey makes sure the state key is in memory before a change is
// written, asking Touch ID with reason when the file needs a MAC and the
// key is not there yet. Call it before taking the store lock.
func (s *Store) needKey(ctx context.Context, vault, reason string) error {
	if s.keys == nil || s.keys.HasKey() {
		return nil
	}
	if !s.keys.Adopted() {
		path, err := s.path(vault)
		if err != nil {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		var peek struct {
			MAC string `json:"mac"`
		}
		if json.Unmarshal(raw, &peek) != nil || peek.MAC == "" {
			return nil
		}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := s.keys.Ensure(ctx, reason); err != nil {
		return fmt.Errorf("rules: %w", err)
	}
	return nil
}

func saveReason(vault string) string {
	return "Save the network rules of vault " + vault
}

// Verify checks the vault's rules file with the state key. A refused file
// is reported and returned; a vault with no file is fine.
func (s *Store) Verify(vault string) error {
	if err := s.ready(); err != nil {
		return err
	}
	h := s.hold()
	defer h.unlock()
	_, err := s.load(vault)
	return err
}

func (s *Store) load(vault string) (*fileState, error) {
	return s.loadAs(vault, true)
}

// loadAs reads the vault's file. With verify, its MAC must check out
// (statemac.ErrNoKey when the key is not in memory yet). Without, the
// file is read for display only.
func (s *Store) loadAs(vault string, verify bool) (*fileState, error) {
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
	if verify && s.keys != nil {
		if err := s.keys.VerifyJSON(vault, stateFile(vault), stateFile(vault), st, &st.MAC); err != nil {
			return nil, fmt.Errorf("rules: load %s: %w", vault, err)
		}
	}
	if st.Vault != vault {
		return nil, fmt.Errorf("rules: load %s: file says vault %s", vault, st.Vault)
	}
	st.normalize()
	if err := st.validate(); err != nil {
		return nil, fmt.Errorf("rules: load %s: %w", vault, err)
	}
	now, err := s.now()
	if err != nil {
		return nil, err
	}
	st.dropExpired(now)
	return st, nil
}

// commit writes st and appends its audit entries, first one for each
// manual rule that ran out since the last write. If an append fails,
// the previous file bytes are restored. before is nil when the vault has
// no file yet; restore then removes the file just written.
func (s *Store) commit(vault string, st *fileState, entries ...audit.Entry) error {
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
	st.MAC = ""
	if s.keys != nil {
		// needKey ran before the lock was taken, so this does not prompt.
		if s.keys.Adopted() && !s.keys.HasKey() {
			return fmt.Errorf("rules: save %s: %w", vault, statemac.ErrNoKey)
		}
		if err := s.keys.SealJSON(context.Background(), stateFile(vault), st, &st.MAC, saveReason(vault)); err != nil {
			return fmt.Errorf("rules: save %s: %w", vault, err)
		}
	}
	if err := writeAtomic(path, st); err != nil {
		return fmt.Errorf("rules: save %s: %w", vault, err)
	}
	var ended []audit.Entry
	for _, host := range st.expired {
		ended = append(ended, audit.Entry{Vault: vault, Kind: EventExpire, Fields: map[string]string{"host": host}})
	}
	for _, e := range append(ended, entries...) {
		if err := s.append(vault, e); err != nil {
			if rerr := restore(path, before); rerr != nil {
				return fmt.Errorf("rules: audit: %w; restore: %v", err, rerr)
			}
			return fmt.Errorf("rules: audit: %w", err)
		}
	}
	st.expired = nil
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
	syncErr := dirsync.Sync(d)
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

// Adopt writes a MAC for every vault's rules file as it is now and
// returns their paths. The state key must be in memory. The engine calls
// it only right after a Touch ID approval that asked to trust the files.
func (s *Store) Adopt() ([]string, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	if s.keys == nil {
		return nil, nil
	}
	if !s.keys.HasKey() {
		return nil, statemac.ErrNoKey
	}
	h := s.hold()
	defer h.unlock()
	ents, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, fmt.Errorf("rules: adopt: %w", err)
	}
	var done []string
	for _, ent := range ents {
		name := ent.Name()
		if !ent.Type().IsRegular() || filepath.Ext(name) != ".json" {
			continue
		}
		vault := strings.TrimSuffix(name, ".json")
		if checkVault(vault) != nil {
			continue
		}
		st, err := s.loadAs(vault, false)
		if err != nil {
			return done, err
		}
		st.MAC = ""
		if err := s.keys.SealJSON(context.Background(), stateFile(vault), st, &st.MAC, saveReason(vault)); err != nil {
			return done, err
		}
		path, err := s.path(vault)
		if err != nil {
			return done, err
		}
		if err := writeAtomic(path, st); err != nil {
			return done, fmt.Errorf("rules: adopt %s: %w", vault, err)
		}
		done = append(done, stateFile(vault))
	}
	return done, nil
}
