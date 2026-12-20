package resolver

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/dlebee/credential-vault/core/ports/toolsrc"
)

// maxLockBytes is the largest lock file Load will read.
const maxLockBytes int64 = 1 << 20

// Save writes lock as JSON to path. Tools are stored in name order. The
// encoding does not escape &, <, or >. The file is written to a temporary
// sibling and renamed into place, so a crash does not leave a half-written
// lock. The file mode is 0600. Save does not change lock.
func Save(path string, lock Lock) error {
	if path == "" {
		return errors.New("resolver: save: empty path")
	}
	cp, err := canonical(lock)
	if err != nil {
		return fmt.Errorf("resolver: save: %w", err)
	}
	raw, err := marshalLock(cp)
	if err != nil {
		return fmt.Errorf("resolver: save: %w", err)
	}
	return writeFileAtomic(path, raw, ".lock-*")
}

// Load reads a lock written by [Save]. Tools come back sorted by name.
// SHA-256 values are lowercase and have no sha256: prefix. Unknown JSON
// fields, a second JSON value, and a file larger than 1 MiB are refused.
func Load(path string) (Lock, error) {
	if path == "" {
		return Lock{}, errors.New("resolver: load: empty path")
	}
	f, err := os.Open(path)
	if err != nil {
		return Lock{}, fmt.Errorf("resolver: load %s: %w", path, err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return Lock{}, fmt.Errorf("resolver: load %s: %w", path, err)
	}
	if st.IsDir() {
		return Lock{}, fmt.Errorf("resolver: load %s: is a directory", path)
	}
	if st.Size() > maxLockBytes {
		return Lock{}, fmt.Errorf("resolver: load %s: file is larger than %d bytes", path, maxLockBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxLockBytes+1))
	if err != nil {
		return Lock{}, fmt.Errorf("resolver: load %s: %w", path, err)
	}
	if int64(len(data)) > maxLockBytes {
		return Lock{}, fmt.Errorf("resolver: load %s: file is larger than %d bytes", path, maxLockBytes)
	}
	lock, err := Parse(data)
	if err != nil {
		return Lock{}, fmt.Errorf("resolver: load %s: %w", path, err)
	}
	return lock, nil
}

// Parse reads the bytes of a lock written by [Save], with the same checks
// as [Load].
func Parse(data []byte) (Lock, error) {
	if int64(len(data)) > maxLockBytes {
		return Lock{}, fmt.Errorf("resolver: lock is larger than %d bytes", maxLockBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var lock Lock
	if err := dec.Decode(&lock); err != nil {
		return Lock{}, err
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return Lock{}, errors.New("extra data after JSON")
		}
		return Lock{}, err
	}
	return canonical(lock)
}

func canonical(lock Lock) (Lock, error) {
	cp := lock
	cp.Tools = append([]Locked(nil), lock.Tools...)
	if cp.Tools == nil {
		cp.Tools = []Locked{}
	}
	sort.Slice(cp.Tools, func(i, j int) bool {
		return cp.Tools[i].Name < cp.Tools[j].Name
	})
	for i := range cp.Tools {
		sum, err := normalizeSHA256(cp.Tools[i].SHA256)
		if err != nil {
			name := cp.Tools[i].Name
			if name == "" {
				name = fmt.Sprintf("#%d", i)
			}
			return Lock{}, fmt.Errorf("tool %s: %w", name, err)
		}
		cp.Tools[i].SHA256 = sum
		for j := range cp.Tools[i].Files {
			fs, err := normalizeSHA256(cp.Tools[i].Files[j].SHA256)
			if err != nil {
				return Lock{}, fmt.Errorf("tool %s file %s: %w", cp.Tools[i].Name, cp.Tools[i].Files[j].Name, err)
			}
			cp.Tools[i].Files[j].SHA256 = fs
		}
	}
	if err := validateLock(cp); err != nil {
		return Lock{}, err
	}
	return cp, nil
}

func validateLock(lock Lock) error {
	if !validID(lock.Plugin) {
		return fmt.Errorf("bad plugin id %q", lock.Plugin)
	}
	if !validText(lock.Version) {
		return fmt.Errorf("%s: bad plugin version %q", lock.Plugin, lock.Version)
	}
	if err := archError(lock.Arch); err != nil {
		return err
	}
	var prev string
	for i, tool := range lock.Tools {
		if !validID(tool.Name) {
			return fmt.Errorf("bad tool name %q", tool.Name)
		}
		if i > 0 && tool.Name == prev {
			return fmt.Errorf("tool %s listed twice", tool.Name)
		}
		prev = tool.Name
		if _, err := toolsrc.Compare(tool.Version, tool.Version); err != nil {
			return fmt.Errorf("tool %s: %w", tool.Name, err)
		}
		if _, err := toolsrc.ParseRange(tool.Range); err != nil {
			return fmt.Errorf("tool %s: %w", tool.Name, err)
		}
		if err := checkURL(tool.URL); err != nil {
			return fmt.Errorf("tool %s: %w", tool.Name, err)
		}
		if !validText(tool.VerifiedBy) {
			return fmt.Errorf("tool %s: checksum was not verified", tool.Name)
		}
		if tool.Size < 0 {
			return fmt.Errorf("tool %s: negative size", tool.Name)
		}
		for _, f := range tool.Files {
			if strings.TrimSpace(f.Name) == "" {
				return fmt.Errorf("tool %s: extra file has no name", tool.Name)
			}
			if err := checkURL(f.URL); err != nil {
				return fmt.Errorf("tool %s file %s: %w", tool.Name, f.Name, err)
			}
			if _, err := normalizeSHA256(f.SHA256); err != nil {
				return fmt.Errorf("tool %s file %s: %w", tool.Name, f.Name, err)
			}
		}
	}
	return nil
}

func marshalLock(lock Lock) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(lock); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
