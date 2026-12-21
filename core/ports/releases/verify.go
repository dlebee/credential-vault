package releases

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// assetNameRE matches spec/manifest asset names: one path segment, no slash.
var assetNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*$`)

// maxSumsBytes is the most bytes the checksum document itself may occupy.
// Release files use MaxAssetBytes.
const maxSumsBytes = 1 << 20

// VerifyDir checks the release directory dir.
// dir must contain SHA256SUMS and the files it lists, and no other entries.
// Every listed digest must match the file. PlaceholderDigest is refused.
// Symlinks and directories are refused.
func VerifyDir(dir string) error {
	if strings.TrimSpace(dir) == "" {
		return fmt.Errorf("releases: directory is empty")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return fmt.Errorf("releases: directory: %w", err)
	}
	info, err := os.Lstat(abs)
	if err != nil {
		return fmt.Errorf("releases: directory: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("releases: %s is not a directory", abs)
	}
	entries, err := os.ReadDir(abs)
	if err != nil {
		return fmt.Errorf("releases: directory: %w", err)
	}
	root, err := os.OpenRoot(abs)
	if err != nil {
		return fmt.Errorf("releases: directory: %w", err)
	}
	defer root.Close()

	files := map[string][]byte{}
	var (
		sums []byte
		saw  bool
	)
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	slices.Sort(names)
	for _, name := range names {
		info, err := entryInfo(abs, name)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("releases: %s: symlink refused", name)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("releases: %s: not a regular file", name)
		}
		if err := validFileName(name); err != nil {
			return err
		}
		limit := MaxAssetBytes
		if name == SumsName {
			limit = maxSumsBytes
		}
		body, err := readFileLimited(root, name, limit)
		if err != nil {
			return err
		}
		if name == SumsName {
			sums = body
			saw = true
			continue
		}
		files[name] = body
	}
	if !saw {
		return fmt.Errorf("releases: %s: %w", SumsName, ErrMissing)
	}
	return VerifyFiles(sums, files)
}

// VerifyFiles checks files against a SHA256SUMS document.
// files holds every release file except SHA256SUMS, keyed by base name.
// Every listed name must be present and match, and every key must be listed.
// A digest of PlaceholderDigest is refused. When cvplugin.yaml is present,
// the same placeholder inside that file is refused.
func VerifyFiles(sums []byte, files map[string][]byte) error {
	if int64(len(sums)) > maxSumsBytes {
		return fmt.Errorf("releases: %s exceeds %d bytes", SumsName, maxSumsBytes)
	}
	if files == nil {
		files = map[string][]byte{}
	}
	listed, err := parseSums(string(sums))
	if err != nil {
		return err
	}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		if err := validFileName(name); err != nil {
			return err
		}
		if name == SumsName {
			return fmt.Errorf("releases: %s is the checksum file and is not a listed asset", SumsName)
		}
		want, ok := listed[name]
		if !ok {
			return fmt.Errorf("releases: %s: %w", name, ErrExtra)
		}
		got, err := hashBody(files[name])
		if err != nil {
			return fmt.Errorf("releases: %s: %w", name, err)
		}
		if err := matchHash(got, want); err != nil {
			return fmt.Errorf("releases: %s: %w", name, err)
		}
		delete(listed, name)
	}
	missing := make([]string, 0, len(listed))
	for name := range listed {
		missing = append(missing, name)
	}
	slices.Sort(missing)
	if len(missing) > 0 {
		return fmt.Errorf("releases: %s: %w", missing[0], ErrMissing)
	}
	if body, ok := files["cvplugin.yaml"]; ok && bytes.Contains(body, []byte(PlaceholderDigest)) {
		return fmt.Errorf("releases: cvplugin.yaml: %w", ErrPlaceholder)
	}
	return nil
}

func entryInfo(dir, name string) (os.FileInfo, error) {
	info, err := os.Lstat(filepath.Join(dir, name))
	if err != nil {
		return nil, fmt.Errorf("releases: %s: %w", name, err)
	}
	return info, nil
}

func validFileName(name string) error {
	if name == "" || len(name) > 255 || !assetNameRE.MatchString(name) {
		return fmt.Errorf("releases: file name %q is invalid", name)
	}
	return nil
}

func readFileLimited(root *os.Root, name string, max int64) ([]byte, error) {
	f, err := root.Open(name)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("releases: %s: %w", name, ErrMissing)
		}
		return nil, fmt.Errorf("releases: %s: %w", name, err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("releases: %s: %w", name, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("releases: %s: not a regular file", name)
	}
	if info.Size() > max {
		return nil, fmt.Errorf("releases: %s: %w", name, ErrTooLarge)
	}
	buf, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, fmt.Errorf("releases: %s: %w", name, err)
	}
	if int64(len(buf)) > max {
		return nil, fmt.Errorf("releases: %s: %w", name, ErrTooLarge)
	}
	return buf, nil
}

func parseSums(text string) (map[string]string, error) {
	listed := map[string]string{}
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(strings.TrimRight(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		hashTok, name, ok := splitSumLine(line)
		if !ok {
			return nil, fmt.Errorf("releases: %s line %d: invalid", SumsName, i+1)
		}
		digest, err := normalizeDigest(hashTok)
		if err != nil {
			return nil, fmt.Errorf("releases: %s line %d: %w", SumsName, i+1, err)
		}
		if err := validFileName(name); err != nil {
			return nil, fmt.Errorf("releases: %s line %d: %w", SumsName, i+1, err)
		}
		if name == SumsName {
			return nil, fmt.Errorf("releases: %s line %d: checksum file must not list itself", SumsName, i+1)
		}
		if _, dup := listed[name]; dup {
			return nil, fmt.Errorf("releases: %s line %d: duplicate %s", SumsName, i+1, name)
		}
		listed[name] = digest
	}
	if len(listed) == 0 {
		return nil, fmt.Errorf("releases: %s lists no files", SumsName)
	}
	return listed, nil
}

// splitSumLine accepts GNU sha256sum text mode ("<hex>  <name>") and binary
// mode ("<hex> *<name>"). The hex token may carry a sha256: prefix.
func splitSumLine(line string) (hash, name string, ok bool) {
	if h, n, found := strings.Cut(line, "  "); found && n != "" {
		return strings.TrimSpace(h), n, true
	}
	if h, n, found := strings.Cut(line, " *"); found && n != "" {
		return strings.TrimSpace(h), n, true
	}
	return "", "", false
}

func normalizeDigest(token string) (string, error) {
	token = strings.TrimSpace(token)
	if token == PlaceholderDigest || strings.Contains(token, "\u2026") {
		return "", ErrPlaceholder
	}
	lower := strings.ToLower(strings.TrimPrefix(strings.ToLower(token), "sha256:"))
	lower = strings.TrimSpace(lower)
	if len(lower) != 64 {
		return "", fmt.Errorf("digest %q is not 64 hex digits", token)
	}
	if _, err := hex.DecodeString(lower); err != nil {
		return "", fmt.Errorf("digest %q: %w", token, err)
	}
	return lower, nil
}

func hashBody(body []byte) (string, error) {
	if int64(len(body)) > MaxAssetBytes {
		return "", ErrTooLarge
	}
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:]), nil
}

func matchHash(got, want string) error {
	gb, err1 := hex.DecodeString(got)
	wb, err2 := hex.DecodeString(want)
	if err1 != nil || err2 != nil || len(gb) != len(wb) || subtle.ConstantTimeCompare(gb, wb) != 1 {
		return fmt.Errorf("%w: got %s want %s", ErrChecksum, got, want)
	}
	return nil
}

// ParseSums reads a SHA256SUMS file into file name -> lower-case hex digest.
func ParseSums(sums []byte) (map[string]string, error) {
	return parseSums(string(sums))
}
