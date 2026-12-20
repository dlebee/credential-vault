package toolsrc

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"strings"
)

func normalizeSHA256(s string) (string, error) {
	s = strings.TrimSpace(s)
	lower := strings.ToLower(s)
	lower = strings.TrimPrefix(lower, "sha256:")
	lower = strings.TrimSpace(lower)
	if len(lower) != 64 {
		return "", fmt.Errorf("toolsrc: sha256 %q: want 64 hex characters", s)
	}
	if _, err := hex.DecodeString(lower); err != nil {
		return "", fmt.Errorf("toolsrc: sha256 %q: %w", s, err)
	}
	return lower, nil
}

func parseSumFile(text string) (named map[string]string, bare string, err error) {
	named = map[string]string{}
	lines := strings.Split(text, "\n")
	bareCount := 0
	for i, line := range lines {
		line = strings.TrimSpace(strings.TrimRight(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		hashTok, name, hasName := splitSumLine(line)
		hash, err := normalizeSHA256(hashTok)
		if err != nil {
			return nil, "", fmt.Errorf("toolsrc: checksum line %d: %w", i+1, err)
		}
		if !hasName {
			bare = hash
			bareCount++
			continue
		}
		if err := putSum(named, name, hash, i+1); err != nil {
			return nil, "", err
		}
		base := path.Base(name)
		if base != name && base != "." && base != "/" {
			if err := putSum(named, base, hash, i+1); err != nil {
				return nil, "", err
			}
		}
	}
	if bareCount > 1 {
		return nil, "", errors.New("toolsrc: checksum file has multiple bare hashes")
	}
	if bareCount == 1 && len(named) > 0 {
		return nil, "", errors.New("toolsrc: checksum file mixes a bare hash with named files")
	}
	return named, bare, nil
}

func putSum(named map[string]string, name, hash string, line int) error {
	if prev, ok := named[name]; ok && prev != hash {
		return fmt.Errorf("toolsrc: checksum line %d: duplicate name %s", line, name)
	}
	named[name] = hash
	return nil
}

func splitSumLine(line string) (hash, name string, hasName bool) {
	// GNU sha256sum uses two spaces, or a space and an asterisk for binary mode.
	if h, n, ok := strings.Cut(line, "  "); ok && n != "" {
		return strings.TrimSpace(h), strings.TrimPrefix(strings.TrimSpace(n), "*"), true
	}
	if h, n, ok := strings.Cut(line, " *"); ok && n != "" {
		return strings.TrimSpace(h), strings.TrimSpace(n), true
	}
	fields := strings.Fields(line)
	if len(fields) == 1 {
		return fields[0], "", false
	}
	return fields[0], strings.TrimPrefix(fields[len(fields)-1], "*"), true
}

func lookupSum(named map[string]string, bare, filename string) (string, error) {
	if h, ok := named[filename]; ok {
		return h, nil
	}
	base := path.Base(filename)
	if h, ok := named[base]; ok {
		return h, nil
	}
	if bare != "" && len(named) == 0 {
		return bare, nil
	}
	return "", fmt.Errorf("%w: %s", ErrChecksumMissing, filename)
}

func verifySHA256(body []byte, want string) error {
	sum := sha256.Sum256(body)
	got := hex.EncodeToString(sum[:])
	gb, err1 := hex.DecodeString(got)
	wb, err2 := hex.DecodeString(want)
	if err1 != nil || err2 != nil || len(gb) != len(wb) || subtle.ConstantTimeCompare(gb, wb) != 1 {
		return fmt.Errorf("%w: got %s want %s", ErrChecksumMismatch, got, want)
	}
	return nil
}
