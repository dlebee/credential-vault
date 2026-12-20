package resolver

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/dlebee/credential-vault/core/ports/toolsrc"
)

// MaxDownloadBytes is the largest tool file [Fetch] will write.
// A source response is capped at the same size, so a file locked from a
// range is never larger than this. A pin bigger than this is refused.
const MaxDownloadBytes int64 = 128 << 20

// ErrSize is returned when a download's byte count does not match the lock
// or the length the server declared.
var ErrSize = errors.New("size mismatch")

// Fetch downloads locked.URL to dst. It streams the body to a temporary file
// in the same directory, checks the byte count and the SHA-256, and renames
// the temporary file onto dst only when both checks pass. A failed download
// leaves dst untouched and removes the temporary file.
//
// When locked.Size is greater than zero, the body must be that long. When
// the response declares a Content-Length and the body was not decompressed,
// the body must be that long as well. The digest must match locked.SHA256.
// A lock with an empty digest or an empty VerifiedBy is refused before any
// request is sent.
//
// Cancel with ctx. The client has no timeout of its own. Redirects stay on
// http and https and stop after ten hops.
// FetchFile downloads one extra lock file, such as a dependency wheel.
func FetchFile(ctx context.Context, file LockedFile, dst string) error {
	return Fetch(ctx, Locked{
		Name:       "file",
		Version:    "0",
		URL:        file.URL,
		SHA256:     file.SHA256,
		Size:       file.Size,
		VerifiedBy: "file",
	}, dst)
}

func Fetch(ctx context.Context, locked Locked, dst string) error {
	if ctx == nil {
		return errors.New("resolver: fetch: nil context")
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("resolver: fetch %s: %w", locked.Name, err)
	}
	if !validID(locked.Name) {
		return fmt.Errorf("resolver: fetch: bad tool name %q", locked.Name)
	}
	if strings.TrimSpace(locked.Version) == "" {
		return fmt.Errorf("resolver: fetch %s: version is required", locked.Name)
	}
	if locked.SHA256 == "" || locked.VerifiedBy == "" {
		return fmt.Errorf("resolver: fetch %s: %w", locked.Name, toolsrc.ErrChecksumMissing)
	}
	sum, err := normalizeSHA256(locked.SHA256)
	if err != nil {
		return fmt.Errorf("resolver: fetch %s: %w", locked.Name, err)
	}
	if err := checkURL(locked.URL); err != nil {
		return fmt.Errorf("resolver: fetch %s: %w", locked.Name, err)
	}
	if locked.Size < 0 {
		return fmt.Errorf("resolver: fetch %s: negative size", locked.Name)
	}
	if locked.Size > MaxDownloadBytes {
		return fmt.Errorf("resolver: fetch %s: size %d exceeds %d: %w", locked.Name, locked.Size, MaxDownloadBytes, ErrSize)
	}
	if dst == "" {
		return fmt.Errorf("resolver: fetch %s: empty destination", locked.Name)
	}
	if info, err := os.Lstat(dst); err == nil && info.IsDir() {
		return fmt.Errorf("resolver: fetch %s: %s is a directory", locked.Name, dst)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("resolver: fetch %s: %w", locked.Name, err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, locked.URL, nil)
	if err != nil {
		return fmt.Errorf("resolver: fetch %s: %w", locked.Name, err)
	}
	req.Header.Set("User-Agent", "credential-vault")
	resp, err := fetchHTTP().Do(req)
	if err != nil {
		return fmt.Errorf("resolver: fetch %s: %w", locked.Name, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		slurp, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		return fmt.Errorf("resolver: fetch %s: GET %s: status %d: %s", locked.Name, locked.URL, resp.StatusCode, strings.TrimSpace(string(slurp)))
	}
	if resp.ContentLength > MaxDownloadBytes {
		return fmt.Errorf("resolver: fetch %s: content length %d exceeds %d: %w", locked.Name, resp.ContentLength, MaxDownloadBytes, ErrSize)
	}
	if locked.Size > 0 && !resp.Uncompressed && resp.ContentLength >= 0 && resp.ContentLength != locked.Size {
		return fmt.Errorf("resolver: fetch %s: content length %d, locked %d: %w", locked.Name, resp.ContentLength, locked.Size, ErrSize)
	}

	dir := filepath.Dir(dst)
	tmp, err := os.CreateTemp(dir, ".fetch-"+locked.Name+"-*")
	if err != nil {
		return fmt.Errorf("resolver: fetch %s: %w", locked.Name, err)
	}
	tmpName := tmp.Name()
	done := false
	defer func() {
		if !done {
			tmp.Close()
			os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return fmt.Errorf("resolver: fetch %s: %w", locked.Name, err)
	}
	hash := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, hash), io.LimitReader(resp.Body, MaxDownloadBytes+1))
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return fmt.Errorf("resolver: fetch %s: %w", locked.Name, err)
		}
		if !resp.Uncompressed && resp.ContentLength >= 0 && n != resp.ContentLength {
			return fmt.Errorf("resolver: fetch %s: read %d of %d: %w", locked.Name, n, resp.ContentLength, ErrSize)
		}
		return fmt.Errorf("resolver: fetch %s: %w", locked.Name, err)
	}
	if n > MaxDownloadBytes {
		return fmt.Errorf("resolver: fetch %s: body exceeds %d bytes: %w", locked.Name, MaxDownloadBytes, ErrSize)
	}
	if !resp.Uncompressed && resp.ContentLength >= 0 && n != resp.ContentLength {
		return fmt.Errorf("resolver: fetch %s: size %d, content-length %d: %w", locked.Name, n, resp.ContentLength, ErrSize)
	}
	if locked.Size > 0 && n != locked.Size {
		return fmt.Errorf("resolver: fetch %s: size %d, locked %d: %w", locked.Name, n, locked.Size, ErrSize)
	}
	got := hex.EncodeToString(hash.Sum(nil))
	if err := checksumEqual(got, sum); err != nil {
		return fmt.Errorf("resolver: fetch %s: %w", locked.Name, err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("resolver: fetch %s: %w", locked.Name, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("resolver: fetch %s: %w", locked.Name, err)
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return fmt.Errorf("resolver: fetch %s: %w", locked.Name, err)
	}
	done = true
	return syncDir(dir)
}

func fetchHTTP() *http.Client {
	return &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("too many redirects")
			}
			if req.URL == nil || (req.URL.Scheme != "http" && req.URL.Scheme != "https") {
				return fmt.Errorf("redirect scheme %q refused", schemeOf(req))
			}
			return nil
		},
	}
}

func schemeOf(req *http.Request) string {
	if req == nil || req.URL == nil {
		return ""
	}
	return req.URL.Scheme
}

func normalizeSHA256(s string) (string, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	s = strings.TrimPrefix(s, "sha256:")
	s = strings.TrimSpace(s)
	if len(s) != 64 {
		return "", fmt.Errorf("sha256 %q: want 64 hex characters", s)
	}
	if _, err := hex.DecodeString(s); err != nil {
		return "", fmt.Errorf("sha256: %w", err)
	}
	return s, nil
}

func checksumEqual(got, want string) error {
	gb, err1 := hex.DecodeString(got)
	wb, err2 := hex.DecodeString(want)
	if err1 != nil || err2 != nil || len(gb) != len(wb) || subtle.ConstantTimeCompare(gb, wb) != 1 {
		return fmt.Errorf("%w: got %s want %s", toolsrc.ErrChecksumMismatch, got, want)
	}
	return nil
}
