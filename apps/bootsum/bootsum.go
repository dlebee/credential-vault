// Package bootsum holds the SHA-256 of the kernel and initramfs an app was
// built with. A packaged app boots only those files: the disk key goes to
// whatever boots, and the files sit in a folder other programs can write.
//
// The build sets the digests at link time:
//
//	-X github.com/dlebee/credential-vault/apps/bootsum.pinned=Image:<hex>,initramfs.gz:<hex>
//
// A packaged build (the production build tag) with no digests refuses to
// boot. A development build with none boots the files it is given.
package bootsum

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// pinned is "name:sha256,name:sha256": the file names the host boots (no
// folder) and the lowercase hex digest of each.
var pinned string

// ErrNoPins means a packaged build was linked without its images' digests.
var ErrNoPins = errors.New("this build does not know the vault images it was made with")

// ErrMismatch means a boot file is not the one this build was made with.
var ErrMismatch = errors.New("is not the file this app was built with")

// Pins maps a boot file's name to its SHA-256.
type Pins map[string][sha256.Size]byte

// Built returns this build's pins. A nil map with a nil error means a
// development build with none: the caller boots without checking.
func Built() (Pins, error) { return Decide(pinned, Required) }

// Decide is Built for the given link-time value and kind of build.
func Decide(value string, required bool) (Pins, error) {
	pins, err := Parse(value)
	if err != nil {
		return nil, err
	}
	if len(pins) == 0 {
		if required {
			return nil, ErrNoPins
		}
		return nil, nil
	}
	return pins, nil
}

// Parse reads "name:hex,name:hex". Empty is no pins.
func Parse(value string) (Pins, error) {
	pins := Pins{}
	if strings.TrimSpace(value) == "" {
		return pins, nil
	}
	for _, part := range strings.Split(value, ",") {
		name, sum, ok := strings.Cut(part, ":")
		if !ok || name == "" || strings.ContainsAny(name, "/\\ \t") {
			return nil, fmt.Errorf("bootsum: bad pin %q", part)
		}
		raw, err := hex.DecodeString(sum)
		if err != nil || len(raw) != sha256.Size {
			return nil, fmt.Errorf("bootsum: bad digest for %s", name)
		}
		if _, dup := pins[name]; dup {
			return nil, fmt.Errorf("bootsum: %s is pinned twice", name)
		}
		pins[name] = [sha256.Size]byte(raw)
	}
	return pins, nil
}

// Check compares one file's digest with its pin. A file with no pin is
// refused.
func (p Pins) Check(name string, sum [sha256.Size]byte) error {
	want, ok := p[name]
	if !ok {
		return fmt.Errorf("bootsum: %s: %w", name, ErrNoPins)
	}
	if subtle.ConstantTimeCompare(want[:], sum[:]) != 1 {
		return fmt.Errorf("bootsum: %s %w", name, ErrMismatch)
	}
	return nil
}

// CheckBytes hashes a whole file held in memory and compares it.
func (p Pins) CheckBytes(name string, content []byte) error {
	return p.Check(name, sha256.Sum256(content))
}
