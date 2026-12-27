package bootsum

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"
)

// InBinary reports whether the built program at path carries every pin of
// value ("name:hex,name:hex", as it was given to the linker). A build
// tool runs it on what it just built: a program that was linked without
// its pins, or with others, is found at build time, not by a user whose
// vault does not start.
func InBinary(path, value string) error {
	if _, err := Parse(value); err != nil {
		return err
	}
	parts := strings.Split(strings.TrimSpace(value), ",")
	if len(parts) == 0 || parts[0] == "" {
		return errors.New("bootsum: no pins to look for")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	for _, pin := range parts {
		if !bytes.Contains(raw, []byte(pin)) {
			name, _, _ := strings.Cut(pin, ":")
			return fmt.Errorf("bootsum: %s was not linked with the digest of %s", path, name)
		}
	}
	return nil
}
