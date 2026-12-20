package vm

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
)

const keyPrefix = "key "

// diskKeyLineMax is the most bytes in a boot line, not counting the
// terminating newline: "key " plus the hex of a MaxDiskKey-byte key.
func diskKeyLineMax() int {
	return len(keyPrefix) + hex.EncodedLen(MaxDiskKey)
}

// WriteDiskKey writes the boot frame: "key ", then lowercase hex, then "\n".
// The guest answers with [WriteDiskKeyAck]. key must pass the same checks as
// [Spec.DiskKey].
func WriteDiskKey(w io.Writer, key []byte) error {
	if w == nil {
		return errors.New("vm: write disk key: nil writer")
	}
	if err := checkDiskKey(key); err != nil {
		return fmt.Errorf("vm: write disk key: %w", err)
	}
	line := make([]byte, len(keyPrefix)+hex.EncodedLen(len(key))+1)
	copy(line, keyPrefix)
	hex.Encode(line[len(keyPrefix):], key)
	line[len(line)-1] = '\n'
	if _, err := w.Write(line); err != nil {
		return fmt.Errorf("vm: write disk key: %w", err)
	}
	return nil
}

// ReadDiskKey reads one frame written by [WriteDiskKey].
// It reads a byte at a time and stops at the cap, so a missing newline
// cannot grow without bound. The byte past the cap is consumed and the
// rest of the line is left on r.
func ReadDiskKey(r io.Reader) ([]byte, error) {
	if r == nil {
		return nil, errors.New("vm: read disk key: nil reader")
	}
	line, err := readLine(r, diskKeyLineMax())
	if err != nil {
		return nil, fmt.Errorf("vm: read disk key: %w", err)
	}
	payload, ok := cutPrefix(line, keyPrefix)
	if !ok {
		return nil, fmt.Errorf("vm: read disk key: line %q", line)
	}
	key, err := hex.DecodeString(payload)
	if err != nil {
		return nil, fmt.Errorf("vm: read disk key: %w", err)
	}
	if err := checkDiskKey(key); err != nil {
		return nil, fmt.Errorf("vm: read disk key: %w", err)
	}
	return key, nil
}

// WriteDiskKeyAck writes the guest's "ok\n" answer to a disk key.
func WriteDiskKeyAck(w io.Writer) error {
	if w == nil {
		return errors.New("vm: write disk key ack: nil writer")
	}
	if _, err := io.WriteString(w, "ok\n"); err != nil {
		return fmt.Errorf("vm: write disk key ack: %w", err)
	}
	return nil
}

// ReadDiskKeyAck reads the answer [WriteDiskKeyAck] writes.
// Any other line is an error.
func ReadDiskKeyAck(r io.Reader) error {
	if r == nil {
		return errors.New("vm: read disk key ack: nil reader")
	}
	line, err := readLine(r, 16)
	if err != nil {
		return fmt.Errorf("vm: read disk key ack: %w", err)
	}
	if line != "ok" {
		return fmt.Errorf("vm: read disk key ack: %q", line)
	}
	return nil
}

// readLine reads one line, not counting the newline, of at most max bytes.
// A '\r' is refused. On [ErrLineTooLong] one extra byte has been consumed.
func readLine(r io.Reader, max int) (string, error) {
	if max < 1 {
		return "", errors.New("line cap is empty")
	}
	buf := make([]byte, 0, min(max, 128))
	one := make([]byte, 1)
	for {
		if _, err := io.ReadFull(r, one); err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return "", err
		}
		switch one[0] {
		case '\n':
			return string(buf), nil
		case '\r':
			return "", errors.New("carriage return in line")
		}
		if len(buf) >= max {
			return "", ErrLineTooLong
		}
		buf = append(buf, one[0])
	}
}

func cutPrefix(s, prefix string) (string, bool) {
	if len(s) < len(prefix) || s[:len(prefix)] != prefix {
		return "", false
	}
	return s[len(prefix):], true
}
