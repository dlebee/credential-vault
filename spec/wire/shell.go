package wire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// A shell stream follows the agent's "shell" op. Each frame is one type
// byte, a 4-byte big-endian length, and that many payload bytes.
const (
	// ShellData carries terminal bytes, in both directions.
	ShellData byte = 0
	// ShellResize carries the new size from the host: cols then rows,
	// each a big-endian uint16.
	ShellResize byte = 1
	// ShellExit is the guest's last frame: the exit code as one
	// big-endian int32.
	ShellExit byte = 2

	// MaxShellFrame is the largest payload a frame may carry.
	MaxShellFrame = 64 << 10
)

// ErrShellFrame means a frame was malformed or too large.
var ErrShellFrame = errors.New("wire: bad shell frame")

// WriteShellFrame writes one frame. Callers serialize their own writes.
func WriteShellFrame(w io.Writer, typ byte, payload []byte) error {
	if len(payload) > MaxShellFrame {
		return fmt.Errorf("%w: %d bytes", ErrShellFrame, len(payload))
	}
	buf := make([]byte, 5+len(payload))
	buf[0] = typ
	binary.BigEndian.PutUint32(buf[1:5], uint32(len(payload)))
	copy(buf[5:], payload)
	_, err := w.Write(buf)
	return err
}

// ReadShellFrame reads one frame.
func ReadShellFrame(r io.Reader) (byte, []byte, error) {
	var head [5]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(head[1:5])
	if n > MaxShellFrame {
		return 0, nil, fmt.Errorf("%w: %d bytes", ErrShellFrame, n)
	}
	if head[0] > ShellExit {
		return 0, nil, fmt.Errorf("%w: type %d", ErrShellFrame, head[0])
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	return head[0], payload, nil
}

// ShellSize encodes a resize payload.
func ShellSize(cols, rows int) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint16(b[0:2], clamp16(cols))
	binary.BigEndian.PutUint16(b[2:4], clamp16(rows))
	return b
}

// ParseShellSize decodes a resize payload.
func ParseShellSize(p []byte) (cols, rows int, err error) {
	if len(p) != 4 {
		return 0, 0, fmt.Errorf("%w: resize is %d bytes", ErrShellFrame, len(p))
	}
	return int(binary.BigEndian.Uint16(p[0:2])), int(binary.BigEndian.Uint16(p[2:4])), nil
}

func clamp16(n int) uint16 {
	if n < 1 {
		return 1
	}
	if n > 1000 {
		return 1000
	}
	return uint16(n)
}
