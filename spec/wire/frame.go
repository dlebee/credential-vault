package wire

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
)

const (
	// MaxOpenLine is the maximum number of bytes in an open or reply line,
	// not counting the terminating newline.
	MaxOpenLine = 4 << 10

	// MaxControlLine is the maximum number of bytes in a control line, not
	// counting the terminating newline.
	MaxControlLine = 1 << 20
)

var (
	// ErrLineTooLong is returned when a line exceeds its maximum size.
	// The connection is no longer framed; the caller should close it.
	ErrLineTooLong = errors.New("line too long")

	// ErrMalformed is returned when a line is not valid framing.
	ErrMalformed = errors.New("malformed")

	// ErrInvalidName is returned when a plugin, daemon, or channel name does
	// not match [a-z0-9-]{1,63}.
	ErrInvalidName = errors.New("invalid name")

	// ErrBadOpen is returned when an open line is neither a control
	// connection (plugin only) nor a channel pipe (plugin, daemon, and channel).
	ErrBadOpen = errors.New("invalid open")

	// ErrRefused is returned by ReadReply when the supervisor refuses the open.
	// The concrete type is *ReplyError.
	ErrRefused = errors.New("open refused")
)

// ReplyError is the supervisor's refusal of an open line.
type ReplyError struct {
	// Reason is the text after "error " on the reply line, unchanged.
	Reason string
}

// Error returns a short description that includes Reason.
func (e *ReplyError) Error() string {
	if e == nil {
		return "open refused"
	}
	return "open refused: " + e.Reason
}

// Unwrap lets callers use errors.Is(err, ErrRefused).
func (e *ReplyError) Unwrap() error { return ErrRefused }

// validName reports whether s matches [a-z0-9-]{1,63}.
func validName(s string) bool {
	if len(s) < 1 || len(s) > 63 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
		case c >= '0' && c <= '9':
		case c == '-':
		default:
			return false
		}
	}
	return true
}

// readLimitedLine reads one newline-terminated line from r without reading
// past the newline and without buffering more than max content bytes.
// The returned slice does not include the newline.
//
// A clean EOF before any byte is io.EOF. A clean EOF after bytes but before
// a newline is io.ErrUnexpectedEOF. If another content byte arrives after max
// bytes, the extra byte is consumed and the error is ErrLineTooLong.
func readLimitedLine(r io.Reader, max int) ([]byte, error) {
	if r == nil {
		return nil, errors.New("nil reader")
	}
	if max < 0 {
		return nil, errors.New("negative line limit")
	}
	buf := make([]byte, 0, min(64, max))
	var one [1]byte
	for {
		n, err := r.Read(one[:])
		if n == 1 {
			if one[0] == '\n' {
				return buf, nil
			}
			if len(buf) >= max {
				return nil, ErrLineTooLong
			}
			buf = append(buf, one[0])
			if err != nil {
				if err == io.EOF {
					return nil, io.ErrUnexpectedEOF
				}
				return nil, err
			}
			continue
		}
		if err != nil {
			if err == io.EOF {
				if len(buf) == 0 {
					return nil, io.EOF
				}
				return nil, io.ErrUnexpectedEOF
			}
			return nil, err
		}
		return nil, errors.New("read returned no data and no error")
	}
}

// writeFull writes all of b to w, or returns an error. A short write with a
// nil error is reported as io.ErrShortWrite.
func writeFull(w io.Writer, b []byte) error {
	if w == nil {
		return errors.New("nil writer")
	}
	for len(b) > 0 {
		n, err := w.Write(b)
		if n > 0 {
			b = b[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

// parseFields parses one JSON object and returns its top-level values raw.
// Duplicate keys and keys outside allow are refused. Trailing values are refused.
// Nested values are not interpreted, so duplicate keys inside them are kept.
func parseFields(line []byte, allow []string) (map[string]json.RawMessage, error) {
	if len(bytes.TrimSpace(line)) == 0 {
		return nil, fmt.Errorf("%w: empty", ErrMalformed)
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, fmt.Errorf("%w: expected object", ErrMalformed)
	}
	allowed := make(map[string]struct{}, len(allow))
	for _, key := range allow {
		allowed[key] = struct{}{}
	}
	out := make(map[string]json.RawMessage, len(allow))
	for dec.More() {
		tok, err = dec.Token()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
		}
		key, ok := tok.(string)
		if !ok {
			return nil, fmt.Errorf("%w: expected string key", ErrMalformed)
		}
		if _, dup := out[key]; dup {
			return nil, fmt.Errorf("%w: duplicate field %q", ErrMalformed, key)
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, fmt.Errorf("%w: field %q: %v", ErrMalformed, key, err)
		}
		if _, ok := allowed[key]; !ok {
			return nil, fmt.Errorf("%w: unknown field %q", ErrMalformed, key)
		}
		out[key] = append(json.RawMessage(nil), raw...)
	}
	tok, err = dec.Token()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	delim, ok = tok.(json.Delim)
	if !ok || delim != '}' {
		return nil, fmt.Errorf("%w: expected end of object", ErrMalformed)
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("%w: trailing data", ErrMalformed)
		}
		return nil, fmt.Errorf("%w: trailing data: %v", ErrMalformed, err)
	}
	return out, nil
}

// decodeName decodes a JSON string and checks it against validName.
func decodeName(raw json.RawMessage) (string, error) {
	if len(raw) == 0 {
		return "", fmt.Errorf("%w: missing name", ErrMalformed)
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return "", fmt.Errorf("%w: null name", ErrMalformed)
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", fmt.Errorf("%w: name: %v", ErrMalformed, err)
	}
	if !validName(s) {
		return "", fmt.Errorf("%w: %s", ErrInvalidName, quoteShort(s))
	}
	return s, nil
}

// quoteShort quotes s for an error. Long values are cut so a rejected line
// cannot turn into a giant error string.
func quoteShort(s string) string {
	const max = 80
	if len(s) <= max {
		return strconv.Quote(s)
	}
	return strconv.Quote(s[:max]) + "…"
}

// newBufio returns a reader with a bounded buffer. A bufio.Reader is reused
// as itself so an existing buffer is not stacked, but only when its size is
// already modest. A huge existing buffer would defeat the line cap's purpose
// of not pulling unbounded input, so those are wrapped too: our reads are
// one byte at a time and stop at the line limit.
func newBufio(r io.Reader) *bufio.Reader {
	if br, ok := r.(*bufio.Reader); ok && br.Size() <= 32<<10 {
		return br
	}
	return bufio.NewReaderSize(r, 32<<10)
}
