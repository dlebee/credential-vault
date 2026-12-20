package wire

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// Control is one message on a plugin control connection, after the open line.
// The line is newline-delimited JSON:
//
//	{"daemon":"kubed","msg":{"jsonrpc":"2.0","id":3,"method":"listContexts"}}
//
// Msg is the raw JSON-RPC object. Its bytes are kept as they appeared on the
// wire (or as the caller supplied them). This package does not interpret the
// JSON-RPC itself.
type Control struct {
	Daemon string
	Msg    json.RawMessage
}

// Encoder writes control messages as newline-delimited JSON.
// An Encoder is not safe for concurrent use.
type Encoder struct {
	w io.Writer
}

// NewEncoder returns an Encoder that writes to w.
func NewEncoder(w io.Writer) *Encoder {
	return &Encoder{w: w}
}

// Encode writes c as one JSON line, including the newline.
// The line is checked against MaxControlLine before any byte is written.
func (e *Encoder) Encode(c Control) error {
	if e == nil || e.w == nil {
		return errors.New("encode control: nil writer")
	}
	line, err := marshalControl(c)
	if err != nil {
		return fmt.Errorf("encode control: %w", err)
	}
	if err := writeFull(e.w, line); err != nil {
		return fmt.Errorf("encode control: %w", err)
	}
	return nil
}

// Decoder reads control messages as newline-delimited JSON.
// A Decoder is not safe for concurrent use, and it owns r: bytes may be
// buffered inside the Decoder up to one modest read-ahead plus one line.
// Input past MaxControlLine is never buffered. After ErrLineTooLong, every
// later Decode returns the same error; close the connection.
type Decoder struct {
	r   io.Reader
	err error
}

// NewDecoder returns a Decoder that reads from r.
func NewDecoder(r io.Reader) *Decoder {
	if r == nil {
		return &Decoder{err: errors.New("decode control: nil reader")}
	}
	return &Decoder{r: newBufio(r)}
}

// Decode reads the next control message.
// It returns io.EOF when the stream ends before the next line.
// A line that ends early is io.ErrUnexpectedEOF.
func (d *Decoder) Decode() (Control, error) {
	if d == nil {
		return Control{}, errors.New("decode control: nil decoder")
	}
	if d.err != nil {
		return Control{}, d.err
	}
	line, err := readLimitedLine(d.r, MaxControlLine)
	if err != nil {
		if err == io.EOF {
			return Control{}, io.EOF
		}
		if errors.Is(err, ErrLineTooLong) {
			d.err = fmt.Errorf("decode control: %w", ErrLineTooLong)
			return Control{}, d.err
		}
		return Control{}, fmt.Errorf("decode control: %w", err)
	}
	c, err := parseControl(line)
	if err != nil {
		return Control{}, fmt.Errorf("decode control: %w", err)
	}
	return c, nil
}

func marshalControl(c Control) ([]byte, error) {
	if !validName(c.Daemon) {
		return nil, fmt.Errorf("daemon: %w: %s", ErrInvalidName, quoteShort(c.Daemon))
	}
	msg, err := normalizeMsg(c.Msg)
	if err != nil {
		return nil, err
	}
	name, err := json.Marshal(c.Daemon)
	if err != nil {
		return nil, err
	}
	// {"daemon":<quoted>,"msg":<raw>}\n
	prefix := append([]byte(`{"daemon":`), name...)
	prefix = append(prefix, []byte(`,"msg":`)...)
	total := len(prefix) + len(msg) + len("}")
	if total > MaxControlLine {
		return nil, ErrLineTooLong
	}
	line := make([]byte, 0, total+1)
	line = append(line, prefix...)
	line = append(line, msg...)
	line = append(line, '}', '\n')
	return line, nil
}

func parseControl(line []byte) (Control, error) {
	if bytes.Contains(line, []byte{'\r'}) {
		return Control{}, fmt.Errorf("%w: carriage return", ErrMalformed)
	}
	fields, err := parseFields(line, []string{"daemon", "msg"})
	if err != nil {
		return Control{}, err
	}
	rawDaemon, ok := fields["daemon"]
	if !ok {
		return Control{}, fmt.Errorf("%w: missing daemon", ErrMalformed)
	}
	daemon, err := decodeName(rawDaemon)
	if err != nil {
		return Control{}, fmt.Errorf("daemon: %w", err)
	}
	rawMsg, ok := fields["msg"]
	if !ok {
		return Control{}, fmt.Errorf("%w: missing msg", ErrMalformed)
	}
	msg, err := normalizeMsg(rawMsg)
	if err != nil {
		return Control{}, err
	}
	return Control{Daemon: daemon, Msg: msg}, nil
}

// normalizeMsg checks that raw is one JSON object with no raw newline, and
// returns a copy safe for the caller to retain.
func normalizeMsg(raw json.RawMessage) (json.RawMessage, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, fmt.Errorf("%w: missing msg", ErrMalformed)
	}
	if bytes.ContainsAny(raw, "\r\n") {
		return nil, fmt.Errorf("%w: msg must be one line", ErrMalformed)
	}
	if !json.Valid(raw) {
		return nil, fmt.Errorf("%w: msg is not JSON", ErrMalformed)
	}
	trim := bytes.TrimSpace(raw)
	if len(trim) == 0 || trim[0] != '{' {
		return nil, fmt.Errorf("%w: msg must be a JSON object", ErrMalformed)
	}
	return append(json.RawMessage(nil), raw...), nil
}
