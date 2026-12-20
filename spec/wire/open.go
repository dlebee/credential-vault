package wire

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Open is the first line the app writes on a vsock connection.
//
// A control connection sets Plugin and leaves Daemon and Channel empty:
//
//	{"plugin":"kubernetes"}
//
// A channel pipe sets all three:
//
//	{"plugin":"kubernetes","daemon":"kubed","channel":"kubectl"}
//
// Names match [a-z0-9-]{1,63}. Any other shape is refused.
type Open struct {
	Plugin  string
	Daemon  string
	Channel string
}

// IsControl reports whether o opens the plugin's control connection.
func (o Open) IsControl() bool {
	return o.Plugin != "" && o.Daemon == "" && o.Channel == ""
}

// IsChannel reports whether o opens a raw channel pipe.
func (o Open) IsChannel() bool {
	return o.Plugin != "" && o.Daemon != "" && o.Channel != ""
}

// WriteOpen writes o as one JSON line, including the newline.
// Invalid opens are refused before any byte is written.
func WriteOpen(w io.Writer, o Open) error {
	if err := validateOpen(o); err != nil {
		return fmt.Errorf("write open: %w", err)
	}
	payload, err := json.Marshal(openJSON{
		Plugin:  o.Plugin,
		Daemon:  o.Daemon,
		Channel: o.Channel,
	})
	if err != nil {
		return fmt.Errorf("write open: %w", err)
	}
	if len(payload) > MaxOpenLine {
		return fmt.Errorf("write open: %w", ErrLineTooLong)
	}
	line := make([]byte, len(payload)+1)
	copy(line, payload)
	line[len(payload)] = '\n'
	if err := writeFull(w, line); err != nil {
		return fmt.Errorf("write open: %w", err)
	}
	return nil
}

// ReadOpen reads one open line. Bytes after the newline stay in r for the
// next reader: a control Decoder, or the raw channel pipe.
func ReadOpen(r io.Reader) (Open, error) {
	line, err := readLimitedLine(r, MaxOpenLine)
	if err != nil {
		if err == io.EOF {
			return Open{}, fmt.Errorf("read open: %w", io.ErrUnexpectedEOF)
		}
		return Open{}, fmt.Errorf("read open: %w", err)
	}
	o, err := parseOpen(line)
	if err != nil {
		return Open{}, fmt.Errorf("read open: %w", err)
	}
	return o, nil
}

// WriteReply writes the supervisor's answer to an open line.
// A nil err writes "ok\n". Any other error writes "error <reason>\n".
// A *ReplyError contributes its Reason; every other error contributes Error().
// The reason must be a single non-empty line that fits in MaxOpenLine.
// Invalid reasons are refused before any byte is written.
func WriteReply(w io.Writer, err error) error {
	var line string
	if err == nil {
		line = "ok\n"
	} else {
		reason, rerr := replyReason(err)
		if rerr != nil {
			return fmt.Errorf("write reply: %w", rerr)
		}
		const prefix = "error "
		if len(reason) > MaxOpenLine-len(prefix) {
			return fmt.Errorf("write reply: %w", ErrLineTooLong)
		}
		line = prefix + reason + "\n"
	}
	if werr := writeFull(w, []byte(line)); werr != nil {
		return fmt.Errorf("write reply: %w", werr)
	}
	return nil
}

// ReadReply reads one reply line.
// A nil error means the supervisor accepted the open ("ok").
// A *ReplyError (errors.Is ErrRefused) means the supervisor refused it.
// Any other error means the line could not be read or was not a reply.
func ReadReply(r io.Reader) error {
	line, err := readLimitedLine(r, MaxOpenLine)
	if err != nil {
		if err == io.EOF {
			return fmt.Errorf("read reply: %w", io.ErrUnexpectedEOF)
		}
		return fmt.Errorf("read reply: %w", err)
	}
	if bytes.Contains(line, []byte{'\r'}) {
		return fmt.Errorf("read reply: %w: carriage return", ErrMalformed)
	}
	switch {
	case string(line) == "ok":
		return nil
	case strings.HasPrefix(string(line), "error ") && len(line) > len("error "):
		return &ReplyError{Reason: string(line[len("error "):])}
	default:
		return fmt.Errorf("read reply: %w: %q", ErrMalformed, truncate(line))
	}
}

type openJSON struct {
	Plugin  string `json:"plugin"`
	Daemon  string `json:"daemon,omitempty"`
	Channel string `json:"channel,omitempty"`
}

func validateOpen(o Open) error {
	if !validName(o.Plugin) {
		return fmt.Errorf("plugin: %w: %s", ErrInvalidName, quoteShort(o.Plugin))
	}
	switch {
	case o.Daemon == "" && o.Channel == "":
		return nil
	case o.Daemon != "" && o.Channel != "":
		if !validName(o.Daemon) {
			return fmt.Errorf("daemon: %w: %s", ErrInvalidName, quoteShort(o.Daemon))
		}
		if !validName(o.Channel) {
			return fmt.Errorf("channel: %w: %s", ErrInvalidName, quoteShort(o.Channel))
		}
		return nil
	default:
		return fmt.Errorf("%w: channel pipe needs both daemon and channel", ErrBadOpen)
	}
}

func parseOpen(line []byte) (Open, error) {
	if bytes.Contains(line, []byte{'\r'}) {
		return Open{}, fmt.Errorf("%w: carriage return", ErrMalformed)
	}
	fields, err := parseFields(line, []string{"plugin", "daemon", "channel"})
	if err != nil {
		return Open{}, err
	}
	rawPlugin, ok := fields["plugin"]
	if !ok {
		return Open{}, fmt.Errorf("%w: missing plugin", ErrMalformed)
	}
	plugin, err := decodeName(rawPlugin)
	if err != nil {
		return Open{}, fmt.Errorf("plugin: %w", err)
	}
	var daemon, channel string
	if raw, ok := fields["daemon"]; ok {
		daemon, err = decodeName(raw)
		if err != nil {
			return Open{}, fmt.Errorf("daemon: %w", err)
		}
	}
	if raw, ok := fields["channel"]; ok {
		channel, err = decodeName(raw)
		if err != nil {
			return Open{}, fmt.Errorf("channel: %w", err)
		}
	}
	o := Open{Plugin: plugin, Daemon: daemon, Channel: channel}
	if err := validateOpen(o); err != nil {
		return Open{}, err
	}
	return o, nil
}

func replyReason(err error) (string, error) {
	var re *ReplyError
	reason := ""
	if errors.As(err, &re) {
		if re == nil {
			return "", fmt.Errorf("%w: nil reply error", ErrMalformed)
		}
		reason = re.Reason
	} else {
		reason = err.Error()
	}
	if reason == "" {
		return "", fmt.Errorf("%w: empty reason", ErrMalformed)
	}
	if strings.ContainsAny(reason, "\r\n") {
		return "", fmt.Errorf("%w: reason must be one line", ErrMalformed)
	}
	return reason, nil
}

func truncate(b []byte) string {
	b = bytes.TrimSpace(b)
	const max = 80
	if len(b) > max {
		return string(b[:max]) + "…"
	}
	return string(b)
}
