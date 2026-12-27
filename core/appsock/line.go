package appsock

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
)

var (
	errLineTooLong = errors.New("line too long")
	errMalformed   = errors.New("malformed")
)

type openLine struct {
	Op        string
	Token     string
	PublicKey string
	Vault     string
	Cols      int
	Rows      int
}

type sshAgentReply struct {
	Socket string `json:"socket,omitempty"`
	Error  string `json:"error,omitempty"`
}

func writeJSONLine(w io.Writer, v any) error {
	return writeJSONLineMax(w, v, MaxOpenLine)
}

func writeJSONLineMax(w io.Writer, v any, max int) error {
	payload, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(payload) > max {
		return errLineTooLong
	}
	line := make([]byte, len(payload)+1)
	copy(line, payload)
	line[len(payload)] = '\n'
	return writeFull(w, line)
}

func readLimitedLine(r io.Reader, max int) ([]byte, error) {
	if r == nil {
		return nil, errors.New("nil reader")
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
				return nil, errLineTooLong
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

func writeFull(w io.Writer, b []byte) error {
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

func parseOpen(line []byte) (openLine, error) {
	if bytes.Contains(line, []byte{'\r'}) {
		return openLine{}, fmt.Errorf("%w: carriage return", errMalformed)
	}
	fields, err := parseFields(line, []string{"op", "token", "publicKey", "vault", "cols", "rows"})
	if err != nil {
		return openLine{}, err
	}
	rawOp, ok := fields["op"]
	if !ok {
		return openLine{}, fmt.Errorf("%w: missing op", errMalformed)
	}
	op, err := decodeString(rawOp)
	if err != nil {
		return openLine{}, fmt.Errorf("op: %w", err)
	}
	if op == "" {
		return openLine{}, fmt.Errorf("%w: empty op", errMalformed)
	}
	out := openLine{Op: op}
	if op != opShell {
		for _, k := range []string{"vault", "cols", "rows"} {
			if _, extra := fields[k]; extra {
				return openLine{}, fmt.Errorf("%w: unknown field %q", errMalformed, k)
			}
		}
	}
	switch op {
	case opShell:
		for _, k := range []string{"token", "publicKey"} {
			if _, extra := fields[k]; extra {
				return openLine{}, fmt.Errorf("%w: unknown field %q", errMalformed, k)
			}
		}
		raw, ok := fields["vault"]
		if !ok {
			return openLine{}, fmt.Errorf("%w: missing vault", errMalformed)
		}
		v, err := decodeString(raw)
		if err != nil || !validVaultName(v) {
			return openLine{}, errors.New("that is not a vault name")
		}
		out.Vault = v
		out.Cols, out.Rows = 80, 24
		if raw, ok := fields["cols"]; ok {
			if err := json.Unmarshal(raw, &out.Cols); err != nil || out.Cols < 1 || out.Cols > 1000 {
				return openLine{}, fmt.Errorf("%w: cols", errMalformed)
			}
		}
		if raw, ok := fields["rows"]; ok {
			if err := json.Unmarshal(raw, &out.Rows); err != nil || out.Rows < 1 || out.Rows > 1000 {
				return openLine{}, fmt.Errorf("%w: rows", errMalformed)
			}
		}
	case opMCP:
		raw, ok := fields["token"]
		if !ok {
			return openLine{}, fmt.Errorf("%w: missing token", errMalformed)
		}
		if _, extra := fields["publicKey"]; extra {
			return openLine{}, fmt.Errorf("%w: unknown field %q", errMalformed, "publicKey")
		}
		tok, err := decodeString(raw)
		if err != nil {
			return openLine{}, fmt.Errorf("token: %w", err)
		}
		if tok == "" {
			return openLine{}, fmt.Errorf("%w: empty token", errMalformed)
		}
		out.Token = tok
	case opSSHAgentFor:
		raw, ok := fields["publicKey"]
		if !ok {
			return openLine{}, fmt.Errorf("%w: missing publicKey", errMalformed)
		}
		if _, extra := fields["token"]; extra {
			return openLine{}, fmt.Errorf("%w: unknown field %q", errMalformed, "token")
		}
		key, err := decodeString(raw)
		if err != nil {
			return openLine{}, fmt.Errorf("publicKey: %w", err)
		}
		if strings.TrimSpace(key) == "" {
			return openLine{}, fmt.Errorf("%w: empty publicKey", errMalformed)
		}
		out.PublicKey = key
	case opStatus:
		if _, extra := fields["token"]; extra {
			return openLine{}, fmt.Errorf("%w: unknown field %q", errMalformed, "token")
		}
		if _, extra := fields["publicKey"]; extra {
			return openLine{}, fmt.Errorf("%w: unknown field %q", errMalformed, "publicKey")
		}
	default:
		// Unknown ops are refused by the server after parse. Extra
		// known-shaped fields on an unknown op are still refused here
		// only when they fail JSON rules; leftover fields were already
		// rejected by parseFields.
	}
	return out, nil
}

// validVaultName is the vault name rule of core/vaults: 1 to 32 of a-z,
// 0-9 and '-'.
func validVaultName(name string) bool {
	if len(name) < 1 || len(name) > 32 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

func parseFields(line []byte, allow []string) (map[string]json.RawMessage, error) {
	if len(bytes.TrimSpace(line)) == 0 {
		return nil, fmt.Errorf("%w: empty", errMalformed)
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errMalformed, err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, fmt.Errorf("%w: expected object", errMalformed)
	}
	allowed := make(map[string]struct{}, len(allow))
	for _, key := range allow {
		allowed[key] = struct{}{}
	}
	out := make(map[string]json.RawMessage, len(allow))
	for dec.More() {
		tok, err = dec.Token()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", errMalformed, err)
		}
		key, ok := tok.(string)
		if !ok {
			return nil, fmt.Errorf("%w: expected string key", errMalformed)
		}
		if _, dup := out[key]; dup {
			return nil, fmt.Errorf("%w: duplicate field %q", errMalformed, key)
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, fmt.Errorf("%w: field %q: %v", errMalformed, key, err)
		}
		if _, ok := allowed[key]; !ok {
			return nil, fmt.Errorf("%w: unknown field %q", errMalformed, key)
		}
		out[key] = append(json.RawMessage(nil), raw...)
	}
	tok, err = dec.Token()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errMalformed, err)
	}
	delim, ok = tok.(json.Delim)
	if !ok || delim != '}' {
		return nil, fmt.Errorf("%w: expected end of object", errMalformed)
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("%w: trailing data", errMalformed)
		}
		return nil, fmt.Errorf("%w: trailing data: %v", errMalformed, err)
	}
	return out, nil
}

func decodeString(raw json.RawMessage) (string, error) {
	if len(raw) == 0 {
		return "", fmt.Errorf("%w: missing string", errMalformed)
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return "", fmt.Errorf("%w: null", errMalformed)
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", fmt.Errorf("%w: %v", errMalformed, err)
	}
	return s, nil
}

func parseSSHAgentReply(line []byte) (string, error) {
	if bytes.Contains(line, []byte{'\r'}) {
		return "", fmt.Errorf("%w: carriage return", errMalformed)
	}
	fields, err := parseFields(line, []string{"socket", "error"})
	if err != nil {
		return "", err
	}
	if raw, ok := fields["error"]; ok {
		msg, err := decodeString(raw)
		if err != nil {
			return "", err
		}
		if msg == "" {
			msg = "sshAgentFor refused"
		}
		return "", errors.New(msg)
	}
	raw, ok := fields["socket"]
	if !ok {
		return "", fmt.Errorf("%w: missing socket", errMalformed)
	}
	sock, err := decodeString(raw)
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(sock) {
		return "", fmt.Errorf("%w: socket is not an absolute path", errMalformed)
	}
	return sock, nil
}

func parseStatusReply(line []byte) (Status, error) {
	if bytes.Contains(line, []byte{'\r'}) {
		return Status{}, fmt.Errorf("%w: carriage return", errMalformed)
	}
	var st Status
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil {
		return Status{}, fmt.Errorf("%w: %v", errMalformed, err)
	}
	if dec.More() {
		return Status{}, fmt.Errorf("%w: trailing data", errMalformed)
	}
	return st.normalized(), nil
}

func oneLine(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.TrimSpace(s)
	if s == "" {
		return "error"
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}
