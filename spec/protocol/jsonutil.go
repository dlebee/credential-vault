package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
)

func fail(format string, args ...any) error {
	return fmt.Errorf("protocol: "+format, args...)
}

// contextf adds context in front of an error that may already be prefixed.
func contextf(err error, format string, args ...any) error {
	if err == nil {
		return nil
	}
	msg := strings.TrimPrefix(err.Error(), "protocol: ")
	return fail("%s: %s", fmt.Sprintf(format, args...), msg)
}

func wrap(context string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("protocol: %s: %w", context, err)
}

func checkSize(data []byte) error {
	if len(bytes.TrimSpace(data)) == 0 {
		return errors.New("empty message")
	}
	if len(data) > MaxMessageBytes {
		return fmt.Errorf("message is %d bytes, over the %d byte limit", len(data), MaxMessageBytes)
	}
	return nil
}

// validateJSON accepts one JSON value and rejects duplicates, trailing
// data, and nesting past MaxJSONDepth. Errors are not prefixed.
func validateJSON(data []byte) error {
	if err := checkSize(data); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := walkJSON(dec, 1); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return errors.New("trailing data after JSON value")
		}
		return err
	}
	return nil
}

func walkJSON(dec *json.Decoder, depth int) error {
	if depth > MaxJSONDepth {
		return fmt.Errorf("JSON nested deeper than %d", MaxJSONDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	switch tok {
	case json.Delim('{'):
		seen := make(map[string]struct{})
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyTok.(string)
			if !ok {
				return errors.New("object key is not a string")
			}
			if _, dup := seen[key]; dup {
				return fmt.Errorf("duplicate field %q", key)
			}
			seen[key] = struct{}{}
			if err := walkJSON(dec, depth+1); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil {
			return err
		}
		if end != json.Delim('}') {
			return errors.New("JSON object is not closed")
		}
	case json.Delim('['):
		for dec.More() {
			if err := walkJSON(dec, depth+1); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil {
			return err
		}
		if end != json.Delim(']') {
			return errors.New("JSON array is not closed")
		}
	}
	return nil
}

func objectFields(data []byte) (map[string]json.RawMessage, error) {
	if err := validateJSON(data); err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(data)
	if trimmed[0] != '{' {
		return nil, errors.New("expected a JSON object")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &fields); err != nil {
		return nil, err
	}
	if fields == nil {
		return nil, errors.New("expected a JSON object")
	}
	return fields, nil
}

func unknownFields(fields map[string]json.RawMessage, allowed ...string) error {
	ok := make(map[string]struct{}, len(allowed))
	for _, name := range allowed {
		ok[name] = struct{}{}
	}
	var bad []string
	for key := range fields {
		if _, allowed := ok[key]; !allowed {
			bad = append(bad, key)
		}
	}
	if len(bad) == 0 {
		return nil
	}
	sort.Strings(bad)
	return fmt.Errorf("unknown field %q", bad[0])
}

func isNull(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

func requireKey(fields map[string]json.RawMessage, key string) (json.RawMessage, error) {
	raw, ok := fields[key]
	if !ok {
		return nil, fmt.Errorf("missing %s", key)
	}
	if isNull(raw) {
		return nil, fmt.Errorf("%s is null", key)
	}
	return raw, nil
}

func optionalKey(fields map[string]json.RawMessage, key string) (json.RawMessage, bool, error) {
	raw, ok := fields[key]
	if !ok {
		return nil, false, nil
	}
	if isNull(raw) {
		return nil, false, fmt.Errorf("%s is null", key)
	}
	return raw, true, nil
}

func requireString(fields map[string]json.RawMessage, key string) (string, error) {
	raw, err := requireKey(fields, key)
	if err != nil {
		return "", err
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", fmt.Errorf("%s: %w", key, err)
	}
	return value, nil
}

func decodeInto(raw json.RawMessage, dest any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dest); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return errors.New("trailing data after JSON value")
		}
		return err
	}
	return nil
}

func cloneRaw(raw json.RawMessage) json.RawMessage {
	if raw == nil {
		return nil
	}
	trimmed := bytes.TrimSpace(raw)
	return append(json.RawMessage(nil), trimmed...)
}

func marshalValue(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, fail("encode: %w", err)
	}
	out := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	if len(out) > MaxMessageBytes {
		return nil, fail("message is %d bytes, over the %d byte limit", len(out), MaxMessageBytes)
	}
	return out, nil
}

func hasControl(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool {
		return r < 0x20 || r == 0x7f
	}) >= 0
}

func hasControlExceptTabNL(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool {
		return (r < 0x20 && r != '\t' && r != '\n') || r == 0x7f
	}) >= 0
}

func trimmed(s string) bool {
	return strings.TrimSpace(s) != s
}

func validToken(s, what string, pattern *regexp.Regexp) error {
	if s == "" {
		return fail("%s is empty", what)
	}
	if len(s) > MaxNameBytes {
		return fail("%s is %d bytes, over the %d byte limit", what, len(s), MaxNameBytes)
	}
	if trimmed(s) || hasControl(s) {
		return fail("%s contains whitespace or a control character", what)
	}
	if pattern != nil && !pattern.MatchString(s) {
		return fail("%s %q is not allowed", what, s)
	}
	return nil
}

func validMethod(method string) error {
	if method == "" {
		return fail("method is empty")
	}
	if len(method) > MaxMethodBytes {
		return fail("method is %d bytes, over the %d byte limit", len(method), MaxMethodBytes)
	}
	if trimmed(method) || hasControl(method) {
		return fail("method contains whitespace or a control character")
	}
	return nil
}

func validText(s, what string, allowEmpty bool) error {
	if strings.TrimSpace(s) == "" {
		if allowEmpty && s == "" {
			return nil
		}
		return fail("%s is empty", what)
	}
	if len(s) > MaxTextBytes {
		return fail("%s is %d bytes, over the %d byte limit", what, len(s), MaxTextBytes)
	}
	if hasControl(s) {
		return fail("%s contains a control character", what)
	}
	return nil
}

func paramsShape(raw json.RawMessage) error {
	if len(raw) == 0 {
		return nil
	}
	if err := validateJSON(raw); err != nil {
		return err
	}
	switch bytes.TrimSpace(raw)[0] {
	case '{', '[':
		return nil
	default:
		return errors.New("params must be a JSON object or array")
	}
}

// idPattern is the component-set id grammar.
var idPattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._:-]{0,63}$`)

func validID(s, what string) error {
	if !idPattern.MatchString(s) {
		return fail("%s %q is not an id", what, s)
	}
	return nil
}

func errMissing(key string) error {
	return fmt.Errorf("missing %s", key)
}
