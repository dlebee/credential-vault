package bridge

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"

	"github.com/dlebee/credential-vault/core/ports/releases"
	"github.com/dlebee/credential-vault/core/ports/sealer"
	"github.com/dlebee/credential-vault/core/statemac"
)

// NoTouchIDMessage is what the page shows when this Mac has no usable Touch
// ID (sealer.ErrNoBiometry). It names the cause and does not promise that
// recovery can finish: with Touch ID the only method, it cannot here.
const NoTouchIDMessage = "Touch ID isn't available on this Mac: there is no sensor, none is paired, or no fingerprint is set up. Nothing was changed. " +
	"Choose another unlock method on this page, or set up Touch ID and try again. Your recovery code stays valid."

var (
	errTooLarge  = errors.New("message too large")
	errBadJSON   = errors.New("invalid message")
	errUnknown   = errors.New("unknown field")
	errDuplicate = errors.New("duplicate field")
	errTooDeep   = errors.New("message too nested")
	errBadUTF8   = errors.New("invalid message")
	errTrailing  = errors.New("invalid message")
)

// decodeStrict parses one JSON object into dest. Unknown fields, duplicate
// keys, trailing data, invalid UTF-8, and oversized or deeply nested input
// are refused.
func decodeStrict(raw []byte, dest any) error {
	if len(raw) == 0 {
		return errBadJSON
	}
	if len(raw) > MaxMessageBytes {
		return errTooLarge
	}
	if !utf8.Valid(raw) {
		return errBadUTF8
	}
	if err := checkJSONShape(raw); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	if err := dec.Decode(dest); err != nil {
		return mapDecodeErr(err)
	}
	if dec.More() {
		return errTrailing
	}
	return nil
}

func mapDecodeErr(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	switch {
	case bytes.Contains([]byte(msg), []byte("unknown field")):
		return errUnknown
	default:
		return errBadJSON
	}
}

func checkJSONShape(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := walkValue(dec, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return errTrailing
		}
		return errBadJSON
	}
	return nil
}

func walkValue(dec *json.Decoder, depth int) error {
	tok, err := dec.Token()
	if err != nil {
		return errBadJSON
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			if depth+1 > MaxJSONDepth {
				return errTooDeep
			}
			seen := map[string]struct{}{}
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return errBadJSON
				}
				key, ok := keyTok.(string)
				if !ok {
					return errBadJSON
				}
				if _, dup := seen[key]; dup {
					return errDuplicate
				}
				seen[key] = struct{}{}
				if err := walkValue(dec, depth+1); err != nil {
					return err
				}
			}
			end, err := dec.Token()
			if err != nil {
				return errBadJSON
			}
			if d, ok := end.(json.Delim); !ok || d != '}' {
				return errBadJSON
			}
			return nil
		case '[':
			if depth+1 > MaxJSONDepth {
				return errTooDeep
			}
			for dec.More() {
				if err := walkValue(dec, depth+1); err != nil {
					return err
				}
			}
			end, err := dec.Token()
			if err != nil {
				return errBadJSON
			}
			if d, ok := end.(json.Delim); !ok || d != ']' {
				return errBadJSON
			}
			return nil
		default:
			return errBadJSON
		}
	default:
		return nil
	}
}

func decodeArgs(raw json.RawMessage, dest any) error {
	if len(raw) == 0 || string(raw) == "null" {
		raw = []byte("{}")
	}
	if len(raw) > MaxMessageBytes {
		return errTooLarge
	}
	return decodeStrict(raw, dest)
}

// peekID returns the command id when it can be read, including from a
// message that is otherwise too large to accept.
func peekID(msg []byte) string {
	var req struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(msg, &req); err != nil {
		return ""
	}
	if err := checkMsgID(req.ID); err != nil {
		return ""
	}
	return req.ID
}

func userError(err error) string {
	if err == nil {
		return ""
	}
	switch {
	case errors.Is(err, errTooLarge):
		return "message too large"
	case errors.Is(err, errUnknown):
		return "unknown field"
	case errors.Is(err, errDuplicate):
		return "duplicate field"
	case errors.Is(err, errTooDeep):
		return "message too nested"
	case errors.Is(err, errBadJSON), errors.Is(err, errBadUTF8), errors.Is(err, errTrailing):
		return "invalid message"
	case errors.Is(err, sealer.ErrNoBiometry):
		return NoTouchIDMessage
	case errors.Is(err, sealer.ErrEnclave):
		return shortError(fmt.Errorf("The Secure Enclave on this Mac reported an error, and nothing was changed (%w)", err))
	default:
		return shortError(err)
	}
}

// maxErrorBytes caps an error shown to the page. Long enough for a whole
// sentence of advice; anything longer is cut on a character boundary.
const maxErrorBytes = 400

func shortError(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	// A refused state file says what to do about it; the wrapping
	// ("unlock prod: rules: load prod: ") only pushes that out of the
	// message.
	var refused *statemac.RefusedError
	if errors.As(err, &refused) {
		msg = refused.Error()
	}
	// The same for GitHub's rate limit, which any plugin install can meet.
	var limit *releases.RateLimitError
	if errors.As(err, &limit) {
		msg = limit.Error()
	}
	if msg == "" {
		return "request failed"
	}
	// Drop package prefixes such as "engine: " and "vaults: ".
	for _, p := range []string{"bridge: ", "engine: ", "vaults: ", "installer: ", "rules: ", "audit: ", "egress: ", "mcp: ", "prompt: "} {
		if len(msg) > len(p) && msg[:len(p)] == p {
			msg = msg[len(p):]
			break
		}
	}
	if len(msg) > maxErrorBytes {
		cut := maxErrorBytes
		for cut > 0 && !utf8.RuneStart(msg[cut]) {
			cut--
		}
		msg = msg[:cut] + "…"
	}
	return msg
}

func errf(format string, args ...any) error {
	return fmt.Errorf(format, args...)
}
