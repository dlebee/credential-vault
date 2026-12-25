package protocol

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"math"
	"regexp"
	"strings"
)

// slugPattern matches vault, daemon, and channel names from the manifests:
// a lowercase word such as "prod", "kubed", or "kubectl".
var slugPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

// variableNamePattern matches a manifest variable name such as "hosts".
var variableNamePattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,63}$`)

// DecodeContent decodes a contentBase64 field with standard padded base64.
// The decoded bytes are at most MaxContentBytes.
func DecodeContent(s string) ([]byte, error) {
	if len(s) > MaxMessageBytes {
		return nil, fail("contentBase64 is %d bytes, over the %d byte limit", len(s), MaxMessageBytes)
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, fail("contentBase64: %w", err)
	}
	if len(decoded) > MaxContentBytes {
		return nil, fail("content is %d bytes, over the %d byte limit", len(decoded), MaxContentBytes)
	}
	return decoded, nil
}

func requireBase64(s, what string) error {
	if _, err := DecodeContent(s); err != nil {
		return contextf(err, "%s", what)
	}
	return nil
}

// Channel is one channel endpoint handed to plugin.wasm by start.
// CA, Cert, and Key are file paths. They are all set for a TLS channel and
// all empty for a channel with no client certificate.
type Channel struct {
	// Address is the address on the Mac, such as "https://127.0.0.1:41020"
	// or a unix socket path.
	Address string `json:"address"`
	// CA is the path of the certificate the client uses to trust the port.
	CA string `json:"ca,omitempty"`
	// Cert is the path of the client certificate.
	Cert string `json:"cert,omitempty"`
	// Key is the path of the client private key.
	Key string `json:"key,omitempty"`
}

// Validate checks the address and that the certificate paths are all set or all empty.
func (c Channel) Validate() error {
	if err := validToken(c.Address, "channel address", nil); err != nil {
		return err
	}
	paths := []string{c.CA, c.Cert, c.Key}
	set := 0
	for _, path := range paths {
		if path == "" {
			continue
		}
		set++
		if err := validToken(path, "channel certificate path", nil); err != nil {
			return err
		}
	}
	if set != 0 && set != len(paths) {
		return fail("channel ca, cert, and key must be set together")
	}
	return nil
}

// StartParams is the params object of start.
type StartParams struct {
	// Vault is the vault that just unlocked.
	Vault string `json:"vault"`
	// Channels maps a channel name to the address the app opened for it.
	// An omitted object means the plugin has no channels.
	Channels map[string]Channel `json:"channels"`
	// Variables maps a variable name to the values the user set.
	// An omitted object means the plugin has no variables.
	Variables map[string][]string `json:"variables"`
	// Helper is the absolute path of the app's command-line helper on the
	// Mac, the program the Claude Desktop extension also runs. A plugin may
	// write it into an exported file so a Mac tool can reach the vault, for
	// example Git's gpg.ssh.program. Empty when the app has no helper.
	Helper string `json:"helper,omitempty"`
	// Exports is the absolute folder on the Mac where this plugin's
	// exported files are written, so its view can show real paths.
	Exports string `json:"exports,omitempty"`
}

// drive starts an absolute path on a PC, which the app always writes with
// forward slashes: every tool there reads them, and they need no escaping in
// the files plugins export.
var drive = regexp.MustCompile(`^[A-Za-z]:/[^\\]*$`)

func absolute(p string) bool { return strings.HasPrefix(p, "/") || drive.MatchString(p) }

// Validate checks the vault, each channel, each variable and the helper path.
func (p StartParams) Validate() error {
	if err := validToken(p.Vault, "vault", slugPattern); err != nil {
		return err
	}
	if p.Helper != "" {
		if !absolute(p.Helper) || len(p.Helper) > 1024 || strings.ContainsAny(p.Helper, "\x00\n\r\"'`$") {
			return fail("helper must be an absolute path without quotes, dollar signs or control characters")
		}
	}
	if p.Exports != "" {
		if !absolute(p.Exports) || len(p.Exports) > 1024 || strings.ContainsAny(p.Exports, "\x00\n\r\"'`$") {
			return fail("exports must be an absolute path without quotes, dollar signs or control characters")
		}
	}
	for name, channel := range p.Channels {
		if err := validToken(name, "channel name", slugPattern); err != nil {
			return err
		}
		if err := channel.Validate(); err != nil {
			return contextf(err, "channel %s", name)
		}
	}
	for name, values := range p.Variables {
		if err := validToken(name, "variable name", variableNamePattern); err != nil {
			return err
		}
		if values == nil {
			return fail("variable %s is null", name)
		}
		if len(values) > MaxValueList {
			return fail("variable %s has %d values, over the %d limit", name, len(values), MaxValueList)
		}
		for _, value := range values {
			if err := validShort(value, "variable "+name, MaxValueBytes); err != nil {
				return err
			}
		}
	}
	return nil
}

// MarshalJSON encodes start params. Nil maps are written as empty objects.
func (p StartParams) MarshalJSON() ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	type body struct {
		Vault     string              `json:"vault"`
		Channels  map[string]Channel  `json:"channels"`
		Variables map[string][]string `json:"variables"`
		Helper    string              `json:"helper,omitempty"`
		Exports   string              `json:"exports,omitempty"`
	}
	encoded := body{Vault: p.Vault, Channels: p.Channels, Variables: p.Variables, Helper: p.Helper, Exports: p.Exports}
	if encoded.Channels == nil {
		encoded.Channels = map[string]Channel{}
	}
	if encoded.Variables == nil {
		encoded.Variables = map[string][]string{}
	}
	return marshalValue(encoded)
}

// UnmarshalJSON decodes start params. Unknown fields are refused.
func (p *StartParams) UnmarshalJSON(data []byte) error {
	fields, err := objectFields(data)
	if err != nil {
		return wrap("start params", err)
	}
	if err := unknownFields(fields, "vault", "channels", "variables", "helper", "exports"); err != nil {
		return wrap("start params", err)
	}
	vault, err := requireString(fields, "vault")
	if err != nil {
		return wrap("start params", err)
	}
	channels := map[string]Channel{}
	if raw, ok, err := optionalKey(fields, "channels"); err != nil {
		return wrap("start params", err)
	} else if ok {
		if err := decodeInto(raw, &channels); err != nil {
			return wrap("start channels", err)
		}
		if channels == nil {
			return fail("start channels is null")
		}
	}
	variables := map[string][]string{}
	if raw, ok, err := optionalKey(fields, "variables"); err != nil {
		return wrap("start params", err)
	} else if ok {
		if err := decodeInto(raw, &variables); err != nil {
			return wrap("start variables", err)
		}
		if variables == nil {
			return fail("start variables is null")
		}
	}
	helper := ""
	if raw, ok, err := optionalKey(fields, "helper"); err != nil {
		return wrap("start params", err)
	} else if ok {
		if err := decodeInto(raw, &helper); err != nil {
			return wrap("start helper", err)
		}
	}
	exports := ""
	if raw, ok, err := optionalKey(fields, "exports"); err != nil {
		return wrap("start params", err)
	} else if ok {
		if err := decodeInto(raw, &exports); err != nil {
			return wrap("start exports", err)
		}
	}
	out := StartParams{Vault: vault, Channels: channels, Variables: variables, Helper: helper, Exports: exports}
	if err := out.Validate(); err != nil {
		return err
	}
	*p = out
	return nil
}

// DecodeStartParams decodes and validates start params.
func DecodeStartParams(data json.RawMessage) (StartParams, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return StartParams{}, fail("start params are missing")
	}
	var params StartParams
	if err := json.Unmarshal(data, &params); err != nil {
		return StartParams{}, err
	}
	return params, nil
}

// DecodeStart decodes start params from a request.
func (r Request) DecodeStart() (StartParams, error) {
	if r.Method != MethodStart {
		return StartParams{}, fail("method %q is not %q", r.Method, MethodStart)
	}
	return DecodeStartParams(r.Params)
}

// StartResult is the success result of start: an empty object.
type StartResult struct{}

// Validate accepts the empty start result.
func (StartResult) Validate() error { return nil }

// MarshalJSON encodes {}.
func (StartResult) MarshalJSON() ([]byte, error) { return []byte(`{}`), nil }

// UnmarshalJSON accepts only {}.
func (*StartResult) UnmarshalJSON(data []byte) error { return decodeEmpty(data, "start result") }

// StopParams is the params object of stop. It is an empty object.
// Omitted params mean the same thing.
type StopParams struct{}

// Validate accepts the empty stop params.
func (StopParams) Validate() error { return nil }

// MarshalJSON encodes {}.
func (StopParams) MarshalJSON() ([]byte, error) { return []byte(`{}`), nil }

// UnmarshalJSON accepts only {}.
func (*StopParams) UnmarshalJSON(data []byte) error { return decodeEmpty(data, "stop params") }

// DecodeStopParams decodes stop params. Omitted params are valid.
func DecodeStopParams(data json.RawMessage) (StopParams, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return StopParams{}, nil
	}
	var params StopParams
	if err := json.Unmarshal(data, &params); err != nil {
		return StopParams{}, err
	}
	return params, nil
}

// DecodeStop decodes stop params from a request.
func (r Request) DecodeStop() (StopParams, error) {
	if r.Method != MethodStop {
		return StopParams{}, fail("method %q is not %q", r.Method, MethodStop)
	}
	return DecodeStopParams(r.Params)
}

// StopResult is the success result of stop: an empty object.
type StopResult struct{}

// Validate accepts the empty stop result.
func (StopResult) Validate() error { return nil }

// MarshalJSON encodes {}.
func (StopResult) MarshalJSON() ([]byte, error) { return []byte(`{}`), nil }

// UnmarshalJSON accepts only {}.
func (*StopResult) UnmarshalJSON(data []byte) error { return decodeEmpty(data, "stop result") }

func decodeEmpty(data []byte, what string) error {
	fields, err := objectFields(data)
	if err != nil {
		return wrap(what, err)
	}
	if err := unknownFields(fields); err != nil {
		return wrap(what, err)
	}
	return nil
}

// UIKind is the kind of a ui event sent by the app.
type UIKind string

const (
	// UIOpen means the plugin tab was opened.
	UIOpen UIKind = "open"
	// UIClick means a button was clicked.
	UIClick UIKind = "click"
	// UISubmit means a form was submitted.
	UISubmit UIKind = "submit"
	// UIFile means a file was chosen.
	UIFile UIKind = "file"
	// UISelect means table rows were selected.
	UISelect UIKind = "select"
	// UINotify means a daemon notification arrived. Name is the daemon
	// method and Params is that notification's params object.
	UINotify UIKind = "notify"
	// UIToggle means a switch was flipped. On is its new state.
	UIToggle UIKind = "toggle"
)

// UIParams is the params object of ui.
// Which fields are set depends on Kind.
type UIParams struct {
	// Kind is open, click, submit, file, select, notify, or toggle.
	Kind UIKind `json:"kind"`
	// ID is the component id. Open may omit it. Click, submit, file, and
	// select require it. Notify does not use it.
	ID string `json:"id,omitempty"`
	// Values is the submitted form values. It is set only for submit.
	// An empty map is a form with no fields.
	Values map[string]UIValue `json:"values,omitempty"`
	// Name is the chosen file name for file, or the daemon method for notify.
	Name string `json:"name,omitempty"`
	// ContentBase64 is the chosen file. It is set only for file.
	// A pointer to an empty string is an empty file.
	ContentBase64 *string `json:"contentBase64,omitempty"`
	// Rows is the selected row ids. It is set only for select.
	// An empty list means the selection was cleared.
	Rows []string `json:"rows,omitempty"`
	// Params is the daemon notification params. It is set only for notify
	// and is encoded as "values". An omitted object means {}.
	Params json.RawMessage `json:"-"`
	// On is the switch's new state. It is set only for toggle.
	On *bool `json:"on,omitempty"`
}

// Validate checks the fields that belong to Kind and refuses the others.
func (p UIParams) Validate() error {
	switch p.Kind {
	case UIOpen:
		return p.validateOpen()
	case UIClick:
		return p.validateClick()
	case UISubmit:
		return p.validateSubmit()
	case UIFile:
		return p.validateFile()
	case UISelect:
		return p.validateSelect()
	case UINotify:
		return p.validateNotify()
	case UIToggle:
		return p.validateToggle()
	default:
		return fail("ui kind %q is not one of open, click, submit, file, select, notify, toggle", p.Kind)
	}
}

func (p UIParams) validateToggle() error {
	if err := validID(p.ID, "ui id"); err != nil {
		return err
	}
	if p.On == nil {
		return fail("ui toggle: missing on")
	}
	if err := p.reject(false, false, false, false); err != nil {
		return err
	}
	if len(bytes.TrimSpace(p.Params)) != 0 {
		return fail("ui toggle: unexpected notify params")
	}
	return nil
}

func (p UIParams) validateOpen() error {
	if p.ID != "" {
		if err := validID(p.ID, "ui id"); err != nil {
			return err
		}
	}
	return p.rejectFields(false, false, false, false)
}

func (p UIParams) validateClick() error {
	if err := validID(p.ID, "ui id"); err != nil {
		return err
	}
	return p.rejectFields(false, false, false, false)
}

func (p UIParams) validateSubmit() error {
	if err := validID(p.ID, "ui id"); err != nil {
		return err
	}
	if p.Values == nil {
		return fail("ui submit: missing values")
	}
	if len(p.Values) > MaxValueList {
		return fail("ui submit has %d values, over the %d limit", len(p.Values), MaxValueList)
	}
	for key, value := range p.Values {
		if err := validID(key, "ui value name"); err != nil {
			return err
		}
		if err := value.Validate(); err != nil {
			return contextf(err, "ui value %s", key)
		}
	}
	return p.rejectFields(true, false, false, false)
}

func (p UIParams) validateFile() error {
	if err := validID(p.ID, "ui id"); err != nil {
		return err
	}
	if err := validFileName(p.Name); err != nil {
		return err
	}
	if p.ContentBase64 == nil {
		return fail("ui file: missing contentBase64")
	}
	if err := requireBase64(*p.ContentBase64, "ui file"); err != nil {
		return err
	}
	return p.rejectFields(false, true, true, false)
}

func (p UIParams) validateSelect() error {
	if err := validID(p.ID, "ui id"); err != nil {
		return err
	}
	if p.Rows == nil {
		return fail("ui select: missing rows")
	}
	if len(p.Rows) > MaxRows {
		return fail("ui select has %d rows, over the %d limit", len(p.Rows), MaxRows)
	}
	seen := make(map[string]struct{}, len(p.Rows))
	for _, row := range p.Rows {
		if err := validID(row, "ui row"); err != nil {
			return err
		}
		if _, dup := seen[row]; dup {
			return fail("ui select row %q is repeated", row)
		}
		seen[row] = struct{}{}
	}
	return p.rejectFields(false, false, false, true)
}

func (p UIParams) validateNotify() error {
	if p.ID != "" {
		return fail("ui notify: unexpected id")
	}
	if err := validNotifyName(p.Name); err != nil {
		return err
	}
	if err := p.reject(false, true, false, false); err != nil {
		return err
	}
	if p.Values != nil {
		return fail("ui notify: unexpected form values")
	}
	raw := bytes.TrimSpace(p.Params)
	if len(raw) == 0 {
		return nil
	}
	if raw[0] != '{' {
		return fail("ui notify values must be a JSON object")
	}
	if err := validateJSON(raw); err != nil {
		return wrap("ui notify values", err)
	}
	if len(raw) > MaxMessageBytes {
		return fail("ui notify values are %d bytes, over the %d byte limit", len(raw), MaxMessageBytes)
	}
	return nil
}

func validNotifyName(name string) error {
	if name == "" {
		return fail("ui notify: missing name")
	}
	if len(name) > MaxMethodBytes {
		return fail("ui notify name is %d bytes, over the %d byte limit", len(name), MaxMethodBytes)
	}
	if trimmed(name) || hasControl(name) {
		return fail("ui notify name contains whitespace or a control character")
	}
	return nil
}

// reject refuses payload fields this kind does not use.
// The booleans name the fields that are allowed.
func (p UIParams) reject(values, name, content, rows bool) error {
	if !values && p.Values != nil {
		return fail("ui %s: unexpected values", p.Kind)
	}
	if !name && p.Name != "" {
		return fail("ui %s: unexpected name", p.Kind)
	}
	if !content && p.ContentBase64 != nil {
		return fail("ui %s: unexpected contentBase64", p.Kind)
	}
	if !rows && p.Rows != nil {
		return fail("ui %s: unexpected rows", p.Kind)
	}
	if p.Kind != UIToggle && p.On != nil {
		return fail("ui %s: unexpected on", p.Kind)
	}
	return nil
}

func (p UIParams) rejectFields(values, name, content, rows bool) error {
	if err := p.reject(values, name, content, rows); err != nil {
		return err
	}
	if len(bytes.TrimSpace(p.Params)) != 0 {
		return fail("ui %s: unexpected notify params", p.Kind)
	}
	return nil
}

// MarshalJSON encodes only the fields that belong to the kind.
func (p UIParams) MarshalJSON() ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	fields := make(map[string]json.RawMessage, 6)
	kind, err := marshalValue(string(p.Kind))
	if err != nil {
		return nil, err
	}
	fields["kind"] = kind
	if p.ID != "" {
		raw, err := marshalValue(p.ID)
		if err != nil {
			return nil, err
		}
		fields["id"] = raw
	}
	if p.Values != nil {
		raw, err := marshalValue(p.Values)
		if err != nil {
			return nil, err
		}
		fields["values"] = raw
	}
	if p.Name != "" {
		raw, err := marshalValue(p.Name)
		if err != nil {
			return nil, err
		}
		fields["name"] = raw
	}
	if p.ContentBase64 != nil {
		raw, err := marshalValue(*p.ContentBase64)
		if err != nil {
			return nil, err
		}
		fields["contentBase64"] = raw
	}
	if p.Rows != nil {
		raw, err := marshalValue(p.Rows)
		if err != nil {
			return nil, err
		}
		fields["rows"] = raw
	}
	if p.On != nil {
		raw, err := marshalValue(*p.On)
		if err != nil {
			return nil, err
		}
		fields["on"] = raw
	}
	if p.Kind == UINotify {
		raw := bytes.TrimSpace(p.Params)
		if len(raw) == 0 {
			raw = []byte(`{}`)
		}
		fields["values"] = json.RawMessage(append([]byte(nil), raw...))
	}
	return marshalValue(fields)
}

// UnmarshalJSON decodes a ui event. Unknown fields are refused.
func (p *UIParams) UnmarshalJSON(data []byte) error {
	fields, err := objectFields(data)
	if err != nil {
		return wrap("ui params", err)
	}
	if err := unknownFields(fields, "kind", "id", "values", "name", "contentBase64", "rows", "on"); err != nil {
		return wrap("ui params", err)
	}
	kind, err := requireString(fields, "kind")
	if err != nil {
		return wrap("ui params", err)
	}
	out := UIParams{Kind: UIKind(kind)}
	if raw, ok, err := optionalKey(fields, "id"); err != nil {
		return wrap("ui params", err)
	} else if ok {
		if err := json.Unmarshal(raw, &out.ID); err != nil {
			return wrap("ui id", err)
		}
	}
	if raw, ok, err := optionalKey(fields, "values"); err != nil {
		return wrap("ui params", err)
	} else if ok {
		if out.Kind == UINotify {
			if len(bytes.TrimSpace(raw)) == 0 || bytes.TrimSpace(raw)[0] != '{' {
				return fail("ui notify values must be a JSON object")
			}
			out.Params = cloneRaw(raw)
		} else {
			values := map[string]UIValue{}
			if err := decodeInto(raw, &values); err != nil {
				return wrap("ui values", err)
			}
			if values == nil {
				return fail("ui values is null")
			}
			out.Values = values
		}
	}
	if raw, ok, err := optionalKey(fields, "name"); err != nil {
		return wrap("ui params", err)
	} else if ok {
		if err := json.Unmarshal(raw, &out.Name); err != nil {
			return wrap("ui name", err)
		}
	}
	if raw, ok, err := optionalKey(fields, "contentBase64"); err != nil {
		return wrap("ui params", err)
	} else if ok {
		var content string
		if err := json.Unmarshal(raw, &content); err != nil {
			return wrap("ui contentBase64", err)
		}
		out.ContentBase64 = &content
	}
	if raw, ok, err := optionalKey(fields, "on"); err != nil {
		return wrap("ui params", err)
	} else if ok {
		var on bool
		if err := json.Unmarshal(raw, &on); err != nil {
			return wrap("ui on", err)
		}
		out.On = &on
	}
	if raw, ok, err := optionalKey(fields, "rows"); err != nil {
		return wrap("ui params", err)
	} else if ok {
		rows := []string{}
		if err := decodeInto(raw, &rows); err != nil {
			return wrap("ui rows", err)
		}
		if rows == nil {
			return fail("ui rows is null")
		}
		out.Rows = rows
	}
	if err := out.Validate(); err != nil {
		return err
	}
	*p = out
	return nil
}

// DecodeUIParams decodes and validates ui params.
func DecodeUIParams(data json.RawMessage) (UIParams, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return UIParams{}, fail("ui params are missing")
	}
	var params UIParams
	if err := json.Unmarshal(data, &params); err != nil {
		return UIParams{}, err
	}
	return params, nil
}

// DecodeUI decodes ui params from a request.
func (r Request) DecodeUI() (UIParams, error) {
	if r.Method != MethodUI {
		return UIParams{}, fail("method %q is not %q", r.Method, MethodUI)
	}
	return DecodeUIParams(r.Params)
}

type valueKind uint8

const (
	valueUnset valueKind = iota
	valueString
	valueNumber
	valueList
)

// UIValue is one submitted form value: a string, a JSON number, or a list of strings.
type UIValue struct {
	kind   valueKind
	text   string
	number string
	list   []string
}

// NewStringValue returns a string form value. An empty string is a cleared field.
func NewStringValue(s string) (UIValue, error) {
	if err := validUIString(s); err != nil {
		return UIValue{}, err
	}
	return UIValue{kind: valueString, text: s}, nil
}

// NewNumberValue returns a numeric form value. text is a JSON number such as "2" or "2.5".
func NewNumberValue(text string) (UIValue, error) {
	if text == "" || len(text) > 64 || strings.TrimSpace(text) != text {
		return UIValue{}, fail("ui number is invalid")
	}
	dec := json.NewDecoder(strings.NewReader(text))
	dec.UseNumber()
	var num json.Number
	if err := dec.Decode(&num); err != nil {
		return UIValue{}, fail("ui number: %w", err)
	}
	if dec.More() {
		return UIValue{}, fail("ui number is invalid")
	}
	f, err := num.Float64()
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return UIValue{}, fail("ui number is invalid")
	}
	return UIValue{kind: valueNumber, number: num.String()}, nil
}

// NewStringsValue returns a list form value. The list may be empty and is copied.
func NewStringsValue(list []string) (UIValue, error) {
	if list == nil {
		return UIValue{}, fail("ui value list is null")
	}
	if len(list) > MaxValueList {
		return UIValue{}, fail("ui value list has %d items, over the %d limit", len(list), MaxValueList)
	}
	copied := make([]string, len(list))
	for i, item := range list {
		if err := validUIString(item); err != nil {
			return UIValue{}, err
		}
		copied[i] = item
	}
	return UIValue{kind: valueList, list: copied}, nil
}

// Text returns the string value.
func (v UIValue) Text() (string, bool) {
	if v.kind != valueString {
		return "", false
	}
	return v.text, true
}

// Number returns the JSON number text, such as "2" or "2.5".
func (v UIValue) Number() (string, bool) {
	if v.kind != valueNumber {
		return "", false
	}
	return v.number, true
}

// Strings returns a copy of the list value.
func (v UIValue) Strings() ([]string, bool) {
	if v.kind != valueList {
		return nil, false
	}
	out := make([]string, len(v.list))
	copy(out, v.list)
	return out, true
}

// Validate checks that the value is one string, one finite number, or a list of strings.
func (v UIValue) Validate() error {
	switch v.kind {
	case valueString:
		_, err := NewStringValue(v.text)
		return err
	case valueNumber:
		_, err := NewNumberValue(v.number)
		return err
	case valueList:
		_, err := NewStringsValue(v.list)
		return err
	default:
		return fail("ui value is empty")
	}
}

// MarshalJSON encodes the bare JSON value.
func (v UIValue) MarshalJSON() ([]byte, error) {
	if err := v.Validate(); err != nil {
		return nil, err
	}
	switch v.kind {
	case valueString:
		return marshalValue(v.text)
	case valueNumber:
		return []byte(v.number), nil
	case valueList:
		return marshalValue(v.list)
	default:
		return nil, fail("ui value is empty")
	}
}

// UnmarshalJSON decodes a string, a number, or a list of strings.
func (v *UIValue) UnmarshalJSON(data []byte) error {
	if err := validateJSON(data); err != nil {
		return wrap("ui value", err)
	}
	text := bytes.TrimSpace(data)
	switch text[0] {
	case '"':
		var s string
		if err := json.Unmarshal(text, &s); err != nil {
			return wrap("ui value", err)
		}
		parsed, err := NewStringValue(s)
		if err != nil {
			return err
		}
		*v = parsed
	case '[':
		list := []string{}
		if err := decodeInto(text, &list); err != nil {
			return wrap("ui value", err)
		}
		if list == nil {
			return fail("ui value list is null")
		}
		parsed, err := NewStringsValue(list)
		if err != nil {
			return err
		}
		*v = parsed
	case '{', 't', 'f', 'n':
		return fail("ui value must be a string, a number, or a list of strings")
	default:
		parsed, err := NewNumberValue(string(text))
		if err != nil {
			return err
		}
		*v = parsed
	}
	return nil
}

func validFileName(name string) error {
	if name == "" || name == "." || name == ".." {
		return fail("ui file name is empty")
	}
	if len(name) > 255 {
		return fail("ui file name is %d bytes, over the 255 byte limit", len(name))
	}
	if strings.ContainsAny(name, "/\\\x00") || hasControl(name) || trimmed(name) {
		return fail("ui file name contains a separator or a control character")
	}
	return nil
}

func validShort(s, what string, max int) error {
	if strings.TrimSpace(s) == "" {
		return fail("%s is empty", what)
	}
	if len(s) > max {
		return fail("%s is %d bytes, over the %d byte limit", what, len(s), max)
	}
	if hasControl(s) {
		return fail("%s contains a control character", what)
	}
	return nil
}

func validUIString(s string) error {
	if len(s) > MaxValueBytes {
		return fail("ui value is %d bytes, over the %d byte limit", len(s), MaxValueBytes)
	}
	if hasControl(s) {
		return fail("ui value contains a control character")
	}
	return nil
}

// UIResult is the success result of ui: a component tree, kept as JSON.
// The component set validates the tree. This type only checks that it is a JSON object.
type UIResult struct {
	// Tree is the component tree.
	Tree json.RawMessage
}

// Validate checks that the tree is one JSON object.
func (r UIResult) Validate() error {
	raw := bytes.TrimSpace(r.Tree)
	if len(raw) == 0 || raw[0] != '{' {
		return fail("ui result must be a JSON object")
	}
	if err := validateJSON(raw); err != nil {
		return wrap("ui result", err)
	}
	return nil
}

// MarshalJSON encodes the tree itself, not an object wrapped around it.
func (r UIResult) MarshalJSON() ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	return append([]byte(nil), bytes.TrimSpace(r.Tree)...), nil
}

// UnmarshalJSON accepts one JSON object.
func (r *UIResult) UnmarshalJSON(data []byte) error {
	out := UIResult{Tree: cloneRaw(data)}
	if err := out.Validate(); err != nil {
		return err
	}
	*r = out
	return nil
}

// MergeParams is the params object of merge.
// Files maps a vault name to that vault's export, base64-encoded.
type MergeParams struct {
	Files map[string]string `json:"files"`
}

// Validate checks each vault name and each base64 body.
func (p MergeParams) Validate() error {
	if p.Files == nil {
		return fail("merge files are missing")
	}
	for vault, content := range p.Files {
		if err := validToken(vault, "merge vault", slugPattern); err != nil {
			return err
		}
		if err := requireBase64(content, "merge file "+vault); err != nil {
			return err
		}
	}
	return nil
}

// MarshalJSON encodes merge params.
func (p MergeParams) MarshalJSON() ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	type body struct {
		Files map[string]string `json:"files"`
	}
	return marshalValue(body{Files: p.Files})
}

// UnmarshalJSON decodes merge params. Unknown fields are refused.
func (p *MergeParams) UnmarshalJSON(data []byte) error {
	fields, err := objectFields(data)
	if err != nil {
		return wrap("merge params", err)
	}
	if err := unknownFields(fields, "files"); err != nil {
		return wrap("merge params", err)
	}
	raw, err := requireKey(fields, "files")
	if err != nil {
		return wrap("merge params", err)
	}
	files := map[string]string{}
	if err := decodeInto(raw, &files); err != nil {
		return wrap("merge files", err)
	}
	if files == nil {
		return fail("merge files is null")
	}
	out := MergeParams{Files: files}
	if err := out.Validate(); err != nil {
		return err
	}
	*p = out
	return nil
}

// DecodeMergeParams decodes and validates merge params.
func DecodeMergeParams(data json.RawMessage) (MergeParams, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return MergeParams{}, fail("merge params are missing")
	}
	var params MergeParams
	if err := json.Unmarshal(data, &params); err != nil {
		return MergeParams{}, err
	}
	return params, nil
}

// DecodeMerge decodes merge params from a request.
func (r Request) DecodeMerge() (MergeParams, error) {
	if r.Method != MethodMerge {
		return MergeParams{}, fail("method %q is not %q", r.Method, MethodMerge)
	}
	return DecodeMergeParams(r.Params)
}

// MergeResult is the success result of merge.
type MergeResult struct {
	// ContentBase64 is the shared file the app writes.
	ContentBase64 string `json:"contentBase64"`
}

// Validate checks the base64 body. An empty string is an empty file.
func (r MergeResult) Validate() error {
	return requireBase64(r.ContentBase64, "merge result")
}

// MarshalJSON encodes the merge result.
func (r MergeResult) MarshalJSON() ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	type body struct {
		ContentBase64 string `json:"contentBase64"`
	}
	return marshalValue(body{ContentBase64: r.ContentBase64})
}

// UnmarshalJSON decodes a merge result. Unknown fields are refused.
func (r *MergeResult) UnmarshalJSON(data []byte) error {
	fields, err := objectFields(data)
	if err != nil {
		return wrap("merge result", err)
	}
	if err := unknownFields(fields, "contentBase64"); err != nil {
		return wrap("merge result", err)
	}
	content, err := requireString(fields, "contentBase64")
	if err != nil {
		return wrap("merge result", err)
	}
	out := MergeResult{ContentBase64: content}
	if err := out.Validate(); err != nil {
		return err
	}
	*r = out
	return nil
}

// CheckAppRequest reports whether r is a method the app calls, with valid params.
func CheckAppRequest(r Request) error {
	if err := r.Validate(); err != nil {
		return err
	}
	switch r.Method {
	case MethodStart:
		_, err := r.DecodeStart()
		return err
	case MethodStop:
		_, err := r.DecodeStop()
		return err
	case MethodUI:
		_, err := r.DecodeUI()
		return err
	case MethodMerge:
		_, err := r.DecodeMerge()
		return err
	default:
		return fail("method %q is not called by the app", r.Method)
	}
}
