package protocol

import (
	"bytes"
	"encoding/json"
	"strings"
)

// DaemonParams is the params object of daemon.
// Call is a complete JSON-RPC request for that daemon. The daemon's own
// methods are the plugin author's; this package does not name them.
type DaemonParams struct {
	// Daemon is the daemon name from the manifest, such as "kubed".
	Daemon string `json:"daemon"`
	// Call is the request the app forwards to that daemon.
	Call Request `json:"call"`
}

// Validate checks the daemon name and the inner request.
func (p DaemonParams) Validate() error {
	if err := validToken(p.Daemon, "daemon", slugPattern); err != nil {
		return err
	}
	if err := p.Call.Validate(); err != nil {
		return contextf(err, "daemon call")
	}
	return nil
}

// MarshalJSON encodes daemon params.
func (p DaemonParams) MarshalJSON() ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	type body struct {
		Daemon string  `json:"daemon"`
		Call   Request `json:"call"`
	}
	return marshalValue(body{Daemon: p.Daemon, Call: p.Call})
}

// UnmarshalJSON decodes daemon params. Unknown fields are refused.
func (p *DaemonParams) UnmarshalJSON(data []byte) error {
	fields, err := objectFields(data)
	if err != nil {
		return wrap("daemon params", err)
	}
	if err := unknownFields(fields, "daemon", "call"); err != nil {
		return wrap("daemon params", err)
	}
	name, err := requireString(fields, "daemon")
	if err != nil {
		return wrap("daemon params", err)
	}
	raw, err := requireKey(fields, "call")
	if err != nil {
		return wrap("daemon params", err)
	}
	var call Request
	if err := json.Unmarshal(raw, &call); err != nil {
		return contextf(err, "daemon call")
	}
	out := DaemonParams{Daemon: name, Call: call}
	if err := out.Validate(); err != nil {
		return err
	}
	*p = out
	return nil
}

// DecodeDaemonParams decodes and validates daemon params.
func DecodeDaemonParams(data json.RawMessage) (DaemonParams, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return DaemonParams{}, fail("daemon params are missing")
	}
	var params DaemonParams
	if err := json.Unmarshal(data, &params); err != nil {
		return DaemonParams{}, err
	}
	return params, nil
}

// DecodeDaemon decodes daemon params from a request.
func (r Request) DecodeDaemon() (DaemonParams, error) {
	if r.Method != MethodDaemon {
		return DaemonParams{}, fail("method %q is not %q", r.Method, MethodDaemon)
	}
	return DecodeDaemonParams(r.Params)
}

// DaemonResult is the success result of daemon: the daemon's JSON result,
// unchanged. Any JSON value is allowed, including null.
type DaemonResult struct {
	// Value is the daemon's result.
	Value json.RawMessage
}

// Validate checks that the result is one JSON value.
func (r DaemonResult) Validate() error {
	if len(bytes.TrimSpace(r.Value)) == 0 {
		return fail("daemon result is missing")
	}
	if err := validateJSON(r.Value); err != nil {
		return wrap("daemon result", err)
	}
	return nil
}

// MarshalJSON encodes the daemon result itself.
func (r DaemonResult) MarshalJSON() ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	return append([]byte(nil), bytes.TrimSpace(r.Value)...), nil
}

// UnmarshalJSON accepts one JSON value.
func (r *DaemonResult) UnmarshalJSON(data []byte) error {
	out := DaemonResult{Value: cloneRaw(data)}
	if err := out.Validate(); err != nil {
		return err
	}
	*r = out
	return nil
}

// ExportParams is the params object of export.
type ExportParams struct {
	// Name is a relative path under the plugin's export directory,
	// such as "kube/prod.config".
	Name string `json:"name"`
	// ContentBase64 is the file body. An empty string is an empty file.
	ContentBase64 string `json:"contentBase64"`
}

// Validate checks the relative path and the base64 body.
func (p ExportParams) Validate() error {
	if err := validExportName(p.Name); err != nil {
		return err
	}
	return requireBase64(p.ContentBase64, "export")
}

// MarshalJSON encodes export params.
func (p ExportParams) MarshalJSON() ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	type body struct {
		Name          string `json:"name"`
		ContentBase64 string `json:"contentBase64"`
	}
	return marshalValue(body{Name: p.Name, ContentBase64: p.ContentBase64})
}

// UnmarshalJSON decodes export params. Unknown fields are refused.
func (p *ExportParams) UnmarshalJSON(data []byte) error {
	fields, err := objectFields(data)
	if err != nil {
		return wrap("export params", err)
	}
	if err := unknownFields(fields, "name", "contentBase64"); err != nil {
		return wrap("export params", err)
	}
	name, err := requireString(fields, "name")
	if err != nil {
		return wrap("export params", err)
	}
	content, err := requireString(fields, "contentBase64")
	if err != nil {
		return wrap("export params", err)
	}
	out := ExportParams{Name: name, ContentBase64: content}
	if err := out.Validate(); err != nil {
		return err
	}
	*p = out
	return nil
}

// DecodeExportParams decodes and validates export params.
func DecodeExportParams(data json.RawMessage) (ExportParams, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return ExportParams{}, fail("export params are missing")
	}
	var params ExportParams
	if err := json.Unmarshal(data, &params); err != nil {
		return ExportParams{}, err
	}
	return params, nil
}

// DecodeExport decodes export params from a request.
func (r Request) DecodeExport() (ExportParams, error) {
	if r.Method != MethodExport {
		return ExportParams{}, fail("method %q is not %q", r.Method, MethodExport)
	}
	return DecodeExportParams(r.Params)
}

// ExportResult is the success result of export: an empty object.
type ExportResult struct{}

// Validate accepts the empty export result.
func (ExportResult) Validate() error { return nil }

// MarshalJSON encodes {}.
func (ExportResult) MarshalJSON() ([]byte, error) { return []byte(`{}`), nil }

// UnmarshalJSON accepts only {}.
func (*ExportResult) UnmarshalJSON(data []byte) error { return decodeEmpty(data, "export result") }

func validExportName(name string) error {
	if name == "" {
		return fail("export name is empty")
	}
	if len(name) > MaxNameBytes {
		return fail("export name is %d bytes, over the %d byte limit", len(name), MaxNameBytes)
	}
	if strings.HasPrefix(name, "/") || strings.HasPrefix(name, "~") {
		return fail("export name must be a relative path")
	}
	if hasControl(name) || strings.ContainsAny(name, "\\\x00 ") || trimmed(name) {
		return fail("export name contains whitespace or a control character")
	}
	for _, part := range strings.Split(name, "/") {
		if part == "" || part == "." || part == ".." {
			return fail("export name %q is not a relative path", name)
		}
	}
	return nil
}

// AskHostParams is the params object of askHost.
type AskHostParams struct {
	// Host is a concrete host or host:port. It is not a URL and not a wildcard.
	Host string `json:"host"`
	// Reason is shown in the approval dialog.
	Reason string `json:"reason"`
}

// Validate checks the host and the reason.
func (p AskHostParams) Validate() error {
	if err := validHost(p.Host); err != nil {
		return err
	}
	return validText(p.Reason, "askHost reason", false)
}

// MarshalJSON encodes askHost params.
func (p AskHostParams) MarshalJSON() ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	type body struct {
		Host   string `json:"host"`
		Reason string `json:"reason"`
	}
	return marshalValue(body{Host: p.Host, Reason: p.Reason})
}

// UnmarshalJSON decodes askHost params. Unknown fields are refused.
func (p *AskHostParams) UnmarshalJSON(data []byte) error {
	fields, err := objectFields(data)
	if err != nil {
		return wrap("askHost params", err)
	}
	if err := unknownFields(fields, "host", "reason"); err != nil {
		return wrap("askHost params", err)
	}
	host, err := requireString(fields, "host")
	if err != nil {
		return wrap("askHost params", err)
	}
	reason, err := requireString(fields, "reason")
	if err != nil {
		return wrap("askHost params", err)
	}
	out := AskHostParams{Host: host, Reason: reason}
	if err := out.Validate(); err != nil {
		return err
	}
	*p = out
	return nil
}

// DecodeAskHostParams decodes and validates askHost params.
func DecodeAskHostParams(data json.RawMessage) (AskHostParams, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return AskHostParams{}, fail("askHost params are missing")
	}
	var params AskHostParams
	if err := json.Unmarshal(data, &params); err != nil {
		return AskHostParams{}, err
	}
	return params, nil
}

// DecodeAskHost decodes askHost params from a request.
func (r Request) DecodeAskHost() (AskHostParams, error) {
	if r.Method != MethodAskHost {
		return AskHostParams{}, fail("method %q is not %q", r.Method, MethodAskHost)
	}
	return DecodeAskHostParams(r.Params)
}

// AddToolParams is the params object of addTool.
type AddToolParams struct {
	// Tool is the optional tool name from the plugin manifest, such as "kubelogin".
	Tool string `json:"tool"`
}

// Validate checks the tool name.
func (p AddToolParams) Validate() error {
	return validToken(p.Tool, "addTool tool", slugPattern)
}

// MarshalJSON encodes addTool params.
func (p AddToolParams) MarshalJSON() ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	type body struct {
		Tool string `json:"tool"`
	}
	return marshalValue(body{Tool: p.Tool})
}

// UnmarshalJSON decodes addTool params. Unknown fields are refused.
func (p *AddToolParams) UnmarshalJSON(data []byte) error {
	fields, err := objectFields(data)
	if err != nil {
		return wrap("addTool params", err)
	}
	if err := unknownFields(fields, "tool"); err != nil {
		return wrap("addTool params", err)
	}
	tool, err := requireString(fields, "tool")
	if err != nil {
		return wrap("addTool params", err)
	}
	out := AddToolParams{Tool: tool}
	if err := out.Validate(); err != nil {
		return err
	}
	*p = out
	return nil
}

// DecodeAddToolParams decodes and validates addTool params.
func DecodeAddToolParams(data json.RawMessage) (AddToolParams, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return AddToolParams{}, fail("addTool params are missing")
	}
	var params AddToolParams
	if err := json.Unmarshal(data, &params); err != nil {
		return AddToolParams{}, err
	}
	return params, nil
}

// DecodeAddTool decodes addTool params from a request.
func (r Request) DecodeAddTool() (AddToolParams, error) {
	if r.Method != MethodAddTool {
		return AddToolParams{}, fail("method %q is not %q", r.Method, MethodAddTool)
	}
	return DecodeAddToolParams(r.Params)
}

// DecodeRemoveTool decodes removeTool params from a request. They have the
// same shape as addTool's: the optional tool's name.
func (r Request) DecodeRemoveTool() (AddToolParams, error) {
	if r.Method != MethodRemoveTool {
		return AddToolParams{}, fail("method %q is not %q", r.Method, MethodRemoveTool)
	}
	return DecodeAddToolParams(r.Params)
}

// AddToolResult is the success result of addTool: an empty object.
type AddToolResult struct{}

// Validate accepts the empty addTool result.
func (AddToolResult) Validate() error { return nil }

// MarshalJSON encodes {}.
func (AddToolResult) MarshalJSON() ([]byte, error) { return []byte(`{}`), nil }

// UnmarshalJSON accepts only {}.
func (*AddToolResult) UnmarshalJSON(data []byte) error {
	return decodeEmpty(data, "addTool result")
}

// AskHostResult is the success result of askHost: an empty object.
// The user approved the host. A refusal is an error response, not a result.
type AskHostResult struct{}

// Validate accepts the empty askHost result.
func (AskHostResult) Validate() error { return nil }

// MarshalJSON encodes {}.
func (AskHostResult) MarshalJSON() ([]byte, error) { return []byte(`{}`), nil }

// UnmarshalJSON accepts only {}.
func (*AskHostResult) UnmarshalJSON(data []byte) error {
	return decodeEmpty(data, "askHost result")
}

func validHost(host string) error {
	if host == "" {
		return fail("askHost host is empty")
	}
	if len(host) > MaxNameBytes {
		return fail("askHost host is %d bytes, over the %d byte limit", len(host), MaxNameBytes)
	}
	if trimmed(host) || hasControl(host) || strings.ContainsAny(host, " /\\@?#") || strings.Contains(host, "://") {
		return fail("askHost host %q is not a host", host)
	}
	if strings.Contains(host, "*") {
		return fail("askHost host must be a concrete address")
	}
	return nil
}

// StoreOp is the operation of a store request.
type StoreOp string

const (
	// StoreGet reads one setting.
	StoreGet StoreOp = "get"
	// StoreSet writes one setting.
	StoreSet StoreOp = "set"
	// StoreDelete removes one setting.
	StoreDelete StoreOp = "delete"
)

// StoreParams is the params object of store.
type StoreParams struct {
	// Op is get, set, or delete.
	Op StoreOp `json:"op"`
	// Key is the setting name.
	Key string `json:"key"`
	// Value is the setting body. It is set only for set, and may be empty.
	Value *string `json:"value,omitempty"`
}

// Validate checks the operation, the key, and whether value belongs to that operation.
func (p StoreParams) Validate() error {
	switch p.Op {
	case StoreGet, StoreDelete:
		if p.Value != nil {
			return fail("store %s: unexpected value", p.Op)
		}
	case StoreSet:
		if p.Value == nil {
			return fail("store set: missing value")
		}
		if len(*p.Value) > MaxStoreValueBytes {
			return fail("store value is %d bytes, over the %d byte limit", len(*p.Value), MaxStoreValueBytes)
		}
		if hasControlExceptTabNL(*p.Value) {
			return fail("store value contains a control character")
		}
	default:
		return fail("store op %q is not one of get, set, delete", p.Op)
	}
	if err := validID(p.Key, "store key"); err != nil {
		return err
	}
	return nil
}

// MarshalJSON encodes store params. value is written only for set.
func (p StoreParams) MarshalJSON() ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	fields := map[string]json.RawMessage{}
	op, err := marshalValue(string(p.Op))
	if err != nil {
		return nil, err
	}
	key, err := marshalValue(p.Key)
	if err != nil {
		return nil, err
	}
	fields["op"] = op
	fields["key"] = key
	if p.Op == StoreSet {
		raw, err := marshalValue(*p.Value)
		if err != nil {
			return nil, err
		}
		fields["value"] = raw
	}
	return marshalValue(fields)
}

// UnmarshalJSON decodes store params. Unknown fields are refused.
func (p *StoreParams) UnmarshalJSON(data []byte) error {
	fields, err := objectFields(data)
	if err != nil {
		return wrap("store params", err)
	}
	if err := unknownFields(fields, "op", "key", "value"); err != nil {
		return wrap("store params", err)
	}
	op, err := requireString(fields, "op")
	if err != nil {
		return wrap("store params", err)
	}
	key, err := requireString(fields, "key")
	if err != nil {
		return wrap("store params", err)
	}
	out := StoreParams{Op: StoreOp(op), Key: key}
	if raw, ok, err := optionalKey(fields, "value"); err != nil {
		return wrap("store params", err)
	} else if ok {
		var value string
		if err := json.Unmarshal(raw, &value); err != nil {
			return wrap("store value", err)
		}
		out.Value = &value
	}
	if err := out.Validate(); err != nil {
		return err
	}
	*p = out
	return nil
}

// DecodeStoreParams decodes and validates store params.
func DecodeStoreParams(data json.RawMessage) (StoreParams, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return StoreParams{}, fail("store params are missing")
	}
	var params StoreParams
	if err := json.Unmarshal(data, &params); err != nil {
		return StoreParams{}, err
	}
	return params, nil
}

// DecodeStore decodes store params from a request.
func (r Request) DecodeStore() (StoreParams, error) {
	if r.Method != MethodStore {
		return StoreParams{}, fail("method %q is not %q", r.Method, MethodStore)
	}
	return DecodeStoreParams(r.Params)
}

// StoreResult is the success result of store.
// Get sets Value. Set and delete leave it nil, which encodes as {}.
type StoreResult struct {
	// Value is the stored string. It is nil when the operation was not get.
	Value *string `json:"value,omitempty"`
}

// Validate checks the value length when a value is present.
func (r StoreResult) Validate() error {
	if r.Value == nil {
		return nil
	}
	if len(*r.Value) > MaxStoreValueBytes {
		return fail("store value is %d bytes, over the %d byte limit", len(*r.Value), MaxStoreValueBytes)
	}
	if hasControlExceptTabNL(*r.Value) {
		return fail("store value contains a control character")
	}
	return nil
}

// MarshalJSON encodes {"value":...} or {}.
func (r StoreResult) MarshalJSON() ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	if r.Value == nil {
		return []byte(`{}`), nil
	}
	type body struct {
		Value string `json:"value"`
	}
	return marshalValue(body{Value: *r.Value})
}

// UnmarshalJSON decodes a store result. Unknown fields are refused.
func (r *StoreResult) UnmarshalJSON(data []byte) error {
	fields, err := objectFields(data)
	if err != nil {
		return wrap("store result", err)
	}
	if err := unknownFields(fields, "value"); err != nil {
		return wrap("store result", err)
	}
	out := StoreResult{}
	if raw, ok, err := optionalKey(fields, "value"); err != nil {
		return wrap("store result", err)
	} else if ok {
		var value string
		if err := json.Unmarshal(raw, &value); err != nil {
			return wrap("store result", err)
		}
		out.Value = &value
	}
	if err := out.Validate(); err != nil {
		return err
	}
	*r = out
	return nil
}

// AuditParams is the params object of an audit notification.
type AuditParams struct {
	// Event is a one-line description, such as "added cluster aks-prod".
	Event string `json:"event"`
	// Fields is extra string data. An omitted object means none.
	Fields map[string]string `json:"fields"`
}

// Validate checks the event and each field.
func (p AuditParams) Validate() error {
	if err := validText(p.Event, "audit event", false); err != nil {
		return err
	}
	for key, value := range p.Fields {
		if err := validID(key, "audit field"); err != nil {
			return err
		}
		if err := validText(value, "audit field "+key, false); err != nil {
			return err
		}
	}
	return nil
}

// MarshalJSON encodes audit params. A nil field map is written as {}.
func (p AuditParams) MarshalJSON() ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	fields := p.Fields
	if fields == nil {
		fields = map[string]string{}
	}
	type body struct {
		Event  string            `json:"event"`
		Fields map[string]string `json:"fields"`
	}
	return marshalValue(body{Event: p.Event, Fields: fields})
}

// UnmarshalJSON decodes audit params. Unknown fields are refused.
func (p *AuditParams) UnmarshalJSON(data []byte) error {
	fields, err := objectFields(data)
	if err != nil {
		return wrap("audit params", err)
	}
	if err := unknownFields(fields, "event", "fields"); err != nil {
		return wrap("audit params", err)
	}
	event, err := requireString(fields, "event")
	if err != nil {
		return wrap("audit params", err)
	}
	extra := map[string]string{}
	if raw, ok, err := optionalKey(fields, "fields"); err != nil {
		return wrap("audit params", err)
	} else if ok {
		if err := decodeInto(raw, &extra); err != nil {
			return wrap("audit fields", err)
		}
		if extra == nil {
			return fail("audit fields is null")
		}
	}
	out := AuditParams{Event: event, Fields: extra}
	if err := out.Validate(); err != nil {
		return err
	}
	*p = out
	return nil
}

// DecodeAuditParams decodes and validates audit params.
func DecodeAuditParams(data json.RawMessage) (AuditParams, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return AuditParams{}, fail("audit params are missing")
	}
	var params AuditParams
	if err := json.Unmarshal(data, &params); err != nil {
		return AuditParams{}, err
	}
	return params, nil
}

// DecodeAudit decodes audit params from a notification.
func (n Notification) DecodeAudit() (AuditParams, error) {
	if n.Method != MethodAudit {
		return AuditParams{}, fail("method %q is not %q", n.Method, MethodAudit)
	}
	return DecodeAuditParams(n.Params)
}

// LogLevel is the level of a log notification.
type LogLevel string

const (
	// LevelDebug is a debug log line.
	LevelDebug LogLevel = "debug"
	// LevelInfo is an informational log line.
	LevelInfo LogLevel = "info"
	// LevelWarn is a warning log line.
	LevelWarn LogLevel = "warn"
	// LevelError is an error log line.
	LevelError LogLevel = "error"
)

// LogParams is the params object of a log notification.
type LogParams struct {
	// Level is debug, info, warn, or error.
	Level LogLevel `json:"level"`
	// Message is the log line. Newlines are allowed.
	Message string `json:"message"`
}

// Validate checks the level and the message.
func (p LogParams) Validate() error {
	switch p.Level {
	case LevelDebug, LevelInfo, LevelWarn, LevelError:
	default:
		return fail("log level %q is not one of debug, info, warn, error", p.Level)
	}
	if strings.TrimSpace(p.Message) == "" {
		return fail("log message is empty")
	}
	if len(p.Message) > MaxTextBytes {
		return fail("log message is %d bytes, over the %d byte limit", len(p.Message), MaxTextBytes)
	}
	if hasControlExceptTabNL(p.Message) {
		return fail("log message contains a control character")
	}
	return nil
}

// MarshalJSON encodes log params.
func (p LogParams) MarshalJSON() ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	type body struct {
		Level   LogLevel `json:"level"`
		Message string   `json:"message"`
	}
	return marshalValue(body{Level: p.Level, Message: p.Message})
}

// UnmarshalJSON decodes log params. Unknown fields are refused.
func (p *LogParams) UnmarshalJSON(data []byte) error {
	fields, err := objectFields(data)
	if err != nil {
		return wrap("log params", err)
	}
	if err := unknownFields(fields, "level", "message"); err != nil {
		return wrap("log params", err)
	}
	level, err := requireString(fields, "level")
	if err != nil {
		return wrap("log params", err)
	}
	message, err := requireString(fields, "message")
	if err != nil {
		return wrap("log params", err)
	}
	out := LogParams{Level: LogLevel(level), Message: message}
	if err := out.Validate(); err != nil {
		return err
	}
	*p = out
	return nil
}

// DecodeLogParams decodes and validates log params.
func DecodeLogParams(data json.RawMessage) (LogParams, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return LogParams{}, fail("log params are missing")
	}
	var params LogParams
	if err := json.Unmarshal(data, &params); err != nil {
		return LogParams{}, err
	}
	return params, nil
}

// DecodeLog decodes log params from a notification.
func (n Notification) DecodeLog() (LogParams, error) {
	if n.Method != MethodLog {
		return LogParams{}, fail("method %q is not %q", n.Method, MethodLog)
	}
	return DecodeLogParams(n.Params)
}

// CheckPluginRequest reports whether r is a request plugin.wasm may send, with valid params.
func CheckPluginRequest(r Request) error {
	if err := r.Validate(); err != nil {
		return err
	}
	switch r.Method {
	case MethodDaemon:
		_, err := r.DecodeDaemon()
		return err
	case MethodExport:
		_, err := r.DecodeExport()
		return err
	case MethodAskHost:
		_, err := r.DecodeAskHost()
		return err
	case MethodAddTool:
		_, err := r.DecodeAddTool()
		return err
	case MethodRemoveTool:
		_, err := r.DecodeRemoveTool()
		return err
	case MethodStore:
		_, err := r.DecodeStore()
		return err
	default:
		return fail("method %q is not called by the plugin", r.Method)
	}
}

// CheckPluginNotification reports whether n is an audit or log notification with valid params.
func CheckPluginNotification(n Notification) error {
	if err := n.Validate(); err != nil {
		return err
	}
	switch n.Method {
	case MethodAudit:
		_, err := n.DecodeAudit()
		return err
	case MethodLog:
		_, err := n.DecodeLog()
		return err
	default:
		return fail("method %q is not a plugin notification", n.Method)
	}
}
