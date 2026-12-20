package protocol

import (
	"bytes"
	"encoding/json"
	"math"
	"regexp"
	"strconv"
)

// Standard JSON-RPC 2.0 error codes.
const (
	// CodeParseError means the message is not valid JSON.
	CodeParseError = -32700
	// CodeInvalidRequest means the JSON is not a valid request, notification, or response.
	CodeInvalidRequest = -32600
	// CodeMethodNotFound means the method does not exist.
	CodeMethodNotFound = -32601
	// CodeInvalidParams means the method parameters are invalid.
	CodeInvalidParams = -32602
	// CodeInternalError means the app failed while handling a valid message.
	CodeInternalError = -32603

	// CodeServerErrorMin is the most negative implementation-defined server error.
	CodeServerErrorMin = -32099
	// CodeServerErrorMax is the least negative implementation-defined server error.
	CodeServerErrorMax = -32000
)

// IsServerError reports whether code is in the reserved server-error range
// -32099 through -32000 inclusive.
func IsServerError(code int) bool {
	return code >= CodeServerErrorMin && code <= CodeServerErrorMax
}

// Kind is the kind of JSON-RPC message.
type Kind string

const (
	// KindRequest is a call that expects a reply.
	KindRequest Kind = "request"
	// KindNotification is a call with no id and no reply.
	KindNotification Kind = "notification"
	// KindResponse is a reply: exactly one of result and error.
	KindResponse Kind = "response"
)

type idKind uint8

const (
	idUnset idKind = iota
	idNumber
	idString
	idNull
)

// idNumberPattern matches a JSON integer with no fraction, exponent, or leading zero.
var idNumberPattern = regexp.MustCompile(`^(?:0|-?[1-9][0-9]*)$`)

// ID is a JSON-RPC id. A request id is a string or an integer. A response id
// may also be null when the request id could not be read.
type ID struct {
	kind idKind
	num  int64
	str  string
}

// NumberID returns an integer id.
func NumberID(n int64) ID {
	return ID{kind: idNumber, num: n}
}

// StringID returns a string id. The string may be empty. It must be at most
// MaxIDBytes and must not contain a control character.
func StringID(s string) (ID, error) {
	if len(s) > MaxIDBytes {
		return ID{}, fail("id is %d bytes, over the %d byte limit", len(s), MaxIDBytes)
	}
	if hasControl(s) {
		return ID{}, fail("id contains a control character")
	}
	return ID{kind: idString, str: s}, nil
}

// NullID returns the null id used on a response whose request id was unreadable.
func NullID() ID {
	return ID{kind: idNull}
}

// Int returns the integer id.
func (id ID) Int() (int64, bool) {
	if id.kind != idNumber {
		return 0, false
	}
	return id.num, true
}

// Text returns the string id. An empty string is a real id when the boolean is true.
func (id ID) Text() (string, bool) {
	if id.kind != idString {
		return "", false
	}
	return id.str, true
}

// IsNull reports whether the id is JSON null.
func (id ID) IsNull() bool {
	return id.kind == idNull
}

// IsSet reports whether the id is a string, an integer, or null.
func (id ID) IsSet() bool {
	return id.kind == idNumber || id.kind == idString || id.kind == idNull
}

// Equal reports whether the two ids are the same JSON value.
func (id ID) Equal(other ID) bool {
	if id.kind != other.kind {
		return false
	}
	switch id.kind {
	case idNumber:
		return id.num == other.num
	case idString:
		return id.str == other.str
	case idNull:
		return true
	default:
		return true
	}
}

// String returns the id as JSON, or "<invalid id>" when it is unset.
func (id ID) String() string {
	raw, err := id.MarshalJSON()
	if err != nil {
		return "<invalid id>"
	}
	return string(raw)
}

// MarshalJSON encodes the id as a JSON string, number, or null.
func (id ID) MarshalJSON() ([]byte, error) {
	switch id.kind {
	case idNumber:
		return []byte(strconv.FormatInt(id.num, 10)), nil
	case idString:
		raw, err := json.Marshal(id.str)
		if err != nil {
			return nil, fail("id: %w", err)
		}
		return raw, nil
	case idNull:
		return []byte("null"), nil
	default:
		return nil, fail("id is empty")
	}
}

// UnmarshalJSON decodes a string, integer, or null id.
func (id *ID) UnmarshalJSON(data []byte) error {
	parsed, err := parseID(data, true)
	if err != nil {
		return err
	}
	*id = parsed
	return nil
}

func parseID(raw json.RawMessage, allowNull bool) (ID, error) {
	text := bytes.TrimSpace(raw)
	if len(text) == 0 {
		return ID{}, fail("id is empty")
	}
	if bytes.Equal(text, []byte("null")) {
		if !allowNull {
			return ID{}, fail("id must be a string or an integer")
		}
		return NullID(), nil
	}
	if text[0] == '"' {
		var s string
		if err := json.Unmarshal(text, &s); err != nil {
			return ID{}, fail("id: %w", err)
		}
		return StringID(s)
	}
	if !idNumberPattern.Match(text) {
		return ID{}, fail("id number must be an integer with no fraction or leading zero")
	}
	n, err := strconv.ParseInt(string(text), 10, 64)
	if err != nil {
		return ID{}, fail("id number: %w", err)
	}
	return NumberID(n), nil
}

// Error is a JSON-RPC error object.
type Error struct {
	// Code is a standard code or an application code.
	Code int
	// Message is a short description. It is required.
	Message string
	// Data is optional extra JSON. It is omitted when empty.
	Data json.RawMessage
}

// NewError builds an error object. data may be nil. When data is set it must
// be one JSON value.
func NewError(code int, message string, data any) (Error, error) {
	e := Error{Code: code, Message: message}
	if data != nil {
		raw, err := json.Marshal(data)
		if err != nil {
			return Error{}, wrap("error data", err)
		}
		e.Data = raw
	}
	if err := e.Validate(); err != nil {
		return Error{}, err
	}
	return e, nil
}

// Error implements the error interface.
func (e Error) Error() string {
	return "protocol: json-rpc error " + strconv.Itoa(e.Code) + ": " + e.Message
}

// Validate checks the code's message and, when set, its data.
func (e Error) Validate() error {
	if err := validText(e.Message, "error message", false); err != nil {
		return err
	}
	if len(bytes.TrimSpace(e.Data)) == 0 {
		return nil
	}
	if isNull(e.Data) {
		return fail("error data is null")
	}
	if err := validateJSON(e.Data); err != nil {
		return wrap("error data", err)
	}
	return nil
}

// MarshalJSON encodes the error object.
func (e Error) MarshalJSON() ([]byte, error) {
	if err := e.Validate(); err != nil {
		return nil, err
	}
	body := struct {
		Code    int             `json:"code"`
		Message string          `json:"message"`
		Data    json.RawMessage `json:"data,omitempty"`
	}{Code: e.Code, Message: e.Message, Data: bytes.TrimSpace(e.Data)}
	return marshalValue(body)
}

// UnmarshalJSON decodes an error object. Unknown fields are refused.
// code and message are required. data is optional.
func (e *Error) UnmarshalJSON(data []byte) error {
	fields, err := objectFields(data)
	if err != nil {
		return wrap("error", err)
	}
	if err := unknownFields(fields, "code", "message", "data"); err != nil {
		return wrap("error", err)
	}
	codeRaw, err := requireKey(fields, "code")
	if err != nil {
		return wrap("error", err)
	}
	codeText := bytes.TrimSpace(codeRaw)
	if !idNumberPattern.Match(codeText) {
		return fail("error code must be an integer")
	}
	code, err := strconv.ParseInt(string(codeText), 10, 64)
	if err != nil || code > int64(math.MaxInt) || code < int64(math.MinInt) {
		return fail("error code must be an integer")
	}
	message, err := requireString(fields, "message")
	if err != nil {
		return wrap("error", err)
	}
	out := Error{Code: int(code), Message: message}
	if raw, ok, err := optionalKey(fields, "data"); err != nil {
		return wrap("error", err)
	} else if ok {
		out.Data = cloneRaw(raw)
	}
	if err := out.Validate(); err != nil {
		return err
	}
	*e = out
	return nil
}

// Request is a JSON-RPC request. id is a string or an integer, never null.
type Request struct {
	// JSONRPC is "2.0".
	JSONRPC string
	// ID is the caller's id, echoed by the response.
	ID ID
	// Method is the method name.
	Method string
	// Params is a JSON object or array. It is nil when the member is omitted.
	Params json.RawMessage
}

// NewRequest builds a request. params is omitted when nil. A typed parameter
// value is validated by its own MarshalJSON.
func NewRequest(id ID, method string, params any) (Request, error) {
	req := Request{JSONRPC: JSONRPCVersion, ID: id, Method: method}
	if params != nil {
		raw, err := json.Marshal(params)
		if err != nil {
			return Request{}, wrap("request params", err)
		}
		req.Params = raw
	}
	if err := req.Validate(); err != nil {
		return Request{}, err
	}
	return req, nil
}

// Validate checks the envelope. It does not interpret method parameters.
func (r Request) Validate() error {
	if r.JSONRPC != JSONRPCVersion {
		return fail("jsonrpc is %q, want %q", r.JSONRPC, JSONRPCVersion)
	}
	if r.ID.kind != idNumber && r.ID.kind != idString {
		return fail("request id must be a string or an integer")
	}
	if err := validMethod(r.Method); err != nil {
		return err
	}
	if err := paramsShape(r.Params); err != nil {
		return wrap("request params", err)
	}
	return nil
}

// MarshalJSON encodes the request.
func (r Request) MarshalJSON() ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	body := struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      ID              `json:"id"`
		Method  string          `json:"method"`
		Params  json.RawMessage `json:"params,omitempty"`
	}{JSONRPC: JSONRPCVersion, ID: r.ID, Method: r.Method, Params: r.Params}
	return marshalValue(body)
}

// UnmarshalJSON decodes a request. Unknown fields are refused.
func (r *Request) UnmarshalJSON(data []byte) error {
	fields, err := objectFields(data)
	if err != nil {
		return wrap("request", err)
	}
	if err := unknownFields(fields, "jsonrpc", "id", "method", "params"); err != nil {
		return wrap("request", err)
	}
	version, err := requireString(fields, "jsonrpc")
	if err != nil {
		return wrap("request", err)
	}
	if version != JSONRPCVersion {
		return fail("jsonrpc is %q, want %q", version, JSONRPCVersion)
	}
	idRaw, err := requireKey(fields, "id")
	if err != nil {
		return wrap("request", err)
	}
	id, err := parseID(idRaw, false)
	if err != nil {
		return err
	}
	method, err := requireString(fields, "method")
	if err != nil {
		return wrap("request", err)
	}
	if err := validMethod(method); err != nil {
		return err
	}
	out := Request{JSONRPC: version, ID: id, Method: method}
	if raw, ok, err := optionalKey(fields, "params"); err != nil {
		return wrap("request", err)
	} else if ok {
		if err := paramsShape(raw); err != nil {
			return wrap("request params", err)
		}
		out.Params = cloneRaw(raw)
	}
	*r = out
	return nil
}

// Notification is a JSON-RPC notification: a request with no id and no reply.
type Notification struct {
	// JSONRPC is "2.0".
	JSONRPC string
	// Method is the method name.
	Method string
	// Params is a JSON object or array. It is nil when the member is omitted.
	Params json.RawMessage
}

// NewNotification builds a notification. params is omitted when nil.
func NewNotification(method string, params any) (Notification, error) {
	note := Notification{JSONRPC: JSONRPCVersion, Method: method}
	if params != nil {
		raw, err := json.Marshal(params)
		if err != nil {
			return Notification{}, wrap("notification params", err)
		}
		note.Params = raw
	}
	if err := note.Validate(); err != nil {
		return Notification{}, err
	}
	return note, nil
}

// Validate checks the envelope. It does not interpret method parameters.
func (n Notification) Validate() error {
	if n.JSONRPC != JSONRPCVersion {
		return fail("jsonrpc is %q, want %q", n.JSONRPC, JSONRPCVersion)
	}
	if err := validMethod(n.Method); err != nil {
		return err
	}
	if err := paramsShape(n.Params); err != nil {
		return wrap("notification params", err)
	}
	return nil
}

// MarshalJSON encodes the notification. The id member is never written.
func (n Notification) MarshalJSON() ([]byte, error) {
	if err := n.Validate(); err != nil {
		return nil, err
	}
	body := struct {
		JSONRPC string          `json:"jsonrpc"`
		Method  string          `json:"method"`
		Params  json.RawMessage `json:"params,omitempty"`
	}{JSONRPC: JSONRPCVersion, Method: n.Method, Params: n.Params}
	return marshalValue(body)
}

// UnmarshalJSON decodes a notification. An id member is refused, including null.
func (n *Notification) UnmarshalJSON(data []byte) error {
	fields, err := objectFields(data)
	if err != nil {
		return wrap("notification", err)
	}
	if _, ok := fields["id"]; ok {
		return fail("notification must not have an id")
	}
	if err := unknownFields(fields, "jsonrpc", "method", "params"); err != nil {
		return wrap("notification", err)
	}
	version, err := requireString(fields, "jsonrpc")
	if err != nil {
		return wrap("notification", err)
	}
	if version != JSONRPCVersion {
		return fail("jsonrpc is %q, want %q", version, JSONRPCVersion)
	}
	method, err := requireString(fields, "method")
	if err != nil {
		return wrap("notification", err)
	}
	if err := validMethod(method); err != nil {
		return err
	}
	out := Notification{JSONRPC: version, Method: method}
	if raw, ok, err := optionalKey(fields, "params"); err != nil {
		return wrap("notification", err)
	} else if ok {
		if err := paramsShape(raw); err != nil {
			return wrap("notification params", err)
		}
		out.Params = cloneRaw(raw)
	}
	*n = out
	return nil
}

// Response is a JSON-RPC response. Exactly one of Result and Error is set.
// Result may be the JSON value null, which is stored as the bytes "null".
type Response struct {
	// JSONRPC is "2.0".
	JSONRPC string
	// ID echoes the request id, or null when that id could not be read.
	ID ID
	// Result is the success value. It is nil when Error is set.
	Result json.RawMessage
	// Error is the failure object. It is nil when Result is set.
	Error *Error
}

// NewResult builds a success response. result is any JSON value, including nil,
// which becomes JSON null.
func NewResult(id ID, result any) (Response, error) {
	raw, err := json.Marshal(result)
	if err != nil {
		return Response{}, wrap("result", err)
	}
	resp := Response{JSONRPC: JSONRPCVersion, ID: id, Result: raw}
	if err := resp.Validate(); err != nil {
		return Response{}, err
	}
	return resp, nil
}

// NewErrorResponse builds a failure response.
func NewErrorResponse(id ID, err Error) (Response, error) {
	if vErr := err.Validate(); vErr != nil {
		return Response{}, vErr
	}
	copied := err
	resp := Response{JSONRPC: JSONRPCVersion, ID: id, Error: &copied}
	if vErr := resp.Validate(); vErr != nil {
		return Response{}, vErr
	}
	return resp, nil
}

// Validate checks the envelope, including the exactly-one-of result and error rule.
func (r Response) Validate() error {
	if r.JSONRPC != JSONRPCVersion {
		return fail("jsonrpc is %q, want %q", r.JSONRPC, JSONRPCVersion)
	}
	if !r.ID.IsSet() {
		return fail("response id is missing")
	}
	hasResult := len(bytes.TrimSpace(r.Result)) > 0
	hasError := r.Error != nil
	switch {
	case hasResult && hasError:
		return fail("response has both result and error")
	case !hasResult && !hasError:
		return fail("response has neither result nor error")
	case hasError:
		return r.Error.Validate()
	default:
		if err := validateJSON(r.Result); err != nil {
			return wrap("result", err)
		}
		return nil
	}
}

// MarshalJSON encodes the response.
func (r Response) MarshalJSON() ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	if r.Error != nil {
		body := struct {
			JSONRPC string `json:"jsonrpc"`
			ID      ID     `json:"id"`
			Error   *Error `json:"error"`
		}{JSONRPC: JSONRPCVersion, ID: r.ID, Error: r.Error}
		return marshalValue(body)
	}
	body := struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      ID              `json:"id"`
		Result  json.RawMessage `json:"result"`
	}{JSONRPC: JSONRPCVersion, ID: r.ID, Result: bytes.TrimSpace(r.Result)}
	return marshalValue(body)
}

// UnmarshalJSON decodes a response. Unknown fields are refused. Exactly one
// of result and error must be present.
func (r *Response) UnmarshalJSON(data []byte) error {
	fields, err := objectFields(data)
	if err != nil {
		return wrap("response", err)
	}
	if err := unknownFields(fields, "jsonrpc", "id", "result", "error"); err != nil {
		return wrap("response", err)
	}
	version, err := requireString(fields, "jsonrpc")
	if err != nil {
		return wrap("response", err)
	}
	if version != JSONRPCVersion {
		return fail("jsonrpc is %q, want %q", version, JSONRPCVersion)
	}
	idRaw, ok := fields["id"]
	if !ok {
		return wrap("response", errMissing("id"))
	}
	var id ID
	if isNull(idRaw) {
		id = NullID()
	} else {
		id, err = parseID(idRaw, false)
		if err != nil {
			return err
		}
	}
	_, hasResult := fields["result"]
	_, hasError := fields["error"]
	out := Response{JSONRPC: version, ID: id}
	switch {
	case hasResult && hasError:
		return fail("response has both result and error")
	case !hasResult && !hasError:
		return fail("response has neither result nor error")
	case hasResult:
		out.Result = cloneRaw(fields["result"])
	default:
		raw := fields["error"]
		if isNull(raw) {
			return fail("response error is null")
		}
		var e Error
		if err := json.Unmarshal(raw, &e); err != nil {
			return err
		}
		out.Error = &e
	}
	if err := out.Validate(); err != nil {
		return err
	}
	*r = out
	return nil
}

// Message is one decoded JSON-RPC message.
type Message struct {
	kind Kind
	req  Request
	note Notification
	resp Response
}

// Decode reads one JSON-RPC message. Batches, unknown fields, and messages
// over MaxMessageBytes are refused.
func Decode(data []byte) (Message, error) {
	fields, err := objectFields(data)
	if err != nil {
		return Message{}, wrap("message", err)
	}
	_, hasMethod := fields["method"]
	_, hasID := fields["id"]
	_, hasResult := fields["result"]
	_, hasError := fields["error"]
	_, hasParams := fields["params"]
	switch {
	case hasMethod && !hasResult && !hasError:
		if hasID {
			var req Request
			if err := json.Unmarshal(data, &req); err != nil {
				return Message{}, err
			}
			return Message{kind: KindRequest, req: req}, nil
		}
		var note Notification
		if err := json.Unmarshal(data, &note); err != nil {
			return Message{}, err
		}
		return Message{kind: KindNotification, note: note}, nil
	case !hasMethod && !hasParams && (hasResult || hasError):
		var resp Response
		if err := json.Unmarshal(data, &resp); err != nil {
			return Message{}, err
		}
		return Message{kind: KindResponse, resp: resp}, nil
	default:
		return Message{}, fail("message is not a request, notification, or response")
	}
}

// DecodeRequest reads a request. A notification or a response is an error.
func DecodeRequest(data []byte) (Request, error) {
	msg, err := Decode(data)
	if err != nil {
		return Request{}, err
	}
	return msg.Request()
}

// DecodeNotification reads a notification. A request or a response is an error.
func DecodeNotification(data []byte) (Notification, error) {
	msg, err := Decode(data)
	if err != nil {
		return Notification{}, err
	}
	return msg.Notification()
}

// DecodeResponse reads a response. A request or a notification is an error.
func DecodeResponse(data []byte) (Response, error) {
	msg, err := Decode(data)
	if err != nil {
		return Response{}, err
	}
	return msg.Response()
}

// Kind returns the message kind.
func (m Message) Kind() Kind {
	return m.kind
}

// MarshalJSON encodes the message.
func (m Message) MarshalJSON() ([]byte, error) {
	switch m.kind {
	case KindRequest:
		return m.req.MarshalJSON()
	case KindNotification:
		return m.note.MarshalJSON()
	case KindResponse:
		return m.resp.MarshalJSON()
	default:
		return nil, fail("message is empty")
	}
}

// Request returns the request. The boolean is false when the message is not a request.
func (m Message) Request() (Request, error) {
	if m.kind != KindRequest {
		return Request{}, wrongKind(m.kind, KindRequest)
	}
	return m.req, nil
}

// Notification returns the notification.
func (m Message) Notification() (Notification, error) {
	if m.kind != KindNotification {
		return Notification{}, wrongKind(m.kind, KindNotification)
	}
	return m.note, nil
}

// Response returns the response.
func (m Message) Response() (Response, error) {
	if m.kind != KindResponse {
		return Response{}, wrongKind(m.kind, KindResponse)
	}
	return m.resp, nil
}

func wrongKind(got, want Kind) error {
	if got == "" {
		return fail("message is empty, not a %s", want)
	}
	return fail("message is a %s, not a %s", got, want)
}

// Success reports whether the response has a result. The error is the
// JSON-RPC error when the response failed, or a Go error when the response
// has no result.
func (r Response) Success() error {
	if r.Error != nil {
		return *r.Error
	}
	if len(bytes.TrimSpace(r.Result)) == 0 {
		return fail("response has no result")
	}
	return nil
}

// DecodeResult decodes a success result into dest and validates it when
// dest implements Validate. A failure response returns its error.
func (r Response) DecodeResult(dest any) error {
	if err := r.Success(); err != nil {
		return err
	}
	if dest == nil {
		return nil
	}
	if err := json.Unmarshal(r.Result, dest); err != nil {
		return wrap("result", err)
	}
	if v, ok := dest.(interface{ Validate() error }); ok {
		if err := v.Validate(); err != nil {
			return err
		}
	}
	return nil
}
