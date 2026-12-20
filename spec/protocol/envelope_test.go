package protocol_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"github.com/dlebee/credential-vault/spec/protocol"
)

func TestMalformedMessages(t *testing.T) {
	t.Parallel()
	longID := strings.Repeat("a", protocol.MaxIDBytes+1)
	deep := nestedObjects(protocol.MaxJSONDepth + 8)
	huge := bytes.Repeat([]byte("x"), protocol.MaxMessageBytes+1)
	tests := []struct {
		name string
		body string
		raw  []byte
	}{
		{name: "empty", body: ""},
		{name: "whitespace", body: " \n\t"},
		{name: "truncated", body: "{"},
		{name: "null", body: "null"},
		{name: "batch", body: `[{"jsonrpc":"2.0","id":1,"method":"stop"}]`},
		{name: "number", body: "0"},
		{name: "string", body: `"x"`},
		{name: "bool", body: "true"},
		{name: "missing jsonrpc", body: `{"id":1,"method":"stop"}`},
		{name: "jsonrpc 1.0", body: `{"jsonrpc":"1.0","id":1,"method":"stop"}`},
		{name: "jsonrpc number", body: `{"jsonrpc":2.0,"id":1,"method":"stop"}`},
		{name: "unknown field", body: `{"jsonrpc":"2.0","id":1,"method":"stop","extra":true}`},
		{name: "duplicate jsonrpc", body: `{"jsonrpc":"2.0","jsonrpc":"2.0","id":1,"method":"stop"}`},
		{name: "neither request nor response", body: `{"jsonrpc":"2.0","id":1}`},
		{name: "null request id", body: `{"jsonrpc":"2.0","id":null,"method":"stop"}`},
		{name: "fractional id", body: `{"jsonrpc":"2.0","id":1.5,"method":"stop"}`},
		{name: "id 1.0", body: `{"jsonrpc":"2.0","id":1.0,"method":"stop"}`},
		{name: "id exponent", body: `{"jsonrpc":"2.0","id":1e2,"method":"stop"}`},
		{name: "id negative zero", body: `{"jsonrpc":"2.0","id":-0,"method":"stop"}`},
		{name: "id leading zero", body: `{"jsonrpc":"2.0","id":01,"method":"stop"}`},
		{name: "id bool", body: `{"jsonrpc":"2.0","id":true,"method":"stop"}`},
		{name: "id object", body: `{"jsonrpc":"2.0","id":{"a":1},"method":"stop"}`},
		{name: "id array", body: `{"jsonrpc":"2.0","id":[],"method":"stop"}`},
		{name: "method number", body: `{"jsonrpc":"2.0","id":1,"method":1}`},
		{name: "method empty", body: `{"jsonrpc":"2.0","id":1,"method":""}`},
		{name: "method control", body: "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"sto\\u0000p\"}"},
		{name: "id control", body: "{\"jsonrpc\":\"2.0\",\"id\":\"\\u0000\",\"method\":\"stop\"}"},
		{name: "params null", body: `{"jsonrpc":"2.0","id":1,"method":"stop","params":null}`},
		{name: "params string", body: `{"jsonrpc":"2.0","id":1,"method":"stop","params":"x"}`},
		{name: "params bool", body: `{"jsonrpc":"2.0","id":1,"method":"stop","params":true}`},
		{name: "both result and error", body: `{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":-32600,"message":"bad"}}`},
		{name: "result null and error", body: `{"jsonrpc":"2.0","id":1,"result":null,"error":{"code":1,"message":"bad"}}`},
		{name: "error missing message", body: `{"jsonrpc":"2.0","id":1,"error":{"code":-32600}}`},
		{name: "error blank message", body: `{"jsonrpc":"2.0","id":1,"error":{"code":1,"message":" "}}`},
		{name: "error code string", body: `{"jsonrpc":"2.0","id":1,"error":{"code":"bad","message":"bad"}}`},
		{name: "error code fraction", body: `{"jsonrpc":"2.0","id":1,"error":{"code":1.5,"message":"bad"}}`},
		{name: "error unknown field", body: `{"jsonrpc":"2.0","id":1,"error":{"code":-32600,"message":"bad","extra":1}}`},
		{name: "error null", body: `{"jsonrpc":"2.0","id":1,"error":null}`},
		{name: "trailing junk", body: `{"jsonrpc":"2.0","id":1,"method":"stop"}{}`},
		{name: "comment", body: `{"jsonrpc":"2.0","id":1,"method":"stop"} // no`},
		{name: "single quotes", body: `{'jsonrpc':'2.0'}`},
		{name: "response missing id", body: `{"jsonrpc":"2.0","result":{}}`},
		{name: "method and result", body: `{"jsonrpc":"2.0","id":1,"method":"stop","result":{}}`},
		{name: "response with params", body: `{"jsonrpc":"2.0","id":1,"result":{},"params":{}}`},
		{name: "duplicate nested", body: `{"jsonrpc":"2.0","id":1,"method":"stop","params":{"a":1,"a":2}}`},
		{name: "bom", raw: append([]byte{0xef, 0xbb, 0xbf}, []byte(`{"jsonrpc":"2.0","id":1,"method":"stop"}`)...)},
		{name: "too deep", raw: deep},
		{name: "too big", raw: huge},
		{name: "id too long", body: `{"jsonrpc":"2.0","id":"` + longID + `","method":"stop"}`},
	}
	if len(tests) < 20 {
		t.Fatalf("got %d malformed messages, want at least 20", len(tests))
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			body := test.raw
			if body == nil {
				body = []byte(test.body)
			}
			if _, err := protocol.Decode(body); err == nil {
				t.Fatal("Decode succeeded")
			}
		})
	}
}

func TestEnvelopeRoundTrip(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		body string
		kind protocol.Kind
	}{
		{name: "request number id", body: `{"jsonrpc":"2.0","id":1,"method":"stop"}`, kind: protocol.KindRequest},
		{name: "request string id", body: `{"jsonrpc":"2.0","id":"abc","method":"ping","params":{"z":1,"a":2}}`, kind: protocol.KindRequest},
		{name: "request zero id", body: `{"jsonrpc":"2.0","id":0,"method":"stop"}`, kind: protocol.KindRequest},
		{name: "request negative id", body: `{"jsonrpc":"2.0","id":-7,"method":"stop"}`, kind: protocol.KindRequest},
		{name: "request empty string id", body: `{"jsonrpc":"2.0","id":"","method":"stop"}`, kind: protocol.KindRequest},
		{name: "request array params", body: `{"jsonrpc":"2.0","id":1,"method":"sum","params":[1,2]}`, kind: protocol.KindRequest},
		{name: "request whitespace", body: "\n\t" + `{"jsonrpc":"2.0","id":1,"method":"stop"}` + "\n", kind: protocol.KindRequest},
		{name: "notification", body: `{"jsonrpc":"2.0","method":"log","params":{"level":"info","message":"hi"}}`, kind: protocol.KindNotification},
		{name: "notification no params", body: `{"jsonrpc":"2.0","method":"tick"}`, kind: protocol.KindNotification},
		{name: "result object", body: `{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`, kind: protocol.KindResponse},
		{name: "result null", body: `{"jsonrpc":"2.0","id":1,"result":null}`, kind: protocol.KindResponse},
		{name: "result string", body: `{"jsonrpc":"2.0","id":"a","result":"ok"}`, kind: protocol.KindResponse},
		{name: "error", body: `{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"method not found"}}`, kind: protocol.KindResponse},
		{name: "error with data", body: `{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"bad","data":{"field":"vault"}}}`, kind: protocol.KindResponse},
		{name: "null response id", body: `{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"parse error"}}`, kind: protocol.KindResponse},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			msg, err := protocol.Decode([]byte(test.body))
			if err != nil {
				t.Fatalf("Decode: %v", err)
			}
			if msg.Kind() != test.kind {
				t.Fatalf("kind = %s, want %s", msg.Kind(), test.kind)
			}
			raw, err := json.Marshal(msg)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			again, err := protocol.Decode(raw)
			if err != nil {
				t.Fatalf("redecode: %v\n%s", err, raw)
			}
			if again.Kind() != test.kind {
				t.Fatalf("redecode kind = %s", again.Kind())
			}
			second, err := json.Marshal(again)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(raw, second) {
				t.Fatalf("json changed\n%s\n%s", raw, second)
			}
		})
	}
}

func TestDecodeKindMismatch(t *testing.T) {
	t.Parallel()
	req := []byte(`{"jsonrpc":"2.0","id":1,"method":"stop"}`)
	note := []byte(`{"jsonrpc":"2.0","method":"log","params":{"level":"info","message":"hi"}}`)
	resp := []byte(`{"jsonrpc":"2.0","id":1,"result":{}}`)
	if _, err := protocol.DecodeNotification(req); err == nil {
		t.Fatal("request decoded as a notification")
	}
	if _, err := protocol.DecodeResponse(req); err == nil {
		t.Fatal("request decoded as a response")
	}
	if _, err := protocol.DecodeRequest(note); err == nil {
		t.Fatal("notification decoded as a request")
	}
	if _, err := protocol.DecodeRequest(resp); err == nil {
		t.Fatal("response decoded as a request")
	}
	if _, err := (protocol.Message{}).Request(); err == nil {
		t.Fatal("empty message returned a request")
	}
}

func TestConstructedEnvelope(t *testing.T) {
	t.Parallel()
	id := protocol.NumberID(3)
	req, err := protocol.NewRequest(id, "stop", protocol.StopParams{})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(`"id"`)) && !bytes.Contains(raw, []byte(`"method":"stop"`)) {
		t.Fatalf("request json = %s", raw)
	}
	got, err := protocol.DecodeRequest(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := got.DecodeStop(); err != nil {
		t.Fatal(err)
	}
	omitted, err := protocol.NewRequest(id, "stop", nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err = json.Marshal(omitted)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(`"params"`)) {
		t.Fatalf("omitted params were written: %s", raw)
	}
	note, err := protocol.NewNotification(protocol.MethodLog, protocol.LogParams{Level: protocol.LevelInfo, Message: "hi"})
	if err != nil {
		t.Fatal(err)
	}
	raw, err = json.Marshal(note)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(`"id"`)) {
		t.Fatalf("notification has an id: %s", raw)
	}
	errObj, err := protocol.NewError(protocol.CodeMethodNotFound, "method not found", map[string]string{"method": "nope"})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := protocol.NewErrorResponse(protocol.NullID(), errObj)
	if err != nil {
		t.Fatal(err)
	}
	raw, err = json.Marshal(resp)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := protocol.DecodeResponse(raw)
	if err != nil {
		t.Fatalf("error response: %v\n%s", err, raw)
	}
	if decoded.Error == nil || decoded.Error.Code != protocol.CodeMethodNotFound {
		t.Fatalf("error = %+v", decoded.Error)
	}
	if decoded.Success() == nil {
		t.Fatal("error response reported success")
	}
	okResp, err := protocol.NewResult(id, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err = json.Marshal(okResp)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"result":null`)) {
		t.Fatalf("null result = %s", raw)
	}
	if _, err := json.Marshal(protocol.Response{}); err == nil {
		t.Fatal("empty response marshaled")
	}
}

func TestHTMLRoundTrip(t *testing.T) {
	t.Parallel()
	params := protocol.AskHostParams{Host: "db.example.com", Reason: "a<b>&c"}
	raw, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	var got protocol.AskHostParams
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal: %v\n%s", err, raw)
	}
	if got.Reason != "a<b>&c" {
		t.Fatalf("reason = %q", got.Reason)
	}
}

func TestConcurrentDecode(t *testing.T) {
	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"stop","params":{}}`)
	var wg sync.WaitGroup
	errc := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := protocol.DecodeRequest(body); err != nil {
				errc <- err
			}
		}()
	}
	wg.Wait()
	close(errc)
	for err := range errc {
		t.Fatal(err)
	}
}

func nestedObjects(n int) []byte {
	var b strings.Builder
	for i := 0; i < n; i++ {
		b.WriteString(`{"a":`)
	}
	b.WriteByte('1')
	for i := 0; i < n; i++ {
		b.WriteByte('}')
	}
	return []byte(b.String())
}
