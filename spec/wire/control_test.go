package wire

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestEncodeControlBytes(t *testing.T) {
	var buf bytes.Buffer
	msg := json.RawMessage(`{"jsonrpc":"2.0","id":3,"method":"listContexts"}`)
	err := NewEncoder(&buf).Encode(Control{Daemon: "kubed", Msg: msg})
	if err != nil {
		t.Fatal(err)
	}
	const want = "{\"daemon\":\"kubed\",\"msg\":{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"listContexts\"}}\n"
	if buf.String() != want {
		t.Fatalf("wrote %s", buf.String())
	}
}

func TestControlRoundTripPreservesRaw(t *testing.T) {
	messages := []Control{
		{Daemon: "kubed", Msg: json.RawMessage(`{"z":1,"a":[2,3]}`)},
		{Daemon: "kubed", Msg: json.RawMessage(`{ "a" : 1 }`)},
		{Daemon: "hellod", Msg: json.RawMessage(`{"html":"<a&b>"}`)},
		{Daemon: "a", Msg: json.RawMessage(`{"a":1,"a":2}`)},
		{Daemon: strings.Repeat("d", 63), Msg: json.RawMessage(`{}`)},
	}
	for _, c := range messages {
		var buf bytes.Buffer
		if err := NewEncoder(&buf).Encode(c); err != nil {
			t.Fatal(err)
		}
		got, err := NewDecoder(&buf).Decode()
		if err != nil {
			t.Fatal(err)
		}
		if got.Daemon != c.Daemon || !bytes.Equal(got.Msg, c.Msg) {
			t.Fatalf("got daemon %q msg %s, want %q %s", got.Daemon, got.Msg, c.Daemon, c.Msg)
		}
		if _, err := NewDecoder(&buf).Decode(); err != io.EOF {
			t.Fatalf("second decode %v", err)
		}
	}
}

func TestDecodeControl(t *testing.T) {
	good := "{\"daemon\":\"kubed\",\"msg\":{\"method\":\"listContexts\"}}\n"
	tests := []struct {
		name    string
		in      string
		daemon  string
		msg     string
		wantErr error
	}{
		{name: "spec", in: good, daemon: "kubed", msg: `{"method":"listContexts"}`},
		{
			name:   "order and space",
			in:     " { \"msg\" : {\"b\":2} , \"daemon\" : \"hellod\" } \n",
			daemon: "hellod",
			msg:    `{"b":2}`,
		},
		{name: "empty object", in: "{\"daemon\":\"a\",\"msg\":{}}\n", daemon: "a", msg: `{}`},
		{name: "empty stream", in: "", wantErr: io.EOF},
		{name: "no newline", in: "{\"daemon\":\"a\",\"msg\":{}}", wantErr: io.ErrUnexpectedEOF},
		{name: "blank", in: "\n", wantErr: ErrMalformed},
		{name: "not object", in: "[]\n", wantErr: ErrMalformed},
		{name: "missing daemon", in: "{\"msg\":{}}\n", wantErr: ErrMalformed},
		{name: "missing msg", in: "{\"daemon\":\"a\"}\n", wantErr: ErrMalformed},
		{name: "null msg", in: "{\"daemon\":\"a\",\"msg\":null}\n", wantErr: ErrMalformed},
		{name: "array msg", in: "{\"daemon\":\"a\",\"msg\":[]}\n", wantErr: ErrMalformed},
		{name: "string msg", in: "{\"daemon\":\"a\",\"msg\":\"{}\"}\n", wantErr: ErrMalformed},
		{name: "number msg", in: "{\"daemon\":\"a\",\"msg\":1}\n", wantErr: ErrMalformed},
		{name: "bad daemon", in: "{\"daemon\":\"Kubed\",\"msg\":{}}\n", wantErr: ErrInvalidName},
		{name: "unknown", in: "{\"daemon\":\"a\",\"msg\":{},\"x\":1}\n", wantErr: ErrMalformed},
		{name: "duplicate", in: "{\"daemon\":\"a\",\"daemon\":\"b\",\"msg\":{}}\n", wantErr: ErrMalformed},
		{name: "nested duplicate kept", in: "{\"daemon\":\"a\",\"msg\":{\"a\":1,\"a\":2}}\n", daemon: "a", msg: `{"a":1,"a":2}`},
		{name: "newline in msg", in: "{\"daemon\":\"a\",\"msg\":{\n}}\n", wantErr: ErrMalformed},
		{name: "crlf", in: "{\"daemon\":\"a\",\"msg\":{}}\r\n", wantErr: ErrMalformed},
		{name: "two values", in: "{\"daemon\":\"a\",\"msg\":{}}{\"daemon\":\"b\",\"msg\":{}}\n", wantErr: ErrMalformed},
		{name: "invalid msg", in: "{\"daemon\":\"a\",\"msg\":{]\n", wantErr: ErrMalformed},
		{name: "trailing junk in msg", in: "{\"daemon\":\"a\",\"msg\":{}{}}\n", wantErr: ErrMalformed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NewDecoder(strings.NewReader(tt.in)).Decode()
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("err = %v, want %v", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.Daemon != tt.daemon || string(got.Msg) != tt.msg {
				t.Fatalf("got %+v", got)
			}
		})
	}
}

func TestDecoderContinuesAfterBadLine(t *testing.T) {
	in := strings.Join([]string{
		`{"daemon":"a","msg":{}}`,
		``,
		`not-json`,
		`{"daemon":"b","msg":{"x":1}}`,
	}, "\n") + "\n"
	d := NewDecoder(strings.NewReader(in))
	first, err := d.Decode()
	if err != nil || first.Daemon != "a" {
		t.Fatalf("first %+v %v", first, err)
	}
	if err := mustErr(d.Decode()); !errors.Is(err, ErrMalformed) {
		t.Fatalf("blank: %v", err)
	}
	if err := mustErr(d.Decode()); !errors.Is(err, ErrMalformed) {
		t.Fatalf("junk: %v", err)
	}
	third, err := d.Decode()
	if err != nil {
		t.Fatal(err)
	}
	if third.Daemon != "b" || string(third.Msg) != `{"x":1}` {
		t.Fatalf("third %+v", third)
	}
	if _, err := d.Decode(); err != io.EOF {
		t.Fatalf("eof %v", err)
	}
}

func TestEncodeRejectsBeforeWriting(t *testing.T) {
	tests := []Control{
		{},
		{Daemon: "Kubed", Msg: json.RawMessage(`{}`)},
		{Daemon: "a", Msg: nil},
		{Daemon: "a", Msg: json.RawMessage(`null`)},
		{Daemon: "a", Msg: json.RawMessage(`[]`)},
		{Daemon: "a", Msg: json.RawMessage("{\n}")},
		{Daemon: "a", Msg: json.RawMessage(`{`)},
		{Daemon: strings.Repeat("a", 64), Msg: json.RawMessage(`{}`)},
	}
	for _, c := range tests {
		var buf bytes.Buffer
		if err := NewEncoder(&buf).Encode(c); err == nil {
			t.Fatalf("accepted %+s", c.Msg)
		}
		if buf.Len() != 0 {
			t.Fatalf("wrote %q", buf.Bytes())
		}
	}
	if err := (*Encoder)(nil).Encode(Control{}); err == nil {
		t.Fatal("nil encoder")
	}
	if err := NewEncoder(nil).Encode(Control{Daemon: "a", Msg: json.RawMessage(`{}`)}); err == nil {
		t.Fatal("nil writer")
	}
	if _, err := (*Decoder)(nil).Decode(); err == nil {
		t.Fatal("nil decoder")
	}
	if _, err := NewDecoder(nil).Decode(); err == nil {
		t.Fatal("nil reader")
	}
}

func TestControlLineLimit(t *testing.T) {
	exact := controlLine(t, MaxControlLine)
	got, err := NewDecoder(bytes.NewReader(append(exact, '\n'))).Decode()
	if err != nil {
		t.Fatal(err)
	}
	if got.Daemon != "a" || !json.Valid(got.Msg) {
		t.Fatalf("got %+v", got)
	}

	over := controlLine(t, MaxControlLine+1)
	d := NewDecoder(bytes.NewReader(append(over, '\n')))
	_, err = d.Decode()
	if !errors.Is(err, ErrLineTooLong) {
		t.Fatalf("over: %v", err)
	}
	if _, err := d.Decode(); !errors.Is(err, ErrLineTooLong) {
		t.Fatalf("sticky: %v", err)
	}

	unterminated := controlLine(t, MaxControlLine)
	_, err = NewDecoder(bytes.NewReader(unterminated)).Decode()
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("unterminated: %v", err)
	}
}

func TestDecoderStopsAtCap(t *testing.T) {
	r := &countingReader{b: 'x'}
	d := NewDecoder(r)
	_, err := d.Decode()
	if !errors.Is(err, ErrLineTooLong) {
		t.Fatalf("err = %v", err)
	}
	// Decoder read-ahead is one 32 KiB buffer past the bytes it inspects.
	if r.n > MaxControlLine+32<<10 {
		t.Fatalf("read %d bytes", r.n)
	}
	if r.n < MaxControlLine+1 {
		t.Fatalf("read only %d bytes", r.n)
	}
	n := r.n
	if _, err := d.Decode(); !errors.Is(err, ErrLineTooLong) {
		t.Fatal(err)
	}
	if r.n != n {
		t.Fatalf("sticky decode read more (%d to %d)", n, r.n)
	}
}

func TestEncodeLineLimit(t *testing.T) {
	const prefix = `{"daemon":"a","msg":}`
	fit := MaxControlLine - len(prefix)
	if fit < 2 {
		t.Fatal(fit)
	}
	msg := objectOf(fit)
	var buf bytes.Buffer
	if err := NewEncoder(&buf).Encode(Control{Daemon: "a", Msg: msg}); err != nil {
		t.Fatal(err)
	}
	if buf.Len() != MaxControlLine+1 {
		t.Fatalf("len %d", buf.Len())
	}
	buf.Reset()
	too := objectOf(fit + 1)
	if err := NewEncoder(&buf).Encode(Control{Daemon: "a", Msg: too}); !errors.Is(err, ErrLineTooLong) {
		t.Fatalf("err = %v", err)
	}
	if buf.Len() != 0 {
		t.Fatalf("wrote %d", buf.Len())
	}
}

func TestDeepMsgRejected(t *testing.T) {
	var b strings.Builder
	const depth = 10001
	for i := 0; i < depth; i++ {
		b.WriteString(`{"a":`)
	}
	b.WriteByte('1')
	for i := 0; i < depth; i++ {
		b.WriteByte('}')
	}
	var buf bytes.Buffer
	err := NewEncoder(&buf).Encode(Control{Daemon: "a", Msg: json.RawMessage(b.String())})
	if err == nil {
		t.Fatal("accepted deep msg")
	}
	if buf.Len() != 0 {
		t.Fatal("wrote bytes")
	}
	line := `{"daemon":"a","msg":` + b.String() + "}\n"
	if _, err := NewDecoder(strings.NewReader(line)).Decode(); err == nil {
		t.Fatal("decoded deep msg")
	}
}

func TestControlOnConns(t *testing.T) {
	msg := json.RawMessage(`{"jsonrpc":"2.0","method":"progress","params":{"text":"Reading kubeconfig"}}`)
	for _, kind := range []string{"pipe", "unix"} {
		t.Run(kind, func(t *testing.T) {
			app, sup := testPair(t, kind)
			setSoon(t, app, sup)

			type got struct {
				open Open
				msg  Control
				err  error
			}
			ch := make(chan got, 1)
			go func() {
				o, err := ReadOpen(sup)
				if err != nil {
					ch <- got{err: err}
					return
				}
				if err := WriteReply(sup, nil); err != nil {
					ch <- got{err: err}
					return
				}
				c, err := NewDecoder(sup).Decode()
				ch <- got{open: o, msg: c, err: err}
			}()

			if err := WriteOpen(app, Open{Plugin: "kubernetes"}); err != nil {
				t.Fatal(err)
			}
			if err := ReadReply(app); err != nil {
				t.Fatal(err)
			}
			if err := NewEncoder(app).Encode(Control{Daemon: "kubed", Msg: msg}); err != nil {
				t.Fatal(err)
			}
			g := <-ch
			if g.err != nil {
				t.Fatal(g.err)
			}
			if g.open != (Open{Plugin: "kubernetes"}) {
				t.Fatalf("open %+v", g.open)
			}
			if g.msg.Daemon != "kubed" || !bytes.Equal(g.msg.Msg, msg) {
				t.Fatalf("msg %+v", g.msg)
			}
		})
	}
}

func controlLine(t *testing.T, size int) []byte {
	t.Helper()
	const prefix = `{"daemon":"a","msg":`
	const suffix = `}`
	msgLen := size - len(prefix) - len(suffix)
	if msgLen < 2 {
		t.Fatalf("size %d too small", size)
	}
	line := make([]byte, size)
	copy(line, prefix)
	copy(line[len(prefix):], objectOf(msgLen))
	copy(line[size-len(suffix):], suffix)
	if !json.Valid(line) {
		t.Fatal("constructed line is not JSON")
	}
	return line
}

func objectOf(n int) json.RawMessage {
	if n < 2 {
		return json.RawMessage(`{}`)
	}
	b := make([]byte, n)
	b[0] = '{'
	for i := 1; i < n-1; i++ {
		b[i] = ' '
	}
	b[n-1] = '}'
	return b
}

func mustErr(_ Control, err error) error { return err }

// countingReader yields b and counts bytes read. It errors if asked for an
// unbounded amount so a decoder that never stops fails the test.
type countingReader struct {
	b byte
	n int
}

func (r *countingReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if r.n > MaxControlLine+64<<10 {
		return 0, errors.New("read past cap")
	}
	n := len(p)
	if n > 4096 {
		n = 4096
	}
	for i := 0; i < n; i++ {
		p[i] = r.b
	}
	r.n += n
	return n, nil
}
