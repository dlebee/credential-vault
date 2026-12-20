package wire

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
)

func TestWriteOpenBytes(t *testing.T) {
	tests := []struct {
		name string
		open Open
		want string
	}{
		{
			name: "control",
			open: Open{Plugin: "kubernetes"},
			want: "{\"plugin\":\"kubernetes\"}\n",
		},
		{
			name: "channel",
			open: Open{Plugin: "kubernetes", Daemon: "kubed", Channel: "kubectl"},
			want: "{\"plugin\":\"kubernetes\",\"daemon\":\"kubed\",\"channel\":\"kubectl\"}\n",
		},
		{
			name: "hello",
			open: Open{Plugin: "hello", Daemon: "hellod", Channel: "api"},
			want: "{\"plugin\":\"hello\",\"daemon\":\"hellod\",\"channel\":\"api\"}\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := WriteOpen(&buf, tt.open); err != nil {
				t.Fatal(err)
			}
			if buf.String() != tt.want {
				t.Fatalf("wrote %q, want %q", buf.String(), tt.want)
			}
			if tt.open.IsControl() == tt.open.IsChannel() {
				t.Fatalf("open %+v is both or neither", tt.open)
			}
		})
	}
}

func TestReadOpen(t *testing.T) {
	long := strings.Repeat("a", 63)
	pad := func(extra int) string {
		// {"plugin":"a"} is 14 bytes. Pad with spaces before the closing brace
		// so the content length is MaxOpenLine+extra.
		const head = `{"plugin":"a"`
		const tail = `}`
		n := MaxOpenLine + extra - len(head) - len(tail)
		if n < 0 {
			t.Fatalf("pad %d", extra)
		}
		return head + strings.Repeat(" ", n) + tail
	}

	tests := []struct {
		name    string
		line    string
		want    Open
		wantErr error
	}{
		{name: "control", line: "{\"plugin\":\"kubernetes\"}\n", want: Open{Plugin: "kubernetes"}},
		{
			name: "channel",
			line: "{\"plugin\":\"kubernetes\",\"daemon\":\"kubed\",\"channel\":\"kubectl\"}\n",
			want: Open{Plugin: "kubernetes", Daemon: "kubed", Channel: "kubectl"},
		},
		{
			name: "field order",
			line: "{\"channel\":\"api\",\"plugin\":\"hello\",\"daemon\":\"hellod\"}\n",
			want: Open{Plugin: "hello", Daemon: "hellod", Channel: "api"},
		},
		{
			name: "whitespace",
			line: "  { \"plugin\" : \"git\" }  \n",
			want: Open{Plugin: "git"},
		},
		{
			name: "unicode escape",
			line: "{\"plugin\":\"\\u0061\"}\n",
			want: Open{Plugin: "a"},
		},
		{name: "name len 1", line: "{\"plugin\":\"a\"}\n", want: Open{Plugin: "a"}},
		{name: "name len 63", line: "{\"plugin\":\"" + long + "\"}\n", want: Open{Plugin: long}},
		{name: "hyphen and digits", line: "{\"plugin\":\"a-1\"}\n", want: Open{Plugin: "a-1"}},
		{name: "only hyphen", line: "{\"plugin\":\"-\"}\n", want: Open{Plugin: "-"}},
		{name: "exact cap", line: pad(0) + "\n", want: Open{Plugin: "a"}},

		{name: "empty", line: "", wantErr: io.ErrUnexpectedEOF},
		{name: "no newline", line: "{\"plugin\":\"a\"}", wantErr: io.ErrUnexpectedEOF},
		{name: "blank line", line: "\n", wantErr: ErrMalformed},
		{name: "not object", line: "[]\n", wantErr: ErrMalformed},
		{name: "null", line: "null\n", wantErr: ErrMalformed},
		{name: "text", line: "ok\n", wantErr: ErrMalformed},
		{name: "missing plugin", line: "{}\n", wantErr: ErrMalformed},
		{name: "plugin number", line: "{\"plugin\":1}\n", wantErr: ErrMalformed},
		{name: "plugin null", line: "{\"plugin\":null}\n", wantErr: ErrMalformed},
		{name: "plugin empty", line: "{\"plugin\":\"\"}\n", wantErr: ErrInvalidName},
		{name: "uppercase", line: "{\"plugin\":\"Kubernetes\"}\n", wantErr: ErrInvalidName},
		{name: "underscore", line: "{\"plugin\":\"kube_d\"}\n", wantErr: ErrInvalidName},
		{name: "dot", line: "{\"plugin\":\"kube.d\"}\n", wantErr: ErrInvalidName},
		{name: "slash", line: "{\"plugin\":\"a/b\"}\n", wantErr: ErrInvalidName},
		{name: "space", line: "{\"plugin\":\"a b\"}\n", wantErr: ErrInvalidName},
		{name: "unicode", line: "{\"plugin\":\"ü\"}\n", wantErr: ErrInvalidName},
		{name: "name len 64", line: "{\"plugin\":\"" + long + "a\"}\n", wantErr: ErrInvalidName},
		{name: "unknown field", line: "{\"plugin\":\"a\",\"extra\":true}\n", wantErr: ErrMalformed},
		{name: "duplicate plugin", line: "{\"plugin\":\"a\",\"plugin\":\"b\"}\n", wantErr: ErrMalformed},
		{name: "daemon only", line: "{\"plugin\":\"a\",\"daemon\":\"kubed\"}\n", wantErr: ErrBadOpen},
		{name: "channel only", line: "{\"plugin\":\"a\",\"channel\":\"kubectl\"}\n", wantErr: ErrBadOpen},
		{name: "empty daemon", line: "{\"plugin\":\"a\",\"daemon\":\"\"}\n", wantErr: ErrInvalidName},
		{name: "trailing value", line: "{\"plugin\":\"a\"}{\"plugin\":\"b\"}\n", wantErr: ErrMalformed},
		{name: "trailing junk", line: "{\"plugin\":\"a\"} nope\n", wantErr: ErrMalformed},
		{name: "crlf", line: "{\"plugin\":\"a\"}\r\n", wantErr: ErrMalformed},
		{name: "over cap", line: pad(1) + "\n", wantErr: ErrLineTooLong},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ReadOpen(strings.NewReader(tt.line))
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("err = %v, want %v", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Fatalf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestReadOpenLeavesTail(t *testing.T) {
	r := bytes.NewReader([]byte("{\"plugin\":\"kubernetes\"}\nRAW"))
	got, err := ReadOpen(r)
	if err != nil {
		t.Fatal(err)
	}
	if got != (Open{Plugin: "kubernetes"}) {
		t.Fatalf("got %+v", got)
	}
	rest, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if string(rest) != "RAW" {
		t.Fatalf("tail %q", rest)
	}
}

func TestReadOpenStopsAtCap(t *testing.T) {
	r := &oneByteReader{b: 'x'}
	_, err := ReadOpen(r)
	if !errors.Is(err, ErrLineTooLong) {
		t.Fatalf("err = %v", err)
	}
	if r.n != MaxOpenLine+1 {
		t.Fatalf("read %d bytes, want %d", r.n, MaxOpenLine+1)
	}
}

func TestWriteOpenRejectsBeforeWriting(t *testing.T) {
	tests := []Open{
		{},
		{Plugin: "Kubernetes"},
		{Plugin: "a", Daemon: "kubed"},
		{Plugin: "a", Channel: "kubectl"},
		{Plugin: "a", Daemon: "Bad", Channel: "kubectl"},
		{Plugin: strings.Repeat("a", 64), Daemon: "kubed", Channel: "kubectl"},
	}
	for _, o := range tests {
		t.Run(fmt.Sprintf("%+v", o), func(t *testing.T) {
			var buf bytes.Buffer
			if err := WriteOpen(&buf, o); err == nil {
				t.Fatal("expected error")
			}
			if buf.Len() != 0 {
				t.Fatalf("wrote %q", buf.Bytes())
			}
		})
	}
}

func TestOpenRoundTrip(t *testing.T) {
	opens := []Open{
		{Plugin: "kubernetes"},
		{Plugin: "kubernetes", Daemon: "kubed", Channel: "kubectl"},
		{Plugin: "hello", Daemon: "hellod", Channel: "api"},
		{Plugin: strings.Repeat("b", 63), Daemon: strings.Repeat("c", 63), Channel: strings.Repeat("d", 63)},
	}
	for _, o := range opens {
		var buf bytes.Buffer
		if err := WriteOpen(&buf, o); err != nil {
			t.Fatal(err)
		}
		got, err := ReadOpen(&buf)
		if err != nil {
			t.Fatal(err)
		}
		if got != o {
			t.Fatalf("got %+v, want %+v", got, o)
		}
	}
}

func TestReply(t *testing.T) {
	reasonFit := strings.Repeat("r", MaxOpenLine-len("error "))
	tests := []struct {
		name    string
		write   error
		want    string
		wantErr error
	}{
		{name: "ok", write: nil, want: "ok\n"},
		{name: "plain", write: errors.New("unknown plugin"), want: "error unknown plugin\n"},
		{name: "reply error", write: &ReplyError{Reason: "no daemon"}, want: "error no daemon\n"},
		{name: "wrapped reply", write: fmt.Errorf("ctx: %w", &ReplyError{Reason: "locked"}), want: "error locked\n"},
		{name: "spaces", write: errors.New(" two  words "), want: "error  two  words \n"},
		{name: "exact cap", write: errors.New(reasonFit), want: "error " + reasonFit + "\n"},
		{name: "empty", write: errors.New(""), wantErr: ErrMalformed},
		{name: "empty reply", write: &ReplyError{}, wantErr: ErrMalformed},
		{name: "newline", write: errors.New("a\nb"), wantErr: ErrMalformed},
		{name: "cr", write: errors.New("a\rb"), wantErr: ErrMalformed},
		{name: "too long", write: errors.New(reasonFit + "x"), wantErr: ErrLineTooLong},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			err := WriteReply(&buf, tt.write)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("err = %v, want %v", err, tt.wantErr)
				}
				if buf.Len() != 0 {
					t.Fatalf("wrote %q", buf.Bytes())
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if buf.String() != tt.want {
				t.Fatalf("wrote %q, want %q", buf.String(), tt.want)
			}
			got := ReadReply(bytes.NewReader(buf.Bytes()))
			if tt.write == nil {
				if got != nil {
					t.Fatal(got)
				}
				return
			}
			var re *ReplyError
			if !errors.As(got, &re) || !errors.Is(got, ErrRefused) {
				t.Fatalf("read %v", got)
			}
			wantReason := strings.TrimPrefix(strings.TrimSuffix(tt.want, "\n"), "error ")
			if re.Reason != wantReason {
				t.Fatalf("reason %q, want %q", re.Reason, wantReason)
			}
		})
	}
}

func TestReadReplyMalformed(t *testing.T) {
	tests := []struct {
		line    string
		wantErr error
	}{
		{"OK\n", ErrMalformed},
		{"ok \n", ErrMalformed},
		{"error\n", ErrMalformed},
		{"error \n", ErrMalformed},
		{"okay\n", ErrMalformed},
		{"{\"ok\":true}\n", ErrMalformed},
		{"", io.ErrUnexpectedEOF},
		{"ok", io.ErrUnexpectedEOF},
		{strings.Repeat("z", MaxOpenLine+1) + "\n", ErrLineTooLong},
	}
	for _, tt := range tests {
		err := ReadReply(strings.NewReader(tt.line))
		if !errors.Is(err, tt.wantErr) {
			t.Errorf("%q: err = %v, want %v", tt.line, err, tt.wantErr)
		}
	}
}

func TestReadReplyLeavesTail(t *testing.T) {
	r := bytes.NewReader([]byte("ok\nNEXT"))
	if err := ReadReply(r); err != nil {
		t.Fatal(err)
	}
	rest, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if string(rest) != "NEXT" {
		t.Fatalf("tail %q", rest)
	}
}

func TestHandshakeOnConns(t *testing.T) {
	for _, kind := range []string{"pipe", "unix"} {
		t.Run(kind, func(t *testing.T) {
			app, sup := testPair(t, kind)
			setSoon(t, app, sup)
			want := Open{Plugin: "kubernetes", Daemon: "kubed", Channel: "kubectl"}
			errCh := make(chan error, 1)
			go func() {
				got, err := ReadOpen(sup)
				if err != nil {
					errCh <- err
					return
				}
				if got != want {
					errCh <- fmt.Errorf("supervisor got %+v", got)
					return
				}
				errCh <- WriteReply(sup, errors.New("unknown plugin"))
			}()
			if err := WriteOpen(app, want); err != nil {
				t.Fatal(err)
			}
			err := ReadReply(app)
			if werr := <-errCh; werr != nil {
				t.Fatal(werr)
			}
			var re *ReplyError
			if !errors.As(err, &re) || re.Reason != "unknown plugin" {
				t.Fatalf("reply %v", err)
			}
		})
	}
}

func TestOpenThenRawOnConns(t *testing.T) {
	for _, kind := range []string{"pipe", "unix"} {
		t.Run(kind, func(t *testing.T) {
			app, sup := testPair(t, kind)
			setSoon(t, app, sup)
			errCh := make(chan error, 1)
			go func() {
				var buf bytes.Buffer
				if err := WriteOpen(&buf, Open{Plugin: "hello", Daemon: "hellod", Channel: "api"}); err != nil {
					errCh <- err
					return
				}
				buf.WriteString("RAW")
				if _, err := app.Write(buf.Bytes()); err != nil {
					errCh <- err
					return
				}
				errCh <- app.Close()
			}()
			got, err := ReadOpen(sup)
			if err != nil {
				t.Fatal(err)
			}
			if !got.IsChannel() || got.Plugin != "hello" || got.Daemon != "hellod" || got.Channel != "api" {
				t.Fatalf("got %+v", got)
			}
			rest, err := io.ReadAll(sup)
			if err != nil {
				t.Fatal(err)
			}
			if err := <-errCh; err != nil {
				t.Fatal(err)
			}
			if string(rest) != "RAW" {
				t.Fatalf("tail %q", rest)
			}
		})
	}
}

func ExampleWriteOpen() {
	var buf bytes.Buffer
	if err := WriteOpen(&buf, Open{Plugin: "kubernetes"}); err != nil {
		fmt.Println(err)
		return
	}
	if err := WriteOpen(&buf, Open{Plugin: "kubernetes", Daemon: "kubed", Channel: "kubectl"}); err != nil {
		fmt.Println(err)
		return
	}
	if err := WriteReply(&buf, nil); err != nil {
		fmt.Println(err)
		return
	}
	if err := WriteReply(&buf, &ReplyError{Reason: "unknown plugin"}); err != nil {
		fmt.Println(err)
		return
	}
	fmt.Print(buf.String())
	// Output:
	// {"plugin":"kubernetes"}
	// {"plugin":"kubernetes","daemon":"kubed","channel":"kubectl"}
	// ok
	// error unknown plugin
}

func testPair(t *testing.T, kind string) (app, sup net.Conn) {
	t.Helper()
	switch kind {
	case "pipe":
		app, sup = net.Pipe()
		t.Cleanup(func() {
			app.Close()
			sup.Close()
		})
		return app, sup
	case "unix":
		app, sup = unixPair(t)
		return app, sup
	default:
		t.Fatalf("unknown kind %q", kind)
		return nil, nil
	}
}

// oneByteReader yields b forever, one byte per Read, and counts calls that
// returned a byte.
type oneByteReader struct {
	b byte
	n int
}

func (r *oneByteReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	p[0] = r.b
	r.n++
	return 1, nil
}

// Ensure a refused open still mentions the sentinel when wrapped by ReadReply.
func TestReplyErrorUnwrap(t *testing.T) {
	err := ReadReply(strings.NewReader("error locked\n"))
	if !errors.Is(err, ErrRefused) {
		t.Fatal(err)
	}
	var re *ReplyError
	if !errors.As(err, &re) {
		t.Fatal(err)
	}
	if re.Error() != "open refused: locked" {
		t.Fatalf("text %q", re.Error())
	}
	if (*ReplyError)(nil).Error() == "" {
		t.Fatal("nil ReplyError")
	}
}
