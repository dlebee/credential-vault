package wire

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"testing"
)

func FuzzReadOpen(f *testing.F) {
	seeds := []string{
		"{\"plugin\":\"kubernetes\"}\n",
		"{\"plugin\":\"kubernetes\",\"daemon\":\"kubed\",\"channel\":\"kubectl\"}\n",
		"{\"plugin\":\"hello\",\"daemon\":\"hellod\",\"channel\":\"api\"}\n",
		"{\"channel\":\"kubectl\",\"daemon\":\"kubed\",\"plugin\":\"kubernetes\"}\n",
		"  { \"plugin\" : \"git\" }  \n",
		"\n",
		"",
		"{}\n",
		"null\n",
		"[]\n",
		"{\"plugin\":\"Kubernetes\"}\n",
		"{\"plugin\":\"kubernetes\",\"extra\":true}\n",
		"{\"plugin\":\"kubernetes\",\"daemon\":\"kubed\"}\n",
		"{\"plugin\":\"a\",\"plugin\":\"b\"}\n",
		"{\"plugin\":\"a\"}{\"plugin\":\"b\"}\n",
		"ok\n",
		"{\"plugin\":\"a\"}",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := ReadOpen(bytes.NewReader(data))
		if err != nil {
			return
		}
		if !got.IsControl() && !got.IsChannel() {
			t.Fatalf("accepted %+v", got)
		}
		var buf bytes.Buffer
		if err := WriteOpen(&buf, got); err != nil {
			t.Fatalf("rewrite %+v: %v", got, err)
		}
		again, err := ReadOpen(&buf)
		if err != nil {
			t.Fatalf("reread: %v", err)
		}
		if again != got {
			t.Fatalf("round trip %+v vs %+v", got, again)
		}
	})
}

func FuzzDecode(f *testing.F) {
	seeds := []string{
		"{\"daemon\":\"kubed\",\"msg\":{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"listContexts\"}}\n",
		"{\"daemon\":\"kubed\",\"msg\":{}}\n{\"daemon\":\"hellod\",\"msg\":{\"method\":\"progress\"}}\n",
		"{\"daemon\":\"a\",\"msg\":{\"a\":1,\"a\":2}}\n",
		"\n",
		"",
		"{",
		"{\"daemon\":\"a\",\"msg\":{}}\n\n{\"daemon\":\"b\",\"msg\":{\"x\":1}}\n",
		"[]\n",
		"{\"daemon\":\"a\",\"msg\":null}\n",
		"{\"daemon\":\"A\",\"msg\":{}}\n",
		"{\"msg\":{},\"daemon\":\"a\",\"extra\":1}\n",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		newlines := bytes.Count(data, []byte{'\n'})
		d := NewDecoder(bytes.NewReader(data))
		ok := 0
		for steps := 0; ; steps++ {
			if steps > newlines+1 {
				t.Fatal("decode made no progress")
			}
			c, err := d.Decode()
			if err == io.EOF {
				return
			}
			if err != nil {
				if errors.Is(err, ErrMalformed) || errors.Is(err, ErrInvalidName) || errors.Is(err, ErrBadOpen) {
					continue
				}
				return
			}
			ok++
			if ok > newlines {
				t.Fatalf("decoded %d messages from %d lines", ok, newlines)
			}
			if !validName(c.Daemon) {
				t.Fatalf("daemon %q", c.Daemon)
			}
			trim := bytes.TrimSpace(c.Msg)
			if len(trim) == 0 || trim[0] != '{' || !json.Valid(c.Msg) || bytes.ContainsAny(c.Msg, "\r\n") {
				t.Fatalf("msg %q", c.Msg)
			}
			var buf bytes.Buffer
			if err := NewEncoder(&buf).Encode(c); err != nil {
				t.Fatalf("re-encode %#v: %v", c, err)
			}
			back, err := NewDecoder(&buf).Decode()
			if err != nil {
				t.Fatalf("re-decode: %v", err)
			}
			if back.Daemon != c.Daemon || !bytes.Equal(back.Msg, c.Msg) {
				t.Fatalf("round trip %+v vs %+v", c, back)
			}
		}
	})
}
