package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestJSStringLiteralEscapes(t *testing.T) {
	cases := []string{
		`plain`,
		`quote " here`,
		`backslash \ here`,
		"line\nbreak",
		"tab\there",
		"</script><script>alert(1)</script>",
		"sep\u2028line\u2029para",
		"unicode café 🔑",
		`{"id":"1","ok":true}`,
	}
	for _, s := range cases {
		lit := JSStringLiteral(s)
		if len(lit) < 2 || lit[0] != '"' || lit[len(lit)-1] != '"' {
			t.Errorf("%q: not a quoted literal: %s", s, lit)
			continue
		}
		if strings.Contains(lit, "\u2028") || strings.Contains(lit, "\u2029") {
			t.Errorf("%q: raw line separator in literal", s)
		}
		var back string
		if err := json.Unmarshal([]byte(lit), &back); err != nil {
			t.Errorf("%q: literal is not JSON: %v (%s)", s, err, lit)
			continue
		}
		if back != s {
			t.Errorf("round trip %q -> %q", s, back)
		}
	}
}

func TestCVReceiveJS(t *testing.T) {
	msg := []byte(`{"id":"1","ok":true,"result":{"text":"a \"quote\" and </script>"}}`)
	js := CVReceiveJS(msg)
	if !strings.HasPrefix(js, "window.cvReceive(") || !strings.HasSuffix(js, ")") {
		t.Fatalf("shape: %s", js)
	}
	arg := strings.TrimSuffix(strings.TrimPrefix(js, "window.cvReceive("), ")")
	var got string
	if err := json.Unmarshal([]byte(arg), &got); err != nil {
		t.Fatalf("argument is not a JSON string: %v (%s)", err, arg)
	}
	if got != string(msg) {
		t.Fatalf("payload %q want %q", got, msg)
	}
	if strings.Contains(js, "</script>") {
		t.Fatal("unescaped </script> in evaluateJavaScript source")
	}
}
