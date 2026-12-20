package main

import "encoding/json"

// JSStringLiteral returns a JavaScript string literal for s, including the
// surrounding quotes. encoding/json escapes quotes, backslashes, controls,
// U+2028, U+2029, and HTML-sensitive bytes, so the result is safe inside
// evaluateJavaScript source.
func JSStringLiteral(s string) string {
	b, err := json.Marshal(s)
	if err != nil {
		return `""`
	}
	return string(b)
}

// CVReceiveJS is the evaluateJavaScript source that delivers one app-to-UI
// message. ui/src/bridge.js defines window.cvReceive and JSON-parses a string.
func CVReceiveJS(msg []byte) string {
	return "window.cvReceive(" + JSStringLiteral(string(msg)) + ")"
}
