package protocol_test

import (
	"testing"

	"github.com/dlebee/credential-vault/spec/protocol"
)

func TestParseID(t *testing.T) {
	t.Parallel()
	tests := []struct {
		id    string
		name  string
		major int
		ok    bool
	}{
		{id: "cv.plugin.v1", name: "cv.plugin", major: 1, ok: true},
		{id: "cv.plugin.v2", name: "cv.plugin", major: 2, ok: true},
		{id: "cv.plugin.v10", name: "cv.plugin", major: 10, ok: true},
		{id: "cv.other.v1", name: "cv.other", major: 1, ok: true},
		{id: "ab.v1", name: "ab", major: 1, ok: true},
		{id: "", ok: false},
		{id: "cv.plugin", ok: false},
		{id: "cv.plugin.v", ok: false},
		{id: "cv.plugin.v0", ok: false},
		{id: "cv.plugin.v01", ok: false},
		{id: "cv.plugin.v1.2", ok: false},
		{id: "CV.plugin.v1", ok: false},
		{id: "cv.plugin.v1 ", ok: false},
		{id: " cv.plugin.v1", ok: false},
		{id: "cv.plugin.V1", ok: false},
		{id: "cv..plugin.v1", ok: false},
	}
	for _, test := range tests {
		t.Run(test.id, func(t *testing.T) {
			t.Parallel()
			got, err := protocol.ParseID(test.id)
			if test.ok {
				if err != nil {
					t.Fatalf("ParseID: %v", err)
				}
				if got.Name != test.name || got.Major != test.major {
					t.Fatalf("ParseID = %+v, want name %s major %d", got, test.name, test.major)
				}
				if got.String() != test.id {
					t.Fatalf("String = %q, want %q", got.String(), test.id)
				}
				return
			}
			if err == nil {
				t.Fatalf("ParseID(%q) = %+v, want an error", test.id, got)
			}
		})
	}
}

func TestSupports(t *testing.T) {
	t.Parallel()
	if !protocol.Supports(protocol.ProtocolID) {
		t.Fatal("Supports(cv.plugin.v1) = false")
	}
	if protocol.Supports("cv.plugin.v2") {
		t.Fatal("Supports(cv.plugin.v2) = true")
	}
	if protocol.Supports("cv.other.v1") {
		t.Fatal("Supports(cv.other.v1) = true")
	}
	if protocol.Supports("not a protocol") {
		t.Fatal("Supports(malformed) = true")
	}
	parsed, err := protocol.ParseID(protocol.ProtocolID)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Name != protocol.ProtocolName || parsed.Major != protocol.ProtocolMajor {
		t.Fatalf("parsed our id as %+v", parsed)
	}
	if parsed.String() != protocol.ProtocolID {
		t.Fatalf("String = %q", parsed.String())
	}
}

func TestMethodClasses(t *testing.T) {
	t.Parallel()
	app := []string{protocol.MethodStart, protocol.MethodStop, protocol.MethodUI, protocol.MethodMerge}
	plugin := []string{protocol.MethodDaemon, protocol.MethodExport, protocol.MethodAskHost, protocol.MethodAddTool, protocol.MethodStore}
	notes := []string{protocol.MethodAudit, protocol.MethodLog}
	for _, method := range app {
		if !protocol.IsAppMethod(method) || protocol.IsPluginMethod(method) || protocol.IsNotificationMethod(method) {
			t.Fatalf("%s classified wrong", method)
		}
	}
	for _, method := range plugin {
		if !protocol.IsPluginMethod(method) || protocol.IsAppMethod(method) || protocol.IsNotificationMethod(method) {
			t.Fatalf("%s classified wrong", method)
		}
	}
	for _, method := range notes {
		if !protocol.IsNotificationMethod(method) || protocol.IsAppMethod(method) || protocol.IsPluginMethod(method) {
			t.Fatalf("%s classified wrong", method)
		}
	}
	if protocol.IsAppMethod("listContexts") || protocol.IsPluginMethod("listContexts") || protocol.IsNotificationMethod("listContexts") {
		t.Fatal("daemon method listContexts is part of cv.plugin.v1")
	}
}

func TestErrorCodes(t *testing.T) {
	t.Parallel()
	if protocol.CodeParseError != -32700 ||
		protocol.CodeInvalidRequest != -32600 ||
		protocol.CodeMethodNotFound != -32601 ||
		protocol.CodeInvalidParams != -32602 ||
		protocol.CodeInternalError != -32603 {
		t.Fatal("standard codes drifted")
	}
	if !protocol.IsServerError(-32000) || !protocol.IsServerError(-32099) || !protocol.IsServerError(-32050) {
		t.Fatal("server error range rejected a reserved code")
	}
	if protocol.IsServerError(-32100) || protocol.IsServerError(-31999) || protocol.IsServerError(protocol.CodeParseError) {
		t.Fatal("server error range accepted a code outside it")
	}
}

func TestID(t *testing.T) {
	t.Parallel()
	num := protocol.NumberID(0)
	if n, ok := num.Int(); !ok || n != 0 {
		t.Fatalf("number id = %v %v", n, ok)
	}
	neg := protocol.NumberID(-7)
	if n, ok := neg.Int(); !ok || n != -7 {
		t.Fatalf("negative id = %v %v", n, ok)
	}
	text, err := protocol.StringID("")
	if err != nil {
		t.Fatal(err)
	}
	if s, ok := text.Text(); !ok || s != "" {
		t.Fatalf("empty string id = %q %v", s, ok)
	}
	if _, err := protocol.StringID("has\nnewline"); err == nil {
		t.Fatal("string id accepted a control character")
	}
	long := make([]byte, protocol.MaxIDBytes+1)
	for i := range long {
		long[i] = 'a'
	}
	if _, err := protocol.StringID(string(long)); err == nil {
		t.Fatal("string id accepted an oversized id")
	}
	if !protocol.NullID().IsNull() || protocol.NumberID(1).IsNull() {
		t.Fatal("IsNull")
	}
	if !protocol.NumberID(1).Equal(protocol.NumberID(1)) || protocol.NumberID(1).Equal(protocol.NumberID(2)) {
		t.Fatal("Equal")
	}
	if (protocol.ID{}).String() != "<invalid id>" {
		t.Fatalf("unset id String = %s", (protocol.ID{}).String())
	}
}
