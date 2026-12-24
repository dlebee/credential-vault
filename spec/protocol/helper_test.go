package protocol

import (
	"encoding/json"
	"testing"
)

func TestStartParamsHelper(t *testing.T) {
	cases := []struct {
		helper string
		ok     bool
	}{
		{"", true},
		{"/Applications/Credential Vault.app/Contents/MacOS/cv-helper", true},
		{"C:/Program Files/Credential Vault/cv.exe", true},
		{`C:\Program Files\Credential Vault\cv.exe`, false},
		{"C:cv.exe", false},
		{"/usr/local/bin/cv", true},
		{"relative/cv", false},
		{"/tmp/a\"b", false},
		{"/tmp/$HOME", false},
		{"/tmp/a\nb", false},
		{"/tmp/a'b", false},
	}
	for _, c := range cases {
		p := StartParams{Vault: "prod", Helper: c.helper}
		err := p.Validate()
		if (err == nil) != c.ok {
			t.Errorf("helper %q: err=%v, want ok=%v", c.helper, err, c.ok)
		}
	}
}

func TestStartParamsHelperRoundTrip(t *testing.T) {
	in := StartParams{Vault: "prod", Helper: "/Applications/Credential Vault.app/Contents/MacOS/cv-helper"}
	data, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	out, err := DecodeStartParams(data)
	if err != nil {
		t.Fatal(err)
	}
	if out.Helper != in.Helper {
		t.Fatalf("helper lost in the round trip: got %q from %s", out.Helper, data)
	}
	without, err := json.Marshal(StartParams{Vault: "prod"})
	if err != nil {
		t.Fatal(err)
	}
	if string(without) != `{"vault":"prod","channels":{},"variables":{}}` {
		t.Fatalf("an empty helper must be omitted: %s", without)
	}
	if _, err := DecodeStartParams([]byte(`{"vault":"prod","helper":"relative/cv"}`)); err == nil {
		t.Fatal("a relative helper must be refused")
	}
}

// The exports folder reaches the plugin: a plugin view shows real paths.
func TestStartParamsExportsRoundTrip(t *testing.T) {
	in := StartParams{Vault: "dev", Exports: "/Users/someone/.cv-rewrite-setup/exports/kubernetes"}
	data, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	out, err := DecodeStartParams(data)
	if err != nil {
		t.Fatal(err)
	}
	if out.Exports != in.Exports {
		t.Fatalf("exports lost in the round trip: got %q from %s", out.Exports, data)
	}
	for _, bad := range []string{"relative/exports", "/tmp/a\nb", "/tmp/$HOME"} {
		if err := (StartParams{Vault: "dev", Exports: bad}).Validate(); err == nil {
			t.Errorf("exports %q accepted", bad)
		}
	}
}
