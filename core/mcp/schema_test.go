package mcp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"testing"
)

func TestToolSchemasMatchOldServer(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller")
	}
	oldPath := filepath.Join(filepath.Dir(thisFile), "..", "..", "src", "cmd", "cv", "mcp.go")
	src, err := os.ReadFile(oldPath)
	if err != nil {
		t.Fatalf("read old server: %v", err)
	}
	oldNames := oldToolNames(string(src))
	if len(oldNames) == 0 {
		t.Fatal("no tool names found in src/cmd/cv/mcp.go")
	}
	if len(oldNames)+len(newTools) != len(Tools) {
		t.Fatalf("tool count: ours %d old %d (%v) new %d", len(Tools), len(oldNames), oldNames, len(newTools))
	}
	for i, name := range newTools {
		if got := Tools[len(oldNames)+i].Name; got != name {
			t.Errorf("new tool %d: %q, want %q", i, got, name)
		}
	}
	for i, name := range oldNames {
		if Tools[i].Name != name {
			t.Errorf("tool %d: ours %q old %q", i, Tools[i].Name, name)
		}
	}

	want := oldInputSchemas()
	for _, tool := range Tools[:len(oldNames)] {
		got, err := json.Marshal(tool.Schema)
		if err != nil {
			t.Fatal(err)
		}
		exp, ok := want[tool.Name]
		if !ok {
			t.Errorf("no expected schema for %s", tool.Name)
			continue
		}
		var gotV, expV any
		if err := json.Unmarshal(got, &gotV); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(exp, &expV); err != nil {
			t.Fatal(err)
		}
		gotV = withoutAddedOptional(t, tool.Name, gotV)
		if !jsonEqual(gotV, expV) {
			t.Errorf("%s schema\n got %s\nwant %s", tool.Name, got, exp)
		}
	}

	listing := ToolsListing()
	if len(listing) != len(Tools) {
		t.Fatalf("listing %d", len(listing))
	}
	for i, item := range listing {
		m := item.(map[string]any)
		if m["name"] != Tools[i].Name {
			t.Errorf("listing name %v", m["name"])
		}
		schema, _ := json.Marshal(m["inputSchema"])
		wantSchema, _ := json.Marshal(Tools[i].Schema)
		if string(schema) != string(wantSchema) {
			t.Errorf("%s listing schema drifted", Tools[i].Name)
		}
	}
}

func oldToolNames(src string) []string {
	start := regexp.MustCompile(`var mcpTools = \[\]mcpTool\{`).FindStringIndex(src)
	if start == nil {
		return nil
	}
	rest := src[start[1]:]
	end := regexp.MustCompile(`\n\}`).FindStringIndex(rest)
	if end != nil {
		rest = rest[:end[0]]
	}
	var names []string
	for _, m := range regexp.MustCompile(`Name:\s*"([^"]+)"`).FindAllStringSubmatch(rest, -1) {
		names = append(names, m[1])
	}
	return names
}

func jsonEqual(a, b any) bool {
	ab, _ := json.Marshal(a)
	bb, _ := json.Marshal(b)
	return string(ab) == string(bb)
}

// oldInputSchemas is the previous server's input schemas, copied from
// src/cmd/cv/mcp.go (pVault, obj, and each tool's Schema).
func oldInputSchemas() map[string][]byte {
	pVault := map[string]any{"type": "string", "description": "Vault name from list_vaults.", "pattern": `^[a-z0-9][a-z0-9-]{0,31}$`}
	obj := func(props map[string]any, req ...string) map[string]any {
		if req == nil {
			req = []string{}
		}
		return map[string]any{"type": "object", "properties": props, "required": req, "additionalProperties": false}
	}
	schemas := map[string]map[string]any{
		"list_vaults":    obj(map[string]any{}),
		"describe_vault": obj(map[string]any{"vault": pVault}, "vault"),
		"get_vault_activity": obj(map[string]any{"vault": pVault,
			"limit": map[string]any{"type": "integer", "minimum": 1, "maximum": 50, "description": "Most entries (default 20)."}}, "vault"),
		"whoami": obj(map[string]any{}),
		"unlock_vault": obj(map[string]any{"vault": pVault,
			"reason":  map[string]any{"type": "string", "maxLength": 300, "description": "What you will do, in a few words, e.g. \"run kubectl get pods in prod-eu\". Shown to the user in quotes, cut to 100 characters."},
			"minutes": map[string]any{"type": "integer", "minimum": 1, "maximum": 1440, "description": "A shorter window than the vault's own (optional). Never longer."}},
			"vault", "reason"),
		"lock_vault": obj(map[string]any{"vault": pVault}, "vault"),
	}
	out := map[string][]byte{}
	for k, v := range schemas {
		b, _ := json.Marshal(v)
		out[k] = b
	}
	return out
}

func TestOldSourceStillHasSchemaLiterals(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller")
	}
	oldPath := filepath.Join(filepath.Dir(thisFile), "..", "..", "src", "cmd", "cv", "mcp.go")
	src, err := os.ReadFile(oldPath)
	if err != nil {
		t.Fatalf("read old server: %v", err)
	}
	text := string(src)
	for _, lit := range []string{
		"`^[a-z0-9][a-z0-9-]{0,31}$`",
		`"maxLength": 300`,
		`"minimum": 1, "maximum": 50`,
		`"minimum": 1, "maximum": 1440`,
		`"additionalProperties": false`,
		`Vault name from list_vaults.`,
	} {
		if !regexp.MustCompile(regexp.QuoteMeta(lit)).MatchString(text) {
			t.Errorf("old server no longer contains %s", lit)
		}
	}
}

// newTools are the tools the old server did not have.
var newTools = []string{"add_temporary_rule", "remove_temporary_rule"}

// addedSinceOld lists, per tool, the input properties added after the old
// server. Old clients never send them, so each must stay optional. Nothing
// else may differ from the old schemas.
var addedSinceOld = map[string][]string{
	// The unlock method to ask instead of the user's primary one.
	// extend asks for more time on an open vault; without it nothing is extended.
	"unlock_vault": {"method", "extend"},
}

func withoutAddedOptional(t *testing.T, tool string, schema any) any {
	t.Helper()
	added := addedSinceOld[tool]
	if len(added) == 0 {
		return schema
	}
	m, ok := schema.(map[string]any)
	if !ok {
		t.Fatalf("%s: schema is not an object", tool)
	}
	props, _ := m["properties"].(map[string]any)
	req, _ := m["required"].([]any)
	out := map[string]any{}
	for k, v := range m {
		out[k] = v
	}
	kept := map[string]any{}
	for k, v := range props {
		kept[k] = v
	}
	for _, name := range added {
		if _, ok := kept[name]; !ok {
			t.Errorf("%s: added property %q is missing", tool, name)
		}
		for _, r := range req {
			if r == name {
				t.Errorf("%s: added property %q must stay optional for old clients", tool, name)
			}
		}
		delete(kept, name)
	}
	out["properties"] = kept
	return out
}
