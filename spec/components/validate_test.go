package components

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// labReject is the lab validator's error text for each file in testdata/reject.
var labReject = map[string]string{
	"unknown-component.json":         `$: unknown component "html"`,
	"unknown-prop.json":              `$.text.onclick: unknown prop`,
	"nested-unknown.json":            `$.stack[1]: unknown component "script"`,
	"javascript-url.json":            `$.deviceCode.url: url must be https`,
	"javascript-url-xxxx.json":       `$.deviceCode.url: url must be https`,
	"http-url.json":                  `$.deviceCode.url: url must be https`,
	"two-keys.json":                  `$: node must have exactly one key`,
	"wrong-type.json":                `$.text.value: expected string`,
	"needs-select-none.json":         `$.stack[1].button.needs: needs a table with select single or many`,
	"table-selected-unknown.json":    `$.table.selected[0]: unknown row`,
	"form-cancel-no-id.json":         `$.form.cancel.id: missing prop`,
	"table-selected-single-two.json": `$.table.selected: single select takes at most one row`,
	"switch-in-form.json":            `$.form.children[0].switch: a switch acts at once and cannot be inside a form`,
}

func TestFixtures(t *testing.T) {
	dir := filepath.Join("..", "..", "docs", "rewrite", "samples", "components")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read fixtures: %v", err)
	}
	n := 0
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		n++
		t.Run(name, func(t *testing.T) {
			body, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			if err := Validate(body); err != nil {
				t.Fatalf("fixture %s: %v", name, err)
			}
		})
	}
	if n == 0 {
		t.Fatal("no fixture json files")
	}
}

func TestLabFiles(t *testing.T) {
	t.Run("reject", func(t *testing.T) {
		dir := filepath.Join("testdata", "reject")
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		seen := map[string]bool{}
		for _, entry := range entries {
			name := entry.Name()
			if !strings.HasSuffix(name, ".json") {
				continue
			}
			seen[name] = true
			want, ok := labReject[name]
			if !ok {
				t.Errorf("no expected error for %s", name)
				continue
			}
			body, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			got := Validate(body)
			if got == nil {
				t.Errorf("%s: accepted, want %s", name, want)
				continue
			}
			if got.Error() != want {
				t.Errorf("%s:\n got %s\nwant %s", name, got.Error(), want)
			}
			var pathErr *Error
			if !errors.As(got, &pathErr) {
				t.Errorf("%s: error is %T, want *Error", name, got)
			}
		}
		for name := range labReject {
			if !seen[name] {
				t.Errorf("missing testdata/reject/%s", name)
			}
		}
	})

	t.Run("accept", func(t *testing.T) {
		dir := filepath.Join("testdata", "accept")
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, entry := range entries {
			name := entry.Name()
			if !strings.HasSuffix(name, ".json") {
				continue
			}
			n++
			body, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			if err := Validate(body); err != nil {
				t.Errorf("%s: %v", name, err)
			}
		}
		if n == 0 {
			t.Fatal("no accept fixtures")
		}
	})
}

func TestTrees(t *testing.T) {
	cases := []struct {
		name string
		json string
		want string // empty accepts
	}{
		{"empty object", `{}`, `$: node must have exactly one key`},
		{"null", `null`, `$: expected node object`},
		{"array", `[]`, `$: expected node object`},
		{"string", `"x"`, `$: expected node object`},
		{"number", `1`, `$: expected node object`},
		{"bool", `true`, `$: expected node object`},
		{"divider", `{"divider":{}}`, ""},
		{"divider prop", `{"divider":{"x":1}}`, `$.divider.x: unknown prop`},
		{"divider null", `{"divider":null}`, `$.divider: expected props object`},
		{"stack object", `{"stack":{"children":[]}}`, `$.stack: expected children array`},
		{"stack empty", `{"stack":[]}`, ""},
		{"text empty", `{"text":{"value":""}}`, ""},
		{"text missing", `{"text":{}}`, `$.text.value: missing prop`},
		{"text null", `{"text":{"value":null}}`, `$.text.value: expected string`},
		{"text tone", `{"text":{"value":"a","tone":"default"}}`, ""},
		{"text tone bad", `{"text":{"value":"a","tone":"neutral"}}`, `$.text.tone: expected one of default|muted|error`},
		{"unknown prop order", `{"text":{"value":"a","zebra":1,"alpha":2}}`, `$.text.zebra: unknown prop`},
		{"unknown before value", `{"text":{"onclick":"o","value":"a"}}`, `$.text.onclick: unknown prop`},
		{"dup key last wins", `{"text":{"value":1,"value":"ok"}}`, ""},
		{"dup key last fails", `{"text":{"value":"ok","value":1}}`, `$.text.value: expected string`},
		{"heading default", `{"heading":{"value":"a"}}`, ""},
		{"heading 1", `{"heading":{"value":"a","level":1}}`, ""},
		{"heading 3", `{"heading":{"value":"a","level":3}}`, ""},
		{"heading 2e0", `{"heading":{"value":"a","level":2e0}}`, ""},
		{"heading 0", `{"heading":{"value":"a","level":0}}`, `$.heading.level: expected 1, 2 or 3`},
		{"heading 4", `{"heading":{"value":"a","level":4}}`, `$.heading.level: expected 1, 2 or 3`},
		{"heading 1.5", `{"heading":{"value":"a","level":1.5}}`, `$.heading.level: expected 1, 2 or 3`},
		{"heading string", `{"heading":{"value":"a","level":"2"}}`, `$.heading.level: expected 1, 2 or 3`},
		{"heading inf", `{"heading":{"value":"a","level":1e309}}`, `$.heading.level: expected 1, 2 or 3`},
		{"badge", `{"badge":{"text":"t","tone":"ready"}}`, ""},
		{"badge bad", `{"badge":{"text":"t","tone":"muted"}}`, `$.badge.tone: expected one of neutral|ready|warning|error`},
		{"status fix", `{"status":{"level":"warning","text":"t","fixId":"fix"}}`, ""},
		{"status bad", `{"status":{"level":"info","text":"t"}}`, `$.status.level: expected one of ready|warning|error`},
		{"code empty", `{"code":{"value":""}}`, ""},
		{"copy", `{"copyLine":{"value":"v","label":"L"}}`, ""},
		{"device countdown", `{"deviceCode":{"url":"https://github.com/login/device","code":"AB12","expiresAt":"2026-12-20T08:15:00Z","nextCheckAt":"2026-12-20T08:00:05Z","every":5}}`, ""},
		{"device bad time", `{"deviceCode":{"url":"https://github.com/login/device","code":"AB12","expiresAt":"soon"}}`, `$.deviceCode.expiresAt: expected RFC 3339 time`},
		{"device bad every", `{"deviceCode":{"url":"https://github.com/login/device","code":"AB12","every":0}}`, `$.deviceCode.every: expected 1..600 seconds`},
		{"log empty", `{"log":{"lines":[]}}`, ""},
		{"log number", `{"log":{"lines":[1]}}`, `$.log.lines[0]: expected string`},
		{"kv empty", `{"keyValue":{"items":[]}}`, ""},
		{"kv strings", `{"keyValue":{"items":[{"key":"","value":""}]}}`, ""},
		{"progress 0", `{"progress":{"value":0}}`, ""},
		{"progress 100", `{"progress":{"value":100}}`, ""},
		{"progress -0", `{"progress":{"value":-0}}`, ""},
		{"progress 1e2", `{"progress":{"value":1e2}}`, ""},
		{"progress 100.5", `{"progress":{"value":100.5}}`, `$.progress.value: expected 0..100`},
		{"progress -1", `{"progress":{"value":-1}}`, `$.progress.value: expected 0..100`},
		{"progress string", `{"progress":{"value":"10"}}`, `$.progress.value: expected number`},
		{"progress bool", `{"progress":{"value":true}}`, `$.progress.value: expected number`},
		{"progress inf", `{"progress":{"value":1e309}}`, `$.progress.value: expected number`},
		{"progress -inf", `{"progress":{"value":-1e309}}`, `$.progress.value: expected number`},
		{"overflow prop", `{"text":{"value":"ok","extra":1e309}}`, `$.text.extra: unknown prop`},
		{"field secret", `{"field":{"id":"f","kind":"secret","label":"N"}}`, ""},
		{"field number", `{"field":{"id":"f","kind":"number","label":"N","value":1.5}}`, ""},
		{"field number string", `{"field":{"id":"f","kind":"number","label":"N","value":"1"}}`, `$.field.value: expected number`},
		{"field text number", `{"field":{"id":"f","kind":"text","label":"N","value":1}}`, `$.field.value: expected string`},
		{"field empty strings", `{"field":{"id":"f","kind":"text","label":"","placeholder":"","value":""}}`, ""},
		{"select ok", `{"select":{"id":"s","label":"L","value":"a","options":[{"value":"a","label":"A"}]}}`, ""},
		{"select bad value", `{"select":{"id":"s","options":[{"value":"a","label":"A"}],"value":"b"}}`, `$.select.value: value is not an option`},
		{"select empty", `{"select":{"id":"s","options":[]}}`, `$.select.options: expected non-empty options`},
		{"select null options", `{"select":{"id":"s","options":null}}`, `$.select.options: expected options array`},
		{"option empty value", `{"select":{"id":"s","options":[{"value":"","label":"A"}]}}`, `$.select.options[0].value: expected non-empty string`},
		{"option extra", `{"select":{"id":"s","options":[{"value":"a","label":"A","extra":1}]}}`, `$.select.options[0].extra: unknown prop`},
		{"pick empty options", `{"pick":{"id":"p","mode":"single","options":[]}}`, ""},
		{"pick missing options", `{"pick":{"id":"p","mode":"single"}}`, `$.pick.options: expected options array`},
		{"pick value not option", `{"pick":{"id":"p","mode":"single","options":[{"value":"a","label":"A"}],"value":"nope"}}`, ""},
		{"pick grouped options", `{"pick":{"id":"p","mode":"grouped","options":[{"value":"a","label":"A"}],"groups":[{"label":"G","options":[{"value":"a","label":"A"}]}]}}`, `$.pick.options: grouped pick uses groups`},
		{"pick single groups", `{"pick":{"id":"p","mode":"single","groups":[{"label":"G","options":[{"value":"a","label":"A"}]}],"options":[{"value":"a","label":"A"}]}}`, `$.pick.groups: only grouped pick uses groups`},
		{"pick many string", `{"pick":{"id":"p","mode":"many","options":[{"value":"a","label":"A"}],"value":"a"}}`, `$.pick.value: expected string array`},
		{"pick many ok", `{"pick":{"id":"p","mode":"many","options":[{"value":"a","label":"A"}],"value":["a","nope"]}}`, ""},
		{"pick many empty", `{"pick":{"id":"p","mode":"many","options":[{"value":"a","label":"A"}],"value":[]}}`, ""},
		{"pick many number", `{"pick":{"id":"p","mode":"many","options":[{"value":"a","label":"A"}],"value":[1]}}`, `$.pick.value[0]: expected string`},
		{"pick grouped array", `{"pick":{"id":"p","mode":"grouped","groups":[{"label":"G","options":[{"value":"a","label":"A"}]}],"value":["a"]}}`, `$.pick.value: expected string`},
		{"pick grouped empty groups", `{"pick":{"id":"p","mode":"grouped","groups":[]}}`, `$.pick.groups: expected non-empty groups array`},
		{"pick grouped missing", `{"pick":{"id":"p","mode":"grouped"}}`, `$.pick.groups: expected non-empty groups array`},
		{"pick grouped empty options", `{"pick":{"id":"p","mode":"grouped","groups":[{"label":"G","options":[]}]}}`, ""},
		{"pick grouped not in options", `{"pick":{"id":"p","mode":"grouped","groups":[{"label":"G","options":[{"value":"a","label":"A"}]}],"value":"nope"}}`, ""},
		{"form empty", `{"form":{"id":"f","children":[]}}`, ""},
		{"section no title", `{"section":{"children":[]}}`, ""},
		{"section null title", `{"section":{"title":null,"children":[]}}`, `$.section.title: expected string`},
		{"file", `{"filePick":{"id":"f","label":"F","accept":".yaml"}}`, ""},
		{"terminal", `{"terminal":{"channel":"term"}}`, ""},
		{"terminal bad", `{"terminal":{"channel":"1x"}}`, `$.terminal.channel: invalid id`},
		{"id short", `{"button":{"id":"a","label":"A"}}`, ""},
		{"approval true", `{"button":{"id":"a","label":"Add","approval":true}}`, ""},
		{"approval false", `{"button":{"id":"a","label":"Add","approval":false}}`, ""},
		{"approval string", `{"button":{"id":"a","label":"Add","approval":"yes"}}`, `$.button.approval: expected boolean`},
		{"id symbols", `{"button":{"id":"Az09._:-","label":"ok"}}`, ""},
		{"id 64", `{"button":{"id":"` + "a" + strings.Repeat("b", 63) + `","label":"A"}}`, ""},
		{"id 65", `{"button":{"id":"` + "a" + strings.Repeat("b", 64) + `","label":"A"}}`, `$.button.id: invalid id`},
		{"id digit", `{"button":{"id":"1a","label":"A"}}`, `$.button.id: invalid id`},
		{"id space", `{"button":{"id":"a b","label":"A"}}`, `$.button.id: invalid id`},
		{"id empty", `{"button":{"id":"","label":"A"}}`, `$.button.id: expected non-empty string`},
		{"id unicode", `{"button":{"id":"ä","label":"A"}}`, `$.button.id: invalid id`},
		{"id long string", `{"button":{"id":"` + strings.Repeat("a", MaxString+1) + `","label":"A"}}`, `$.button.id: string longer than 16384`},
		{"label long", `{"button":{"id":"b","label":"` + strings.Repeat("a", MaxString+1) + `"}}`, `$.button.label: string longer than 16384`},
		{"dup id", `{"stack":[{"button":{"id":"go","label":"A"}},{"button":{"id":"go","label":"B"}}]}`, `$.stack[1].button.id: duplicate id go`},
		{"fix dup", `{"stack":[{"status":{"level":"error","text":"e","fixId":"go"}},{"button":{"id":"go","label":"B"}}]}`, `$.stack[1].button.id: duplicate id go`},
		{"channel not unique", `{"stack":[{"terminal":{"channel":"t"}},{"button":{"id":"t","label":"B"}},{"terminal":{"channel":"t"}}]}`, ""},
		{"list item dup", `{"list":{"items":[{"id":"i","label":"a"},{"id":"i","label":"b"}]}}`, ""},
		{"list no id", `{"list":{"items":[]}}`, ""},
		{"row id equals button", `{"stack":[{"table":{"id":"t","columns":[{"id":"c","label":"C"}],"rows":[{"id":"go","cells":{"c":"v"}}],"select":"single","sortable":false,"searchable":false}},{"button":{"id":"go","label":"Go","needs":"t"}}]}`, ""},
		{"needs later", `{"stack":[{"button":{"id":"go","label":"Go","needs":"t"}},{"table":{"id":"t","columns":[{"id":"c","label":"C"}],"rows":[],"select":"many","sortable":false,"searchable":false}}]}`, ""},
		{"needs missing", `{"button":{"id":"go","label":"Go","needs":"nope"}}`, `$.button.needs: needs unknown table nope`},
		{"needs bad id", `{"button":{"id":"go","label":"Go","needs":"1bad"}}`, `$.button.needs: invalid id`},
		{"needs single", `{"stack":[{"table":{"id":"t","columns":[{"id":"c","label":"C"}],"rows":[],"select":"single","sortable":true,"searchable":true}},{"button":{"id":"go","label":"Go","needs":"t"}}]}`, ""},
		{"needs list id", `{"stack":[{"list":{"id":"t","items":[]}},{"button":{"id":"go","label":"Go","needs":"t"}}]}`, `$.stack[1].button.needs: needs unknown table t`},
		{"needs order", `{"stack":[{"table":{"id":"badt","columns":[{"id":"c","label":"C"}],"rows":[],"select":"none","sortable":false,"searchable":false}},{"button":{"id":"a","label":"A","needs":"badt"}},{"button":{"id":"b","label":"B","needs":"missing"}}]}`, `$.stack[1].button.needs: needs a table with select single or many`},
		{"needs unknown first", `{"stack":[{"table":{"id":"okt","columns":[{"id":"c","label":"C"}],"rows":[],"select":"single","sortable":false,"searchable":false}},{"table":{"id":"badt","columns":[{"id":"c","label":"C"}],"rows":[],"select":"none","sortable":false,"searchable":false}},{"button":{"id":"a","label":"A","needs":"missing"}},{"button":{"id":"b","label":"B","needs":"badt"}}]}`, `$.stack[2].button.needs: needs unknown table missing`},
		{"dup table", `{"stack":[{"table":{"id":"t","columns":[{"id":"c","label":"C"}],"rows":[],"select":"single","sortable":false,"searchable":false}},{"table":{"id":"t","columns":[{"id":"c","label":"C"}],"rows":[],"select":"many","sortable":false,"searchable":false}}]}`, `$.stack[1].table.id: duplicate id t`},
		{"col dup", `{"table":{"id":"t","columns":[{"id":"c","label":"C"},{"id":"c","label":"D"}],"rows":[],"select":"none","sortable":false,"searchable":false}}`, `$.table.columns[1].id: duplicate column id`},
		{"row dup", `{"table":{"id":"t","columns":[{"id":"c","label":"C"}],"rows":[{"id":"r","cells":{"c":"a"}},{"id":"r","cells":{"c":"b"}}],"select":"none","sortable":false,"searchable":false}}`, `$.table.rows[1].id: duplicate row id`},
		{"missing cell", `{"table":{"id":"t","columns":[{"id":"a","label":"A"},{"id":"b","label":"B"}],"rows":[{"id":"r","cells":{"a":"1"}}],"select":"none","sortable":false,"searchable":false}}`, `$.table.rows[0].cells.b: missing cell`},
		{"missing first col", `{"table":{"id":"t","columns":[{"id":"b","label":"B"},{"id":"a","label":"A"}],"rows":[{"id":"r","cells":{}}],"select":"none","sortable":false,"searchable":false}}`, `$.table.rows[0].cells.b: missing cell`},
		{"unknown col", `{"table":{"id":"t","columns":[{"id":"a","label":"A"}],"rows":[{"id":"r","cells":{"a":"1","z":"2"}}],"select":"none","sortable":false,"searchable":false}}`, `$.table.rows[0].cells.z: unknown column`},
		{"unknown before missing", `{"table":{"id":"t","columns":[{"id":"a","label":"A"},{"id":"b","label":"B"}],"rows":[{"id":"r","cells":{"z":"2","a":"1"}}],"select":"none","sortable":false,"searchable":false}}`, `$.table.rows[0].cells.z: unknown column`},
		{"cell number", `{"table":{"id":"t","columns":[{"id":"a","label":"A"}],"rows":[{"id":"r","cells":{"a":1}}],"select":"none","sortable":false,"searchable":false}}`, `$.table.rows[0].cells.a: expected string`},
		{"cell object", `{"table":{"id":"t","columns":[{"id":"a","label":"A"}],"rows":[{"id":"r","cells":{"a":{"text":{"value":"x"}}}}],"select":"none","sortable":false,"searchable":false}}`, `$.table.rows[0].cells.a: expected string`},
		{"cells array", `{"table":{"id":"t","columns":[{"id":"c","label":"C"}],"rows":[{"id":"r","cells":["a"]}],"select":"none","sortable":false,"searchable":false}}`, `$.table.rows[0].cells: expected object`},
		{"cells null", `{"table":{"id":"t","columns":[{"id":"c","label":"C"}],"rows":[{"id":"r","cells":null}],"select":"none","sortable":false,"searchable":false}}`, `$.table.rows[0].cells: expected object`},
		{"extra row prop", `{"table":{"id":"t","columns":[{"id":"c","label":"C"}],"rows":[{"id":"r","cells":{"c":"a"},"extra":1}],"select":"none","sortable":false,"searchable":false}}`, `$.table.rows[0].extra: unknown prop`},
		{"missing cells key", `{"table":{"id":"t","columns":[{"id":"c","label":"C"}],"rows":[{"id":"r"}],"select":"none","sortable":false,"searchable":false}}`, `$.table.rows[0].cells: missing prop`},
		{"bool number", `{"table":{"id":"t","columns":[{"id":"c","label":"C"}],"rows":[],"select":"none","sortable":1,"searchable":false}}`, `$.table.sortable: expected boolean`},
		{"missing sortable", `{"table":{"id":"t","columns":[{"id":"c","label":"C"}],"rows":[],"select":"none","searchable":false}}`, `$.table.sortable: missing prop`},
		{"select multi", `{"table":{"id":"t","columns":[{"id":"c","label":"C"}],"rows":[],"select":"multi","sortable":false,"searchable":false}}`, `$.table.select: expected one of none|single|many`},
		{"select number", `{"table":{"id":"t","columns":[{"id":"c","label":"C"}],"rows":[],"select":1,"sortable":false,"searchable":false}}`, `$.table.select: expected string`},
		{"columns empty", `{"table":{"id":"t","columns":[],"rows":[],"select":"none","sortable":false,"searchable":false}}`, `$.table.columns: expected non-empty columns array`},
		{"columns object", `{"table":{"id":"t","columns":{},"rows":[],"select":"none","sortable":false,"searchable":false}}`, `$.table.columns: expected non-empty columns array`},
		{"rows object", `{"table":{"id":"t","columns":[{"id":"c","label":"C"}],"rows":{},"select":"none","sortable":false,"searchable":false}}`, `$.table.rows: expected array`},
		{"col id bad", `{"table":{"id":"t","columns":[{"id":"1c","label":"C"}],"rows":[],"select":"none","sortable":false,"searchable":false}}`, `$.table.columns[0].id: invalid id`},
		{"tabs omit selected", `{"tabs":{"id":"t","tabs":[{"id":"a","label":"A","children":[]}]}}`, ""},
		{"tabs bad selected", `{"tabs":{"id":"t","selected":"nope","tabs":[{"id":"a","label":"A","children":[]}]}}`, `$.tabs.selected: unknown tab id`},
		{"tabs empty", `{"tabs":{"id":"t","tabs":[]}}`, `$.tabs.tabs: expected non-empty tabs array`},
		{"tabs object", `{"tabs":{"id":"t","tabs":{}}}`, `$.tabs.tabs: expected non-empty tabs array`},
		{"tabs dup", `{"tabs":{"id":"t","tabs":[{"id":"a","label":"A","children":[]},{"id":"a","label":"B","children":[]}]}}`, `$.tabs.tabs[1].id: duplicate tab id`},
		{"tab id not global", `{"stack":[{"tabs":{"id":"t","tabs":[{"id":"go","label":"A","children":[]}]}},{"button":{"id":"go","label":"Go"}}]}`, ""},
		{"tab child first", `{"tabs":{"id":"t","selected":"nope","tabs":[{"id":"a","label":"A","children":[{"html":{}}]}]}}`, `$.tabs.tabs[0].children[0]: unknown component "html"`},
		{"tab missing children", `{"tabs":{"id":"t","tabs":[{"id":"a","label":"A"}]}}`, `$.tabs.tabs[0].children: missing prop`},
		{"selected empty", `{"tabs":{"id":"t","selected":"","tabs":[{"id":"a","label":"A","children":[]}]}}`, `$.tabs.selected: unknown tab id`},
		{"selected number", `{"tabs":{"id":"t","selected":1,"tabs":[{"id":"a","label":"A","children":[]}]}}`, `$.tabs.selected: expected string`},
		{"row not object", `{"row":[1]}`, `$.row[0]: expected node object`},
		{"stack null", `{"stack":null}`, `$.stack: expected children array`},
		{"text array", `{"text":[]}`, `$.text: expected props object`},
		{"zero keys inside", `{"stack":[{}]}`, `$.stack[0]: node must have exactly one key`},
		{"three keys", `{"text":{"value":"a"},"heading":{"value":"b"},"badge":{"text":"c"}}`, `$: node must have exactly one key`},
		{"nested script", `{"row":[{"script":{"value":"x"}}]}`, `$.row[0]: unknown component "script"`},
		{"section script", `{"section":{"children":[{"script":{}}]}}`, `$.section.children[0]: unknown component "script"`},
		{"device empty code", `{"deviceCode":{"url":"https://example.com/","code":""}}`, `$.deviceCode.code: expected non-empty string`},
		{"device code number", `{"deviceCode":{"url":"https://example.com/","code":1}}`, `$.deviceCode.code: expected string`},
		{"device bad url first", `{"deviceCode":{"url":"http://x","code":""}}`, `$.deviceCode.url: url must be https`},
		{"device whitespace url", `{"deviceCode":{"url":" https://example.com/x","code":"ABCD"}}`, `$.deviceCode.url: url must be https`},
		{"https uppercase", `{"deviceCode":{"url":"HTTPS://example.com/x","code":"ABCD"}}`, ""},
		{"https user", `{"deviceCode":{"url":"https://user:pass@example.com/x","code":"ABCD"}}`, `$.deviceCode.url: url must be https`},
		{"https empty userinfo", `{"deviceCode":{"url":"https://:@example.com/x","code":"ABCD"}}`, ""},
		{"button label number", `{"button":{"id":"b","label":1}}`, `$.button.label: expected string`},
		{"proto key", `{"text":{"value":"a","__proto__":{"admin":true}}}`, `$.text.__proto__: unknown prop`},
		{"index before zebra", `{"text":{"value":"a","zebra":1,"1":2}}`, `$.text.1: unknown prop`},
		{"index numeric order", `{"text":{"value":"a","10":1,"2":2}}`, `$.text.2: unknown prop`},
		{"leading zero not index", `{"text":{"00":1,"value":"a","0":2}}`, `$.text.0: unknown prop`},
		{"fraction not index", `{"text":{"1.0":1,"2":2,"value":"a"}}`, `$.text.2: unknown prop`},
		{"exponent not index", `{"text":{"1e2":1,"2":2,"value":"a"}}`, `$.text.2: unknown prop`},
		{"max array index", `{"text":{"zebra":1,"4294967294":2,"value":"a"}}`, `$.text.4294967294: unknown prop`},
		{"uint32 max not index", `{"text":{"zebra":1,"4294967295":2,"value":"a"}}`, `$.text.zebra: unknown prop`},
		{"above uint32 not index", `{"text":{"4294967296":1,"2":2,"value":"a"}}`, `$.text.2: unknown prop`},
		{"cell index order", `{"table":{"id":"t","columns":[{"id":"a","label":"A"}],"rows":[{"id":"r","cells":{"z":"1","10":"x","2":"y","a":"ok"}}],"select":"none","sortable":false,"searchable":false}}`, `$.table.rows[0].cells.2: unknown column`},
		{"cell index before type", `{"table":{"id":"t","columns":[{"id":"a","label":"A"}],"rows":[{"id":"r","cells":{"a":1,"2":"x"}}],"select":"none","sortable":false,"searchable":false}}`, `$.table.rows[0].cells.2: unknown column`},
		{"node text then index", `{"text":{"value":"a"},"1":{"value":"b"}}`, `$: node must have exactly one key`},
		{"node index then text", `{"1":{"value":"b"},"text":{"value":"a"}}`, `$: node must have exactly one key`},
		{"node index key", `{"2":{"value":"a"}}`, `$: unknown component "2"`},
		{"invalid json", `{`, `$: invalid JSON: EOF`},
		{"trailing json", `{"text":{"value":"a"}}{"text":{"value":"b"}}`, `$: invalid JSON: trailing JSON value`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := Validate([]byte(tc.json))
			if tc.want == "" {
				if err != nil {
					t.Fatalf("accepted by the lab, got %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("want %s", tc.want)
			}
			if err.Error() != tc.want {
				t.Fatalf("\n got %s\nwant %s", err.Error(), tc.want)
			}
		})
	}
}

func TestLimits(t *testing.T) {
	t.Run("string 16384", func(t *testing.T) {
		body := `{"text":{"value":"` + strings.Repeat("a", MaxString) + `"}}`
		if err := Validate([]byte(body)); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("string 16385", func(t *testing.T) {
		body := `{"text":{"value":"` + strings.Repeat("a", MaxString+1) + `"}}`
		want := `$.text.value: string longer than 16384`
		if err := Validate([]byte(body)); err == nil || err.Error() != want {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("emoji 8192", func(t *testing.T) {
		body := `{"text":{"value":"` + strings.Repeat("😀", 8192) + `"}}`
		if utf16Len(strings.Repeat("😀", 8192)) != MaxString {
			t.Fatalf("emoji length %d", utf16Len(strings.Repeat("😀", 8192)))
		}
		if err := Validate([]byte(body)); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("emoji 8193", func(t *testing.T) {
		body := `{"text":{"value":"` + strings.Repeat("😀", 8193) + `"}}`
		want := `$.text.value: string longer than 16384`
		if err := Validate([]byte(body)); err == nil || err.Error() != want {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("depth 32", func(t *testing.T) {
		if err := Validate(chain(32)); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("depth 33", func(t *testing.T) {
		path := "$"
		for i := 0; i < 33; i++ {
			path += ".stack[0]"
		}
		want := path + ": tree too deep"
		err := Validate(chain(33))
		if err == nil || err.Error() != want {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("nodes 500", func(t *testing.T) {
		if err := Validate(wide(499)); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("nodes 501", func(t *testing.T) {
		want := `$.stack[499]: too many nodes`
		err := Validate(wide(500))
		if err == nil || err.Error() != want {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("rows 1000", func(t *testing.T) {
		if err := Validate(rows(MaxRows)); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("rows 1001", func(t *testing.T) {
		want := `$.table.rows: too many rows`
		err := Validate(rows(MaxRows + 1))
		if err == nil || err.Error() != want {
			t.Fatalf("got %v", err)
		}
	})
}

func TestURLCorpus(t *testing.T) {
	for _, tc := range urlCorpus {
		t.Run(tc.url, func(t *testing.T) {
			if got := isHTTPSURL(tc.url); got != tc.ok {
				t.Fatalf("isHTTPSURL(%q) = %v, want %v", tc.url, got, tc.ok)
			}
			// The validator's message does not distinguish a thrown URL
			// from a non-https URL or one that carries credentials.
			raw, err := json.Marshal(map[string]any{
				"deviceCode": map[string]string{"url": tc.url, "code": "ABCD"},
			})
			if err != nil {
				t.Fatal(err)
			}
			err = Validate(raw)
			if tc.ok {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			want := `$.deviceCode.url: url must be https`
			if tc.url == "" {
				want = `$.deviceCode.url: expected non-empty string`
			}
			if err == nil || err.Error() != want {
				t.Fatalf("got %v, want %s", err, want)
			}
		})
	}
}

// chain wraps a text node in n stack nodes. n == 32 is the deepest chain
// the lab accepts (33 nodes). n == 33 refuses the text node.
func chain(n int) []byte {
	node := `{"text":{"value":"x"}}`
	for i := 0; i < n; i++ {
		node = `{"stack":[` + node + `]}`
	}
	return []byte(node)
}

// wide is a stack of n text children. The root plus 499 children is 500 nodes.
func wide(n int) []byte {
	var b strings.Builder
	b.WriteString(`{"stack":[`)
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"text":{"value":"x"}}`)
	}
	b.WriteString(`]}`)
	return []byte(b.String())
}

func rows(n int) []byte {
	var b strings.Builder
	b.WriteString(`{"table":{"id":"t","columns":[{"id":"c","label":"C"}],"rows":[`)
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"id":"r`)
		b.WriteString(itoa(i))
		b.WriteString(`","cells":{"c":"v"}}`)
	}
	b.WriteString(`],"select":"none","sortable":false,"searchable":false}}`)
	return []byte(b.String())
}

func TestHostileNesting(t *testing.T) {
	const levels = 1_000_000
	want := "$: invalid JSON: nesting deeper than " + itoa(MaxJSONNesting)
	cases := []struct {
		name string
		body string
	}{
		{"arrays", strings.Repeat("[", levels)},
		{"stack arrays", `{"stack":` + strings.Repeat("[", levels) + strings.Repeat("]", levels) + `}`},
		{"objects", strings.Repeat(`{"a":`, levels) + "1" + strings.Repeat("}", levels)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := Validate([]byte(tc.body))
			if err == nil || err.Error() != want {
				t.Fatalf("got %v, want %s", err, want)
			}
		})
	}
}

func TestDeepComponentChains(t *testing.T) {
	const wraps = 33 // 33 wrappers plus a text node is 34 nodes
	cases := []struct {
		name string
		body string
		seg  string
	}{
		{"tabs", tabsChain(wraps), ".tabs.tabs[0].children[0]"},
		{"section", sectionChain(wraps), ".section.children[0]"},
		{"form", formChain(wraps), ".form.children[0]"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want := "$" + strings.Repeat(tc.seg, wraps) + ": tree too deep"
			err := Validate([]byte(tc.body))
			if err == nil || err.Error() != want {
				t.Fatalf("got %v, want %s", err, want)
			}
		})
	}
}

// tabsChain wraps a text node in n tabs nodes. Each tabs id is unique.
func tabsChain(n int) string {
	node := `{"text":{"value":"x"}}`
	for i := n - 1; i >= 0; i-- {
		node = `{"tabs":{"id":"t` + itoa(i) + `","tabs":[{"id":"a","label":"A","children":[` + node + `]}]}}`
	}
	return node
}

// sectionChain wraps a text node in n section nodes.
func sectionChain(n int) string {
	node := `{"text":{"value":"x"}}`
	for i := 0; i < n; i++ {
		node = `{"section":{"children":[` + node + `]}}`
	}
	return node
}

// formChain wraps a text node in n form nodes. Each form id is unique.
func formChain(n int) string {
	node := `{"text":{"value":"x"}}`
	for i := n - 1; i >= 0; i-- {
		node = `{"form":{"id":"f` + itoa(i) + `","children":[` + node + `]}}`
	}
	return node
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var d [20]byte
	i := len(d)
	for n > 0 {
		i--
		d[i] = byte('0' + n%10)
		n /= 10
	}
	return string(d[i:])
}

func TestObjectKeyOrder(t *testing.T) {
	cases := []struct {
		name string
		json string
		keys string
	}{
		{"indexes first", `{"b":1,"2":1,"10":1,"a":1,"0":1,"01":1}`, "0,2,10,b,a,01"},
		{"uint bounds", `{"4294967295":1,"4294967294":1,"4294967296":1}`, "4294967294,4294967295,4294967296"},
		{"not canonical", `{"+1":1,"-1":1,"1.0":1,"1e2":1,"01":1,"2":1}`, "2,+1,-1,1.0,1e2,01"},
		{"duplicate last value", `{"b":1,"2":9,"b":3}`, "2,b"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v, err := parseJSON([]byte(tc.json))
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(v.keys, ","); got != tc.keys {
				t.Fatalf("keys %s, want %s", got, tc.keys)
			}
		})
	}
	v, err := parseJSON([]byte(`{"b":1,"2":9,"b":3}`))
	if err != nil {
		t.Fatal(err)
	}
	if v.get("b").n != 3 {
		t.Fatalf("duplicate value %v, want 3", v.get("b").n)
	}
}

func TestASCIIHosts(t *testing.T) {
	accept := []string{
		"https://api.github.com/",
		"https://my-host.example.org/",
		"https://github.com/login/device",
		"https://Example.COM/Path",
		"https://localhost:8443/a/b",
	}
	for _, raw := range accept {
		t.Run(raw, func(t *testing.T) {
			if !isHTTPSURL(raw) {
				t.Fatalf("refused %q", raw)
			}
			body, err := json.Marshal(map[string]any{
				"deviceCode": map[string]string{"url": raw, "code": "ABCD"},
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := Validate(body); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRefusedHostClasses(t *testing.T) {
	// Non-ASCII hosts and every xn-- label are refused, including labels
	// new URL accepts and the composition pairs from the earlier punycode
	// review. Ordinary ASCII hosts are covered by TestASCIIHosts.
	classes := []struct {
		name string
		url  string
	}{
		{"unassigned", "https://a\u0378b.com/"},
		{"private-use", "https://a\uE000b.com/"},
		{"unicode letter", "https://exämple.com/"},
		{"punycode of that letter", "https://xn--exmple-cua.com/"},
		{"punycode uppercase prefix", "https://XN--exmple-cua.com/"},
		{"punycode mixed prefix", "https://Xn--e28h.com/"},
		{"punycode in later label", "https://foo.xn--a.com/"},
		{"punycode greek", "https://xn--nxasmm1c.com/"},
		{"tamil composition", "https://xn--8kc2l.com/"},
		{"tamil composition a", "https://xn--ab-76g0z.com/"},
		{"tamil composition a-letter", "https://xn--a-8ve1s.com/"},
		{"tamil composition b-letter", "https://xn--b-7ve1s.com/"},
		{"balinese composition", "https://xn--8sf4g.com/"},
		{"balinese composition pair", "https://xn--ab-7vq4j.com/"},
		{"balinese 1B07", "https://xn--btf0g.com/"},
		{"balinese 1B09", "https://xn--dtf7f.com/"},
		{"balinese 1B0B", "https://xn--ftf3f.com/"},
		{"balinese 1B0D", "https://xn--htfzf.com/"},
		{"balinese 1B11", "https://xn--ltf2e.com/"},
		{"not NFC Tamil marks", "https://xn--ab-zbh5a.com/"},
		{"punycode of ASCII only", "https://xn--abc-.com/"},
	}
	for _, tc := range classes {
		t.Run(tc.name, func(t *testing.T) {
			refuseHTTPS(t, tc.url)
		})
	}
}

func refuseHTTPS(t *testing.T, url string) {
	t.Helper()
	if isHTTPSURL(url) {
		t.Fatalf("accepted %q", url)
	}
	raw, err := json.Marshal(map[string]any{
		"deviceCode": map[string]string{"url": url, "code": "ABCD"},
	})
	if err != nil {
		t.Fatal(err)
	}
	err = Validate(raw)
	want := `$.deviceCode.url: url must be https`
	if err == nil || err.Error() != want {
		t.Fatalf("got %v, want %s", err, want)
	}
}

func TestLoneSurrogate(t *testing.T) {
	// encoding/json replaces one unpaired surrogate with U+FFFD.
	// JSON.parse keeps the surrogate. Both are one UTF-16 code unit, and
	// neither is an id character, so the replacement cannot shrink a string
	// under MaxString or turn "a" plus a surrogate into the id "a".
	t.Run("replacement", func(t *testing.T) {
		v, err := parseJSON([]byte(`"\uD800"`))
		if err != nil {
			t.Fatal(err)
		}
		if v.s != "\uFFFD" || utf16Len(v.s) != 1 {
			t.Fatalf("got %q len %d", v.s, utf16Len(v.s))
		}
		low, err := parseJSON([]byte(`"\uDC00"`))
		if err != nil {
			t.Fatal(err)
		}
		if low.s != "\uFFFD" {
			t.Fatalf("low surrogate %q", low.s)
		}
		two, err := parseJSON([]byte(`"\uD800\uD800"`))
		if err != nil {
			t.Fatal(err)
		}
		if two.s != "\uFFFD\uFFFD" || utf16Len(two.s) != 2 {
			t.Fatalf("two high surrogates %q len %d", two.s, utf16Len(two.s))
		}
		pair, err := parseJSON([]byte(`"\uD800\uDC00"`))
		if err != nil {
			t.Fatal(err)
		}
		if pair.s != "\U00010000" || utf16Len(pair.s) != 2 {
			t.Fatalf("pair %q len %d", pair.s, utf16Len(pair.s))
		}
	})
	t.Run("charset", func(t *testing.T) {
		// Dropping the surrogate would leave the id "a", which is legal.
		// Replacing it leaves U+FFFD, which fails the id pattern. An id
		// that is only the surrogate is invalid, not empty.
		cases := []struct {
			name string
			body string
		}{
			{"beside letter", `{"button":{"id":"a\uD800","label":"A"}}`},
			{"alone", `{"button":{"id":"\uDEAD","label":"A"}}`},
		}
		want := `$.button.id: invalid id`
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				err := Validate([]byte(tc.body))
				if err == nil || err.Error() != want {
					t.Fatalf("got %v, want %s", err, want)
				}
			})
		}
	})
	t.Run("length", func(t *testing.T) {
		// One surrogate past the limit must still be over the limit.
		// Dropping it would leave exactly MaxString ASCII characters.
		over := `{"text":{"value":"` + strings.Repeat("a", MaxString) + `\uD800"}}`
		want := `$.text.value: string longer than 16384`
		if err := Validate([]byte(over)); err == nil || err.Error() != want {
			t.Fatalf("ascii plus surrogate: %v", err)
		}
		// Each lone surrogate counts as 1, the same as String.length.
		// Counting 2 would refuse the first string; counting 0 would accept the second.
		at := `{"text":{"value":"` + strings.Repeat(`\uD800`, MaxString) + `"}}`
		if err := Validate([]byte(at)); err != nil {
			t.Fatal(err)
		}
		past := `{"text":{"value":"` + strings.Repeat(`\uD800`, MaxString+1) + `"}}`
		if err := Validate([]byte(past)); err == nil || err.Error() != want {
			t.Fatalf("surrogate run: %v", err)
		}
	})
}
