# components

Go validator for plugin screen trees. A screen is one JSON node. Each node is an object with exactly one key, the component name. `stack` and `row` are the exceptions: their value is the array of children. Everything else is a props object.

This package is a port of the e21 lab validator (`validate.js`). Paths, messages, check order, and limits match that file. The component set is `docs/rewrite/samples/components/COMPONENTS.md`.

## API

```go
func Validate(tree []byte) error
```

`Validate` accepts the tree when it returns nil. The first problem is a `*Error`:

```go
type Error struct {
    Path   string // JSON path; the root is $
    Detail string
}
```

`Error()` is `Path + ": " + Detail`, the same text the lab validator returns. Later problems are not reported.

Invalid JSON is refused at `$` with detail `invalid JSON: ` plus the decoder's message. A second JSON value after a complete tree is `invalid JSON: trailing JSON value`. The lab function receives an already parsed value, so those two results have no lab counterpart. They are listed at the end. Input nested past `MaxJSONNesting` is refused the same way, and it has no lab counterpart either: the decoder stops before a value exists.

Exported limits:

| Constant | Value | Meaning |
| --- | --- | --- |
| `MaxDepth` | 32 | Root is depth 0. A straight chain of 33 nodes is accepted. The 34th level is `tree too deep`. |
| `MaxNodes` | 500 | The node that would be number 501 is `too many nodes`. |
| `MaxString` | 16384 | UTF-16 code units, matching JavaScript `String.length`. For text in the basic multilingual plane that is 16 KiB. One emoji counts as 2. |
| `MaxRows` | 1000 | The 1001st table row is `too many rows`, reported on the `rows` prop before any row is walked. |
| `MaxJSONNesting` | 8192 | Most nested arrays and objects in one JSON value. The outermost container is level 1. A 34-node chain of tabs, the deepest component shape, is 167 containers (five per tabs node, plus the text node and its props). Section and form chains of that length are 101. A chain of `MaxNodes` tabs is 2497. 8192 sits above those, so a tree inside the bound still gets the lab's `tree too deep` path. Past it, the decoder returns `$: invalid JSON: nesting deeper than 8192` instead of recursing. |

## Decisions

The port keeps the lab's check order, so the first failure is the one a reader of `validate.js` would see.

- Object keys follow JavaScript `Object.keys` order. Array-index keys come first: the canonical decimal form of an integer from 0 through 2^32-2, with no leading zero, sorted numerically. Every other key keeps source order after those. An unknown prop is the first unknown key in that order, before a missing required prop, so `{"value":"a","zebra":1,"1":2}` fails at `$.text.1`. The same order is the table cell walk and the node key (`keys[0]` when the node has one key). JSON `null` is present, so a null required prop fails its type check.
- Duplicate JSON keys keep the first key's position and the last value, matching `JSON.parse`. Array-index keys are then moved ahead of the other keys.
- A number that does not fit in float64 is non-finite. `1e309` fails `expected number` on progress and on a numeric field, and fails `expected 1, 2 or 3` on `heading.level`. An unknown prop still wins when that overflow sits on an unknown key.
- Ids match `^[A-Za-z][A-Za-z0-9._:-]{0,63}$`. The empty string fails `expected non-empty string` before the pattern. A string past `MaxString` fails the length check before the pattern. Ids are registered globally for `tabs.id`, `status.fixId`, `list.id`, `table.id`, `form.id`, `field.id`, `select.id`, `pick.id`, `filePick.id`, `button.id`, and `switch.id`. Tab ids are unique only inside that `tabs` component (`duplicate tab id`). Column ids and row ids are unique only inside that table (`duplicate column id`, `duplicate row id`). List item ids are not checked for uniqueness. `terminal.channel` must match the id pattern and is not registered, so two terminals may share a channel and a channel may equal a button id.
- `button.approval` is a boolean. `true` marks a button whose click asks the person to approve: the app shows the label followed by "with <the unlock method that will be asked>", or "with authentication" when no single method answers. A plugin never names a method in a label; it cannot know which one the person uses.
- `button.needs` is checked as an id during the walk, then resolved after the whole tree. A button may name a table that appears later. An id that is not a table is `needs unknown table <id>`. A table whose `select` is `none` is `needs a table with select single or many`. The first failing `needs`, in document order, is the one reported.
- `select.value` must be one of that select's option values. `pick.value` is not compared with the options. A non-grouped pick may have an empty `options` array. A grouped pick requires a non-empty `groups` array, and a group's `options` may be empty. `pick` `many` takes a string array; grouped and single take a string.
- Table cells are strings. Unknown cell keys fail `unknown column` before missing cells, which fail in column order as `missing cell`.
- `heading.level`, when present, must be a number whose value is exactly 1, 2, or 3. The message is `expected 1, 2 or 3` for a string, a fraction, and an infinite number.
- `progress.value` is a finite number from 0 through 100 inclusive. `-0` is accepted.
- https checks parse the string with `net/url`. The scheme must be `https`, and both username and password must be empty. Empty userinfo (`https://@host`, `https://:@host`) is accepted. Credentials are refused. Every URL failure on a non-empty string uses the one message `url must be https`. The host must be plain ASCII: letters, digits, hyphens, and dots, plus an optional `:port` from 0 through 65535. A non-ASCII host is refused. A label that starts with `xn--` is refused, whatever it would decode to. A host that ends in a number must still be a valid IPv4 address, so a numeric host `new URL` refuses stays refused. Go is stricter than JavaScript for hosts on purpose. Plugins must use ASCII host names. That checker lives in `url.go`.

## Open issues

- Go is stricter than `new URL` for hosts on purpose. A host must be plain ASCII letters, digits, hyphens, and dots, plus an optional `:port`, and the URL must parse with `net/url`. Non-ASCII hosts are refused, including raw Unicode, fullwidth ASCII, and the ideographic and fullwidth dots. Every `xn--` label is refused. IPv6 literals, underscores, and other characters outside that ASCII set are refused. `net/url` also refuses leading space, tab, CR, LF, a missing `//`, and a backslash in the host, which `new URL` accepts. Plugins must use ASCII host names.
- An unpaired UTF-16 surrogate becomes U+FFFD in Go and stays the surrogate in `JSON.parse`. That is a known difference in the character. Length and id verdicts still match. See Lone surrogates.
- A row id may equal a button id. That is how the lab registers ids, and this package keeps it.

## Verdicts

In the tree tables, `ok` means the tree is accepted and any other cell is the full `Error()` string. Tree rows agree, including key order, except `device whitespace url`: `new URL` trims the leading space and Go refuses the string because `net/url` does not parse it. In the URL table, `ok` and `refuse` are booleans; the error text for a refused URL is under that heading. Go is stricter than JS for hosts on purpose. Plugins must use ASCII host names.

### Sample fixtures

Every JSON file in `docs/rewrite/samples/components/` is accepted. `COMPONENTS.md` is the spec, not a tree.

| Case | JS | Go |
| --- | --- | --- |
| azure-cli-signed-out.json | ok | ok |
| azure-cli.json | ok | ok |
| digitalocean-signed-out.json | ok | ok |
| digitalocean.json | ok | ok |
| git.json | ok | ok |
| github-cli-signed-in.json | ok | ok |
| github-cli.json | ok | ok |
| kitchen-sink.json | ok | ok |
| kubernetes.json | ok | ok |
| linode-signed-out.json | ok | ok |
| linode.json | ok | ok |
| shell.json | ok | ok |

### Lab test files

Copied from the e21 tests into `testdata/`. Hostile markup stored in string props is accepted: the validator treats those values as text. A `javascript:` URL is refused.

| Case | JS | Go |
| --- | --- | --- |
| testdata/reject/unknown-component.json | $: unknown component "html" | $: unknown component "html" |
| testdata/reject/unknown-prop.json | $.text.onclick: unknown prop | $.text.onclick: unknown prop |
| testdata/reject/nested-unknown.json | $.stack[1]: unknown component "script" | $.stack[1]: unknown component "script" |
| testdata/reject/javascript-url.json | $.deviceCode.url: url must be https | $.deviceCode.url: url must be https |
| testdata/reject/javascript-url-xxxx.json | $.deviceCode.url: url must be https | $.deviceCode.url: url must be https |
| testdata/reject/http-url.json | $.deviceCode.url: url must be https | $.deviceCode.url: url must be https |
| testdata/reject/two-keys.json | $: node must have exactly one key | $: node must have exactly one key |
| testdata/reject/wrong-type.json | $.text.value: expected string | $.text.value: expected string |
| testdata/reject/needs-select-none.json | $.stack[1].button.needs: needs a table with select single or many | $.stack[1].button.needs: needs a table with select single or many |
| testdata/accept/https-url.json | ok | ok |
| testdata/accept/hostile-script.json | ok | ok |
| testdata/accept/hostile-img.json | ok | ok |
| testdata/accept/hostile-javascript-text.json | ok | ok |
| testdata/accept/add-clusters-next.json | ok | ok |

### Limits

| Case | JS | Go |
| --- | --- | --- |
| string of 16384 BMP characters | ok | ok |
| string of 16385 BMP characters | $.text.value: string longer than 16384 | $.text.value: string longer than 16384 |
| 8192 emoji (16384 UTF-16 code units) | ok | ok |
| 8193 emoji | $.text.value: string longer than 16384 | $.text.value: string longer than 16384 |
| chain of 33 nodes (depth argument 32) | ok | ok |
| chain of 34 nodes (depth argument 33) | $.stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0]: tree too deep | $.stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0].stack[0]: tree too deep |
| stack of 499 children (500 nodes) | ok | ok |
| stack of 500 children (501 nodes) | $.stack[499]: too many nodes | $.stack[499]: too many nodes |
| table of 1000 rows | ok | ok |
| table of 1001 rows | $.table.rows: too many rows | $.table.rows: too many rows |
| 34-node chain of tabs | $.tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0]: tree too deep | $.tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0].tabs.tabs[0].children[0]: tree too deep |
| 34-node chain of section | $.section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0]: tree too deep | $.section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0].section.children[0]: tree too deep |
| 34-node chain of form | $.form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0]: tree too deep | $.form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0].form.children[0]: tree too deep |

### Rule cases

Each row is one tree in `TestTrees`. The lab validator judges the parsed value the same way. Duplicate keys follow `JSON.parse` (last value, first key position), then array-index keys move ahead of the others.

| Case | JS | Go |
| --- | --- | --- |
| empty object | $: node must have exactly one key | $: node must have exactly one key |
| null | $: expected node object | $: expected node object |
| array | $: expected node object | $: expected node object |
| string | $: expected node object | $: expected node object |
| number | $: expected node object | $: expected node object |
| bool | $: expected node object | $: expected node object |
| divider | ok | ok |
| divider prop | $.divider.x: unknown prop | $.divider.x: unknown prop |
| divider null | $.divider: expected props object | $.divider: expected props object |
| stack object | $.stack: expected children array | $.stack: expected children array |
| stack empty | ok | ok |
| text empty | ok | ok |
| text missing | $.text.value: missing prop | $.text.value: missing prop |
| text null | $.text.value: expected string | $.text.value: expected string |
| text tone | ok | ok |
| text tone bad | $.text.tone: expected one of default\|muted\|error | $.text.tone: expected one of default\|muted\|error |
| unknown prop order | $.text.zebra: unknown prop | $.text.zebra: unknown prop |
| unknown before value | $.text.onclick: unknown prop | $.text.onclick: unknown prop |
| dup key last wins | ok | ok |
| dup key last fails | $.text.value: expected string | $.text.value: expected string |
| heading default | ok | ok |
| heading 1 | ok | ok |
| heading 3 | ok | ok |
| heading 2e0 | ok | ok |
| heading 0 | $.heading.level: expected 1, 2 or 3 | $.heading.level: expected 1, 2 or 3 |
| heading 4 | $.heading.level: expected 1, 2 or 3 | $.heading.level: expected 1, 2 or 3 |
| heading 1.5 | $.heading.level: expected 1, 2 or 3 | $.heading.level: expected 1, 2 or 3 |
| heading string | $.heading.level: expected 1, 2 or 3 | $.heading.level: expected 1, 2 or 3 |
| heading inf | $.heading.level: expected 1, 2 or 3 | $.heading.level: expected 1, 2 or 3 |
| badge | ok | ok |
| badge bad | $.badge.tone: expected one of neutral\|ready\|warning\|error | $.badge.tone: expected one of neutral\|ready\|warning\|error |
| status fix | ok | ok |
| status bad | $.status.level: expected one of ready\|warning\|error | $.status.level: expected one of ready\|warning\|error |
| code empty | ok | ok |
| copy | ok | ok |
| log empty | ok | ok |
| log number | $.log.lines[0]: expected string | $.log.lines[0]: expected string |
| kv empty | ok | ok |
| kv strings | ok | ok |
| progress 0 | ok | ok |
| progress 100 | ok | ok |
| progress -0 | ok | ok |
| progress 1e2 | ok | ok |
| progress 100.5 | $.progress.value: expected 0..100 | $.progress.value: expected 0..100 |
| progress -1 | $.progress.value: expected 0..100 | $.progress.value: expected 0..100 |
| progress string | $.progress.value: expected number | $.progress.value: expected number |
| progress bool | $.progress.value: expected number | $.progress.value: expected number |
| progress inf | $.progress.value: expected number | $.progress.value: expected number |
| progress -inf | $.progress.value: expected number | $.progress.value: expected number |
| overflow prop | $.text.extra: unknown prop | $.text.extra: unknown prop |
| field secret | ok | ok |
| field number | ok | ok |
| field number string | $.field.value: expected number | $.field.value: expected number |
| field text number | $.field.value: expected string | $.field.value: expected string |
| field empty strings | ok | ok |
| select ok | ok | ok |
| select bad value | $.select.value: value is not an option | $.select.value: value is not an option |
| select empty | $.select.options: expected non-empty options | $.select.options: expected non-empty options |
| select null options | $.select.options: expected options array | $.select.options: expected options array |
| option empty value | $.select.options[0].value: expected non-empty string | $.select.options[0].value: expected non-empty string |
| option extra | $.select.options[0].extra: unknown prop | $.select.options[0].extra: unknown prop |
| pick empty options | ok | ok |
| pick missing options | $.pick.options: expected options array | $.pick.options: expected options array |
| pick value not option | ok | ok |
| pick grouped options | $.pick.options: grouped pick uses groups | $.pick.options: grouped pick uses groups |
| pick single groups | $.pick.groups: only grouped pick uses groups | $.pick.groups: only grouped pick uses groups |
| pick many string | $.pick.value: expected string array | $.pick.value: expected string array |
| pick many ok | ok | ok |
| pick many empty | ok | ok |
| pick many number | $.pick.value[0]: expected string | $.pick.value[0]: expected string |
| pick grouped array | $.pick.value: expected string | $.pick.value: expected string |
| pick grouped empty groups | $.pick.groups: expected non-empty groups array | $.pick.groups: expected non-empty groups array |
| pick grouped missing | $.pick.groups: expected non-empty groups array | $.pick.groups: expected non-empty groups array |
| pick grouped empty options | ok | ok |
| pick grouped not in options | ok | ok |
| form empty | ok | ok |
| section no title | ok | ok |
| section null title | $.section.title: expected string | $.section.title: expected string |
| file | ok | ok |
| terminal | ok | ok |
| terminal bad | $.terminal.channel: invalid id | $.terminal.channel: invalid id |
| id short | ok | ok |
| id symbols | ok | ok |
| id 64 | ok | ok |
| id 65 | $.button.id: invalid id | $.button.id: invalid id |
| id digit | $.button.id: invalid id | $.button.id: invalid id |
| id space | $.button.id: invalid id | $.button.id: invalid id |
| id empty | $.button.id: expected non-empty string | $.button.id: expected non-empty string |
| id unicode | $.button.id: invalid id | $.button.id: invalid id |
| id long string | $.button.id: string longer than 16384 | $.button.id: string longer than 16384 |
| label long | $.button.label: string longer than 16384 | $.button.label: string longer than 16384 |
| dup id | $.stack[1].button.id: duplicate id go | $.stack[1].button.id: duplicate id go |
| fix dup | $.stack[1].button.id: duplicate id go | $.stack[1].button.id: duplicate id go |
| channel not unique | ok | ok |
| list item dup | ok | ok |
| list no id | ok | ok |
| row id equals button | ok | ok |
| needs later | ok | ok |
| needs missing | $.button.needs: needs unknown table nope | $.button.needs: needs unknown table nope |
| needs bad id | $.button.needs: invalid id | $.button.needs: invalid id |
| needs single | ok | ok |
| needs list id | $.stack[1].button.needs: needs unknown table t | $.stack[1].button.needs: needs unknown table t |
| needs order | $.stack[1].button.needs: needs a table with select single or many | $.stack[1].button.needs: needs a table with select single or many |
| needs unknown first | $.stack[2].button.needs: needs unknown table missing | $.stack[2].button.needs: needs unknown table missing |
| dup table | $.stack[1].table.id: duplicate id t | $.stack[1].table.id: duplicate id t |
| col dup | $.table.columns[1].id: duplicate column id | $.table.columns[1].id: duplicate column id |
| row dup | $.table.rows[1].id: duplicate row id | $.table.rows[1].id: duplicate row id |
| missing cell | $.table.rows[0].cells.b: missing cell | $.table.rows[0].cells.b: missing cell |
| missing first col | $.table.rows[0].cells.b: missing cell | $.table.rows[0].cells.b: missing cell |
| unknown col | $.table.rows[0].cells.z: unknown column | $.table.rows[0].cells.z: unknown column |
| unknown before missing | $.table.rows[0].cells.z: unknown column | $.table.rows[0].cells.z: unknown column |
| cell number | $.table.rows[0].cells.a: expected string | $.table.rows[0].cells.a: expected string |
| cell object | $.table.rows[0].cells.a: expected string | $.table.rows[0].cells.a: expected string |
| cells array | $.table.rows[0].cells: expected object | $.table.rows[0].cells: expected object |
| cells null | $.table.rows[0].cells: expected object | $.table.rows[0].cells: expected object |
| extra row prop | $.table.rows[0].extra: unknown prop | $.table.rows[0].extra: unknown prop |
| missing cells key | $.table.rows[0].cells: missing prop | $.table.rows[0].cells: missing prop |
| bool number | $.table.sortable: expected boolean | $.table.sortable: expected boolean |
| missing sortable | $.table.sortable: missing prop | $.table.sortable: missing prop |
| select multi | $.table.select: expected one of none\|single\|many | $.table.select: expected one of none\|single\|many |
| select number | $.table.select: expected string | $.table.select: expected string |
| columns empty | $.table.columns: expected non-empty columns array | $.table.columns: expected non-empty columns array |
| columns object | $.table.columns: expected non-empty columns array | $.table.columns: expected non-empty columns array |
| rows object | $.table.rows: expected array | $.table.rows: expected array |
| col id bad | $.table.columns[0].id: invalid id | $.table.columns[0].id: invalid id |
| tabs omit selected | ok | ok |
| tabs bad selected | $.tabs.selected: unknown tab id | $.tabs.selected: unknown tab id |
| tabs empty | $.tabs.tabs: expected non-empty tabs array | $.tabs.tabs: expected non-empty tabs array |
| tabs object | $.tabs.tabs: expected non-empty tabs array | $.tabs.tabs: expected non-empty tabs array |
| tabs dup | $.tabs.tabs[1].id: duplicate tab id | $.tabs.tabs[1].id: duplicate tab id |
| tab id not global | ok | ok |
| tab child first | $.tabs.tabs[0].children[0]: unknown component "html" | $.tabs.tabs[0].children[0]: unknown component "html" |
| tab missing children | $.tabs.tabs[0].children: missing prop | $.tabs.tabs[0].children: missing prop |
| selected empty | $.tabs.selected: unknown tab id | $.tabs.selected: unknown tab id |
| selected number | $.tabs.selected: expected string | $.tabs.selected: expected string |
| row not object | $.row[0]: expected node object | $.row[0]: expected node object |
| stack null | $.stack: expected children array | $.stack: expected children array |
| text array | $.text: expected props object | $.text: expected props object |
| zero keys inside | $.stack[0]: node must have exactly one key | $.stack[0]: node must have exactly one key |
| three keys | $: node must have exactly one key | $: node must have exactly one key |
| nested script | $.row[0]: unknown component "script" | $.row[0]: unknown component "script" |
| section script | $.section.children[0]: unknown component "script" | $.section.children[0]: unknown component "script" |
| device empty code | $.deviceCode.code: expected non-empty string | $.deviceCode.code: expected non-empty string |
| device code number | $.deviceCode.code: expected string | $.deviceCode.code: expected string |
| device bad url first | $.deviceCode.url: url must be https | $.deviceCode.url: url must be https |
| device whitespace url | ok | $.deviceCode.url: url must be https |
| https uppercase | ok | ok |
| https user | $.deviceCode.url: url must be https | $.deviceCode.url: url must be https |
| https empty userinfo | ok | ok |
| button label number | $.button.label: expected string | $.button.label: expected string |
| proto key | $.text.__proto__: unknown prop | $.text.__proto__: unknown prop |
| index before zebra | $.text.1: unknown prop | $.text.1: unknown prop |
| index numeric order | $.text.2: unknown prop | $.text.2: unknown prop |
| leading zero not index | $.text.0: unknown prop | $.text.0: unknown prop |
| fraction not index | $.text.2: unknown prop | $.text.2: unknown prop |
| exponent not index | $.text.2: unknown prop | $.text.2: unknown prop |
| max array index | $.text.4294967294: unknown prop | $.text.4294967294: unknown prop |
| uint32 max not index | $.text.zebra: unknown prop | $.text.zebra: unknown prop |
| above uint32 not index | $.text.2: unknown prop | $.text.2: unknown prop |
| cell index order | $.table.rows[0].cells.2: unknown column | $.table.rows[0].cells.2: unknown column |
| cell index before type | $.table.rows[0].cells.2: unknown column | $.table.rows[0].cells.2: unknown column |
| node text then index | $: node must have exactly one key | $: node must have exactly one key |
| node index then text | $: node must have exactly one key | $: node must have exactly one key |
| node index key | $: unknown component "2" | $: unknown component "2" |

### URLs

Each string was classified with WHATWG `new URL` for the JS column: accept when the parse succeeds, the protocol is `https:`, and username and password are empty. The Go column is `isHTTPSURL`. Inside a `deviceCode`, a refusal of a non-empty string is `$.deviceCode.url: url must be https`. The empty string is `$.deviceCode.url: expected non-empty string`. Control characters in the table are written as `\n`, `\t`, `\r`, and `\xHH`.

Go is stricter than JS for hosts on purpose. The host must be plain ASCII letters, digits, hyphens, and dots, plus an optional `:port`, and the URL must parse with `net/url`. `https://exämple.com/` and `https://xn--exmple-cua.com/` are `ok` for JS and `refuse` for Go. `https://api.github.com/` and `https://my-host.example.org/` are `ok` for both. Fullwidth ASCII, percent-encoded host bytes, IPv6 literals, and a leading space are refused here and accepted by `new URL`. Plugins must use ASCII host names.

| Case | JS | Go |
| --- | --- | --- |
| `https://github.com/login/device` | ok | ok |
| `https://microsoft.com/devicelogin` | ok | ok |
| `http://example.com/device` | refuse | refuse |
| `javascript:alert(1)` | refuse | refuse |
| `HTTPS://example.com/x` | ok | ok |
| `https://user:pass@example.com/x` | refuse | refuse |
| `https://user@example.com/x` | refuse | refuse |
| `https://:pass@example.com/x` | refuse | refuse |
| `https://@example.com/x` | ok | ok |
| `https://:@example.com/x` | ok | ok |
| `https://user:@example.com/x` | refuse | refuse |
| `  https://example.com/x  ` | ok | refuse |
| `https://example.com/x\n` | ok | refuse |
| `https://ex\nample.com/x` | ok | refuse |
| `https://example.com/\npath` | ok | refuse |
| `https://` | refuse | refuse |
| `https:///` | refuse | refuse |
| `https:///path` | ok | refuse |
| `https:example.com` | ok | refuse |
| `https:example.com/path` | ok | refuse |
| `//example.com/x` | refuse | refuse |
| `https://example.com:99999/` | refuse | refuse |
| `https://example.com:-1/` | refuse | refuse |
| `https://example.com:443/a?q=1#h` | ok | ok |
| `https://[::1]/` | ok | refuse |
| `https://127.0.0.1/` | ok | ok |
| `ftp://example.com/` | refuse | refuse |
| `https://user%40x:p%3A@example.com/` | refuse | refuse |
| `https://example.com/ a` | ok | ok |
| `https://example .com/` | refuse | refuse |
| `https://example.com:443` | ok | ok |
| `https://example.com.` | ok | ok |
| `https://exa mple.com/` | refuse | refuse |
| `https://example.com\@evil.com` | ok | refuse |
| `https://example.com\foo` | ok | refuse |
| `\thttps://example.com/x` | ok | refuse |
| `https://example.com/x\t` | ok | refuse |
| `https://example.com/x\r\n` | ok | refuse |
| `data:text/html,hi` | refuse | refuse |
| `https://example.com:0/` | ok | ok |
| `https://user%20name@example.com/` | refuse | refuse |
| (empty string) | expected non-empty string | expected non-empty string |
| `https://example.com/path with space` | ok | ok |
| `https://[::1]:8443/x` | ok | refuse |
| `https://example.com/path%20x` | ok | ok |
| `https://xn--exmple-cua.com/` | ok | refuse |
| `https://exämple.com/` | ok | refuse |
| `https://example.com#frag` | ok | ok |
| `https://example.com?` | ok | ok |
| `   ` | refuse | refuse |
| `https:////example.com/` | ok | refuse |
| `https://example.com:443:443/` | refuse | refuse |
| `http:/example.com` | refuse | refuse |
| `https:/example.com` | ok | refuse |
| `https://.` | ok | ok |
| `https://...` | ok | ok |
| `file:///etc/passwd` | refuse | refuse |
| `https://example.com/foo bar` | ok | ok |
| `HTTPS://USER:PASS@Example.COM/Path` | refuse | refuse |
| `https://1.2.3.4.5/` | refuse | refuse |
| `https://1.2.3/` | ok | ok |
| `https://127.1/` | ok | ok |
| `https://0x7f.0.0.1/` | ok | ok |
| `https://0x7f000001/` | ok | ok |
| `https://2130706433/` | ok | ok |
| `https://127.0.0.1.example.com/` | ok | ok |
| `https://example..com/` | ok | ok |
| `https://.example.com/` | ok | ok |
| `https://-example.com/` | ok | ok |
| `https://example.com:/` | ok | ok |
| `https://example.com:` | ok | ok |
| `https://example.com:65535/` | ok | ok |
| `https://example.com:65536/` | refuse | refuse |
| `https://example.com:000443/` | ok | ok |
| `https://example.com:443a/` | refuse | refuse |
| `https://[::1]` | ok | refuse |
| `https://[::]/` | ok | refuse |
| `https://[:]/` | refuse | refuse |
| `https://[gggg::]/` | refuse | refuse |
| `https://[::ffff:127.0.0.1]/` | ok | refuse |
| `https://[1]/` | refuse | refuse |
| `https://[]/` | refuse | refuse |
| `https://[::1:2:3:4:5:6:7:8]/` | refuse | refuse |
| `https://example.com/<>` | ok | ok |
| `https://example.com/foo\bar` | ok | ok |
| `https://user:pass@exämple.com/p?q=1#h` | refuse | refuse |
| `https://xn--/` | refuse | refuse |
| `https://xn--a/` | refuse | refuse |
| `https://😀.com/` | ok | refuse |
| `https://Example.COM/Path` | ok | ok |
| `https://user:pass:word@example.com` | refuse | refuse |
| `https://[v1.foo]/` | refuse | refuse |
| `https://127.0.0.01/` | ok | ok |
| `https://127.0.0.256/` | refuse | refuse |
| `https://256.256.256.256/` | refuse | refuse |
| `https://192.168.001.1/` | ok | ok |
| `https://0/` | ok | ok |
| `https://localhost/` | ok | ok |
| `https://localhost:8443/a/b` | ok | ok |
| `https://example.com//` | ok | ok |
| `https:\\example.com\foo` | ok | refuse |
| `https:example.com:8443/a` | ok | refuse |
| `https:/example.com:8443/a` | ok | refuse |
| `https:///example.com` | ok | refuse |
| `https://[::1]:abc/` | refuse | refuse |
| `https://[::1]:/` | ok | refuse |
| `https://[::1]:443/` | ok | refuse |
| `https://[::1]:65536/` | refuse | refuse |
| `https://user name@example.com/` | refuse | refuse |
| `https://192.168.08.1/` | refuse | refuse |
| `https://192.168.09.1/` | refuse | refuse |
| `https://192.168.010.1/` | ok | ok |
| `https://08/` | refuse | refuse |
| `https://09/` | refuse | refuse |
| `https://010/` | ok | ok |
| `https://0x/` | ok | ok |
| `https://0x.1/` | ok | ok |
| `https://0xG/` | ok | ok |
| `https://0x10/` | ok | ok |
| `https://0X10/` | ok | ok |
| `https://1e2/` | ok | ok |
| `https://+1/` | ok | refuse |
| `https://-1/` | ok | ok |
| `https://1.../` | ok | ok |
| `https://.1/` | refuse | refuse |
| `https://1./` | ok | ok |
| `https://1.2.3.4./` | ok | ok |
| `https://4294967295/` | ok | ok |
| `https://4294967296/` | refuse | refuse |
| `https://256/` | ok | ok |
| `https://1.2.256/` | ok | ok |
| `https://1.256/` | ok | ok |
| `https://1.2.3.256/` | refuse | refuse |
| `https://0x100/` | ok | ok |
| `https://0x100000000/` | refuse | refuse |
| `https://999999999999/` | refuse | refuse |
| `https://0377.0377.0377.0377/` | ok | ok |
| `https://0177.0.0.1/` | ok | ok |
| `https://123.456/` | ok | ok |
| `https://123.0456/` | ok | ok |
| `https://0x1.0x2.0x3.0x4/` | ok | ok |
| `https://1.2.03.4/` | ok | ok |
| `https://1.2.08.4/` | refuse | refuse |
| `https://1.2.0x10/` | ok | ok |
| `https://00.00.00.00/` | ok | ok |
| `https://foo.08/` | refuse | refuse |
| `https://08.foo/` | ok | ok |
| `https://08.com/` | ok | ok |
| `https://com.08/` | refuse | refuse |
| `https://0xG.1/` | refuse | refuse |
| `https://foo.1e2/` | ok | ok |
| `https://1e2.3/` | refuse | refuse |
| `https://[2001:db8::1]/` | ok | refuse |
| `https://[2001:db8:0:0:0:0:0:1]/` | ok | refuse |
| `https://[1::]/` | ok | refuse |
| `https://[::]/` | ok | refuse |
| `https://[1:]/` | refuse | refuse |
| `https://[:1]/` | refuse | refuse |
| `https://[1::2::3]/` | refuse | refuse |
| `https://[1:2:3:4:5:6:7:8]/` | ok | refuse |
| `https://[1:2:3:4:5:6:7:8:]/` | refuse | refuse |
| `https://[::ffff:8.8.8.8]/` | ok | refuse |
| `https://[::192.0.2.1]/` | ok | refuse |
| `https://[1:2:3:4:5:6:192.0.2.1]/` | ok | refuse |
| `https://[1:2:3:4:5:192.0.2.1]/` | refuse | refuse |
| `https://[0:0:0:0:0:ffff:192.0.2.1]/` | ok | refuse |
| `https://[::127.0.0.1]/` | ok | refuse |
| `https://[::ffff:256.1.1.1]/` | refuse | refuse |
| `https://[fe80::1]/` | ok | refuse |
| `https://[::1%25eth0]/` | refuse | refuse |
| `https://[::1` | refuse | refuse |
| `https://::1/` | refuse | refuse |
| `https://[1:2:3::5]/` | ok | refuse |
| `https://[1::8]/` | ok | refuse |
| `https://[::8]/` | ok | refuse |
| `https://[1:2::7:8]/` | ok | refuse |
| `https://[1:2:3:4:5:6:7::]/` | ok | refuse |
| `https://[1:2:3:4:5:6::8]/` | ok | refuse |
| `https://[0::0]/` | ok | refuse |
| `https://[::08]/` | ok | refuse |
| `https://[:::1]/` | refuse | refuse |
| `https://[1:::2]/` | refuse | refuse |
| `https://[:::]/` | refuse | refuse |
| `https://example.com:017/` | ok | ok |
| `https://example.com:088/` | ok | ok |
| `https://example.com:0x11/` | refuse | refuse |
| `https://example.com:443 /` | refuse | refuse |
| `https://example.com: 443/` | refuse | refuse |
| `https://example.com /` | refuse | refuse |
| `https://user:pass@/` | refuse | refuse |
| `https://a:b` | refuse | refuse |
| `https://a:b@c` | refuse | refuse |
| `https://a@b:c` | refuse | refuse |
| `https://example.com:443?` | ok | ok |
| `https://example.com:443#` | ok | ok |
| `https://münchen.de/` | ok | refuse |
| `https://faß.de/` | ok | refuse |
| `https://βόλος.com/` | ok | refuse |
| `https://☕.com/` | ok | refuse |
| `https://ｍｉｃｒｏｓｏｆｔ.com/` | ok | refuse |
| `https://ＥＸＡＭＰＬＥ.com/` | ok | refuse |
| `https://example．com/` | ok | refuse |
| `https://example｡com/` | ok | refuse |
| `https://example。com/` | ok | refuse |
| `https://exämple。com/` | ok | refuse |
| `https://。example.com/` | ok | refuse |
| `https://XN--A/` | refuse | refuse |
| `https://Xn--e28h.com/` | ok | refuse |
| `https://foo.xn--a.com/` | refuse | refuse |
| `https://a%41b/` | ok | refuse |
| `https://a%41B/` | ok | refuse |
| `https://a%2e.com/` | ok | refuse |
| `https://a%C3%A4b/` | ok | refuse |
| `https://%30/` | ok | refuse |
| `https://%31%32%33/` | ok | refuse |
| `https://1%2e2%2e3%2e4/` | ok | refuse |
| `https://1%2e2%2e3%2e4%2e5` | refuse | refuse |
| `https://08%2e1/` | refuse | refuse |
| `https://a%zz/` | refuse | refuse |
| `https://a%20b/` | refuse | refuse |
| `https://a%00b/` | refuse | refuse |
| `https://a%ffb/` | refuse | refuse |
| `https://a%2fb/` | refuse | refuse |
| `https://100%25/` | refuse | refuse |
| `https://a%252e.com/` | refuse | refuse |
| `https://example.com%2e/` | ok | refuse |
| `https://foo%2ebar/` | ok | refuse |
| `https://a%5Bb/` | refuse | refuse |
| `https://%5B::1%5D/` | refuse | refuse |
| `https://example.com\:443/` | ok | refuse |
| `https://example.com:443\foo` | ok | refuse |
| `https:\\user:pass@example.com/x` | refuse | refuse |
| `https://user@name@example.com/` | refuse | refuse |
| `https://a@b@c@example.com/` | refuse | refuse |
| `https:// user:pass@example.com/` | refuse | refuse |
| `https://user@[::1]/x` | refuse | refuse |
| `https://example_site.com/` | ok | refuse |
| `https://_/` | ok | refuse |
| `https://-/` | ok | ok |
| `https://+/` | ok | refuse |
| `https://a!b/` | ok | refuse |
| `https://a_b/` | ok | refuse |
| `https://example.com/a\b` | ok | ok |
| `https://example.com\x0b/` | refuse | refuse |
| `https://exam\x00ple.com/` | refuse | refuse |
| `https://example.com\x7f/` | refuse | refuse |
| `https://a%7fb/` | refuse | refuse |
| `https://a%01b/` | refuse | refuse |
| `https://?` | refuse | refuse |
| `https://#` | refuse | refuse |
| `https://@` | refuse | refuse |
| `https://0xG/` | ok | ok |
| `https://256.1.1.1/` | refuse | refuse |
| `https://example.com:000000/` | ok | ok |
| `https://[::1]:80/path` | ok | refuse |
| `https://1.2.3.4:80/` | ok | ok |
| `https://[::]:80/` | ok | refuse |
| `https://１.２.３.４/` | ok | refuse |
| `https://０８/` | refuse | refuse |
| `https://08。1/` | refuse | refuse |
| `https://1。2。3。4。5/` | refuse | refuse |
| `https://example.com:065535` | ok | ok |
| `https://example.com:065536` | refuse | refuse |
| `https://example.com/%2e%2e/` | ok | ok |
| `https://%2e/` | ok | refuse |
| `https://example.com:000000000000000000443/` | ok | ok |
| `https://☺.com/` | ok | refuse |
| `https://0x7f.1/` | ok | ok |
| `https://[::ffff:192.168.0.1]/` | ok | refuse |
| `https://[2001:db8::]/` | ok | refuse |
| `https://[2001:db8::1]:8443/x` | ok | refuse |
| `https://com.08.example/` | ok | ok |
| `https://./` | ok | ok |
| `https://../` | ok | ok |
| `https://http://example.com/` | ok | ok |
| `https://İstanbul.com/` | ok | refuse |
| `https://xn--nxasmm1c.com/` | ok | refuse |
| `https://api.github.com/` | ok | ok |
| `https://my-host.example.org/` | ok | ok |

279 URL strings. 193 agree. The 86 disagreements are URLs `new URL` accepts and Go refuses. That difference is intended: Go is stricter than JS for hosts, and plugins must use ASCII host names. A host with a non-ASCII character, an `xn--` label, an IPv6 literal, an underscore, or another character outside letters, digits, hyphens, and dots is refused. `net/url` also refuses a leading space, a tab, CR, LF, a missing `//`, and a backslash in the host.

`TestASCIIHosts` accepts ordinary ASCII hosts, including `api.github.com` and `my-host.example.org`. `TestRefusedHostClasses` refuses non-ASCII hosts and `xn--` labels, including the composition pairs from the earlier review (`xn--8kc2l.com`, `xn--8sf4g.com`, and the other Tamil and Balinese forms). `new URL` accepts some `xn--` hosts, such as `xn--exmple-cua.com`; Go refuses every `xn--` label.

| Class | Host | JS | Go |
| --- | --- | --- | --- |
| unassigned | U+0378 in `a…b.com` | refuse | refuse |
| private-use | U+E000 | refuse | refuse |
| private-use, supplementary | U+F0000 | refuse | refuse |
| Unicode space | U+00A0 | refuse | refuse |
| control | U+0085 | refuse | refuse |
| format | U+200E | refuse | refuse |
| BIDI | U+05D0 then `a` | refuse | refuse |
| joiner | U+200D | refuse | refuse |
| format `new URL` strips | U+00AD | ok | refuse |
| letter | `exämple.com` | ok | refuse |
| punycode of that letter | `xn--exmple-cua.com` | ok | refuse |
| punycode unassigned | `xn--ab-g4b.com` | refuse | refuse |
| punycode private-use | `xn--ab-je4l.com` | refuse | refuse |
| punycode private-use, supplementary | `xn--ab-we12v.com` | refuse | refuse |
| punycode Unicode space | `xn--ab-1ca.com` | refuse | refuse |
| punycode ideographic space | `xn--ab-l13a.com` | refuse | refuse |
| punycode format | `xn--ab-p1t.com` | refuse | refuse |
| punycode BIDI override | `xn--ab-g4t.com` | refuse | refuse |
| punycode joiner | `xn--ab-m1t.com` | refuse | refuse |
| punycode non-joiner | `xn--ab-j1t.com` | refuse | refuse |
| punycode uppercase | `xn--ab-sfa.com` | refuse | refuse |
| punycode BIDI | `xn--a-zhc.com` | refuse | refuse |
| not NFC, two Tamil marks | `xn--ab-zbh5a.com` | refuse | refuse |
| not NFC, two Oriya marks | `xn--ab-0zg9a.com` | refuse | refuse |
| not NFC, two Sinhala marks | `xn--ab-cmi2b.com` | refuse | refuse |
| not NFC, two Bengali marks | `xn--ab-31f9a.com` | refuse | refuse |
| not NFC, two Malayalam marks | `xn--ab-w8h5a.com` | refuse | refuse |
| not NFC, Hangul jamo | `xn--ypd8q.com` | refuse | refuse |
| not NFC, Hangul jamo between letters | `xn--ab-dmky2a.com` | refuse | refuse |
| mark at start | `xn--ab-1lf.com` | refuse | refuse |
| mark at start, Tamil | `xn--ab-ybh.com` | refuse | refuse |
| mark at start, enclosing | `xn--ab-fku.com` | refuse | refuse |
| mark alone | `xn--j1b.com` | refuse | refuse |
| punycode of ASCII only | `xn--abc-.com` | refuse | refuse |
| punycode of ASCII only, short | `xn--ab-.com` | refuse | refuse |
| mark after Latin | `xn--ab-3lf.com` | ok | refuse |
| Tamil composition pair | `xn--8kc2l.com` | refuse | refuse |
| Balinese composition pair | `xn--8sf4g.com` | refuse | refuse |
| ASCII host | `api.github.com` | ok | ok |
| ASCII host with hyphen | `my-host.example.org` | ok | ok |

### Lone surrogates

`encoding/json` replaces an unpaired UTF-16 surrogate with U+FFFD. `JSON.parse` keeps the surrogate. That is a known difference in the character, not in these verdicts. Both forms are one UTF-16 code unit, and neither matches the id pattern. `TestLoneSurrogate` shows the replacement cannot drop out of a string. Dropping it would put a string of 16384 `a` plus a surrogate under `MaxString`, and would turn the id `a` plus a surrogate into the id `a`. A well-formed pair such as `\uD800\uDC00` stays U+10000. Two high surrogates stay two replacement characters, so the UTF-16 length does not shrink.

| Case | JS | Go |
| --- | --- | --- |
| id `a` + lone surrogate | $.button.id: invalid id | $.button.id: invalid id |
| lone surrogate as an id | $.button.id: invalid id | $.button.id: invalid id |
| 16384 `a` + lone surrogate | $.text.value: string longer than 16384 | $.text.value: string longer than 16384 |
| 16384 lone surrogates | ok | ok |
| 16385 lone surrogates | $.text.value: string longer than 16384 | $.text.value: string longer than 16384 |

### Go only

`Validate` takes JSON bytes. The lab function takes a parsed value, so a syntax error has no JS counterpart. Nesting past `MaxJSONNesting` stops in the decoder, so those three rows have no lab counterpart either.

| Case | Go |
| --- | --- |
| `{` | `$: invalid JSON: EOF` |
| two JSON values in a row | `$: invalid JSON: trailing JSON value` |
| 1000000 nested `[` | `$: invalid JSON: nesting deeper than 8192` |
| `{"stack":` + 1000000 `[` + 1000000 `]` + `}` | `$: invalid JSON: nesting deeper than 8192` |
| 1000000 nested `{"a":` + `1` + 1000000 `}` | `$: invalid JSON: nesting deeper than 8192` |
- `switch` is an on/off control: `id`, `label` and boolean `value` are required, `hint` and boolean `disabled` are optional. Flipping it sends ui `toggle` with `on`, the new state, at once, so a switch inside a `form` fails `a switch acts at once and cannot be inside a form`.
