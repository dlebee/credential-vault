# Component set v1 (frozen 2026-12-19)

A plugin screen is a JSON tree. Each node is an object with **exactly one key**: the component name. The value is that component's props. Unknown components or props are refused; the error includes the JSON path.

`stack` and `row` are the two exceptions named in the lab brief: their value is the children array itself.

Text is never treated as HTML. URLs, where a component has one, must be `https`. There are no toggles or checkboxes; on/off choices use `select`.

Limits enforced by the validator: depth 32, 500 nodes, 16 KiB per string, 1000 table rows. Ids match `^[A-Za-z][A-Za-z0-9._:-]{0,63}$` and are unique in a tree.

## Layout

### `stack`
Value: children array.

```json
{"stack":[{"text":{"value":"Hello"}}]}
```

### `row`
Value: children array. Children sit on one horizontal line.

```json
{"row":[{"button":{"id":"ok","label":"OK"}}]}
```

### `section`
| Prop | Type | Required |
|---|---|---|
| `title` | string | no |
| `children` | node array | yes |

### `tabs`
| Prop | Type | Required |
|---|---|---|
| `id` | id | yes |
| `selected` | tab id | no (defaults to the first tab) |
| `tabs` | array of `{id, label, children}` | yes, non-empty |

Tab changes stay in the host. They do not emit an event.

### `divider`
Empty props object: `{"divider":{}}`.

## Text

### `text`
| Prop | Type | Required |
|---|---|---|
| `value` | string | yes |
| `tone` | `default` \| `muted` \| `error` | no |

### `heading`
| Prop | Type | Required |
|---|---|---|
| `value` | string | yes |
| `level` | `1` \| `2` \| `3` | no (default 2) |

### `status`
| Prop | Type | Required |
|---|---|---|
| `level` | `ready` \| `warning` \| `error` | yes |
| `text` | string | yes |
| `fixId` | id | no. When set, the host draws a **Fix** button that emits `{kind:"click", id: fixId}` |

### `badge`
| Prop | Type | Required |
|---|---|---|
| `text` | string | yes |
| `tone` | `neutral` \| `ready` \| `warning` \| `error` | no |

### `code`
| Prop | Type | Required |
|---|---|---|
| `value` | string | yes |

### `copyLine`
| Prop | Type | Required |
|---|---|---|
| `value` | string | yes |
| `label` | string | no |

Copy stays in the host (clipboard). It does not emit an event.

## Data

### `list`
| Prop | Type | Required |
|---|---|---|
| `id` | id | no |
| `items` | array of `{id, label, detail?}` | yes |
| `empty` | string | no |

### `table`
| Prop | Type | Required |
|---|---|---|
| `id` | id | yes |
| `columns` | array of `{id, label}` | yes, non-empty |
| `rows` | array of `{id, cells}` | yes |
| `select` | `none` \| `single` \| `many` | yes |
| `sortable` | boolean | yes |
| `searchable` | boolean | yes |
| `empty` | string | no |

`cells` is an object whose keys are column ids and whose values are strings. Selection is by row click (no checkbox). A selection change emits `{kind:"select", id, rows}` where `rows` is the list of selected row ids. Search and sort stay in the host.

### `keyValue`
| Prop | Type | Required |
|---|---|---|
| `items` | array of `{key, value}` (strings) | yes |

### `progress`
| Prop | Type | Required |
|---|---|---|
| `value` | number 0..100 | yes |
| `label` | string | no |

## Input

### `form`
| Prop | Type | Required |
|---|---|---|
| `id` | id | yes |
| `children` | node array | yes |
| `submitLabel` | string | no (default `Submit`) |

Submit emits `{kind:"submit", id, values}` with the current `field`, `select`, and `pick` values inside the form.

### `field`
| Prop | Type | Required |
|---|---|---|
| `id` | id | yes |
| `kind` | `text` \| `secret` \| `number` \| `name` | yes |
| `label` | string | yes |
| `value` | string, or number when `kind` is `number` | no |
| `placeholder` | string | no |

A `name` is made valid while it is typed, like a vault's key: small letters, digits and dashes, at most 32.

### `select`
| Prop | Type | Required |
|---|---|---|
| `id` | id | yes |
| `label` | string | no |
| `value` | string, must be an option value | no |
| `options` | array of `{value, label}` | yes, non-empty |

Use `select` for on/off choices (`allowed` / `denied`, and similar).

### `pick`
| Prop | Type | Required |
|---|---|---|
| `id` | id | yes |
| `mode` | `single` \| `many` \| `grouped` | yes |
| `label` | string | no |
| `options` | array of `{value, label}` | yes unless `grouped` |
| `groups` | array of `{label, options}` | yes when `grouped` |
| `value` | string, or string array when `mode` is `many` | no |

`many` uses a native multiple select, not checkboxes.

### `filePick`
| Prop | Type | Required |
|---|---|---|
| `id` | id | yes |
| `label` | string | yes |
| `accept` | string | no |

Choosing a file emits `{kind:"file", id, name, contentBase64}`.

### `button`
| Prop | Type | Required |
|---|---|---|
| `id` | id | yes |
| `label` | string | yes |
| `needs` | table id | no. The table must exist and have `select` `single` or `many`. The button stays disabled until that table has a selection. |

Click emits `{kind:"click", id}`.

## Special

### `deviceCode`
| Prop | Type | Required |
|---|---|---|
| `url` | https URL | yes |
| `code` | non-empty string | yes |

### `terminal`
| Prop | Type | Required |
|---|---|---|
| `channel` | id | yes |

v1 draws a placeholder box labelled with the channel name. Bytes travel on the channel, not in the tree.

### `log`
| Prop | Type | Required |
|---|---|---|
| `lines` | string array | yes |

## Events (host → plugin)

```json
{"kind":"click","id":"…"}
{"kind":"submit","id":"…","values":{}}
{"kind":"file","id":"…","name":"…","contentBase64":"…"}
{"kind":"select","id":"…","rows":["…"]}
```

The plugin answers every event with the **next whole tree**. See NOTES.md.

## Adjustments from the candidate list

1. **`stack` / `row` values are children arrays**, as in the brief's examples, not `{children:[…]}` objects.
2. **Table cells are strings only.** A Git host's token source and push are shown in the table; changing them uses `select` controls. Reason: a cell that accepted a nested component would let a plugin smuggle widgets through data, and hostile strings in cells must stay text.
3. **Many-select uses row click**, not checkboxes, because of the product rule against toggles and checkboxes.
4. **`status.fixId` draws a Fix button** as specified. A separate Check action is a normal `button`.
