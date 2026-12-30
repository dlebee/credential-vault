// Package components validates plugin screen trees.
//
// A screen is one JSON node. Each node is an object with exactly one key,
// the component name, and the value is that component's props. stack and row
// are the exceptions: their value is the children array. Validate is a port
// of the e21 lab validator (validate.js) and uses the same paths, messages,
// and limits.
package components

import (
	"fmt"
	"math"
	"regexp"
	"time"
)

const (
	// MaxDepth is the greatest depth Validate accepts. The root is depth 0.
	// A child is visited at depth 1, so a straight chain of 33 nodes is
	// accepted and the 34th level is refused.
	MaxDepth = 32

	// MaxNodes is the most nodes in one tree. The node that would be number
	// 501 is refused.
	MaxNodes = 500

	// MaxString is the most UTF-16 code units in one string, matching
	// JavaScript's String.length. For text in the basic multilingual plane
	// that is 16 KiB.
	MaxString = 16384

	// MaxRows is the most rows on one table.
	MaxRows = 1000

	// MaxJSONNesting is the deepest nesting of arrays and objects in one
	// JSON value. The outermost container is level 1. A container past this
	// depth is refused, before the decoder recurses any further, with detail
	// "invalid JSON: nesting deeper than 8192".
	//
	// A 34-node chain of tabs is the deepest component shape the lab still
	// describes with "tree too deep": each tabs node adds five containers
	// (the node, its props, the tabs array, the tab object, and the children
	// array) and the text leaf adds two, 167 in all. A chain of MaxNodes
	// tabs is 2497. 8192 sits above both, so a tree inside the bound
	// keeps the lab's path. Section and form chains of the same length are
	// shallower (101 containers).
	MaxJSONNesting = 8192
)

// idPattern is the lab rule ^[A-Za-z][A-Za-z0-9._:-]{0,63}$.
var idPattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._:-]{0,63}$`)

// Error is a refused screen tree. Path is a JSON path ($ is the root) and
// Detail is the reason. Error() is Path + ": " + Detail, the text the lab
// validator returns.
type Error struct {
	Path   string
	Detail string
}

// Error implements the error interface.
func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	return e.Path + ": " + e.Detail
}

// Validate checks a plugin screen tree encoded as JSON. A nil error means
// the tree is accepted. Invalid JSON is refused at path $. The first problem
// wins; later problems are not reported.
func Validate(tree []byte) error {
	root, err := parseJSON(tree)
	if err != nil {
		return &Error{Path: "$", Detail: "invalid JSON: " + err.Error()}
	}
	w := &walk{
		ids:    map[string]struct{}{},
		tables: map[string]string{},
	}
	if err := validateNode(root, "$", w); err != nil {
		return err
	}
	for _, n := range w.needs {
		sel, ok := w.tables[n.id]
		if !ok {
			return treeErr(n.path, "needs unknown table "+n.id)
		}
		if sel == "none" {
			return treeErr(n.path, "needs a table with select single or many")
		}
	}
	return nil
}

type need struct {
	path string
	id   string
}

type walk struct {
	ids    map[string]struct{}
	tables map[string]string
	needs  []need
	nodes  int
	depth  int
	forms  int // forms around the node being checked
}

func treeErr(path, detail string) *Error {
	return &Error{Path: path, Detail: detail}
}

func validateNode(node value, path string, w *walk) error {
	w.nodes++
	if w.nodes > MaxNodes {
		return treeErr(path, "too many nodes")
	}
	if w.depth > MaxDepth {
		return treeErr(path, "tree too deep")
	}
	if node.k != kindObj {
		return treeErr(path, "expected node object")
	}
	// keys follow Object.keys, so a lone component name is the key JavaScript
	// reads. Two keys, even when one is an array index, are refused here
	// before that name is used.
	if len(node.keys) != 1 {
		return treeErr(path, "node must have exactly one key")
	}
	name := node.keys[0]
	check, ok := validators[name]
	if !ok {
		return treeErr(path, `unknown component "`+name+`"`)
	}
	w.depth++
	err := check(node.get(name), path+"."+name, w)
	w.depth--
	return err
}

func (w *walk) remember(path, id string) error {
	if _, ok := w.ids[id]; ok {
		return treeErr(path, "duplicate id "+id)
	}
	w.ids[id] = struct{}{}
	return nil
}

type checkFunc func(value, string, *walk) error

var validators map[string]checkFunc

func init() {
	validators = map[string]checkFunc{
		"stack":      checkStack,
		"row":        checkRow,
		"section":    checkSection,
		"tabs":       checkTabs,
		"divider":    checkDivider,
		"text":       checkText,
		"heading":    checkHeading,
		"status":     checkStatus,
		"badge":      checkBadge,
		"code":       checkCode,
		"copyLine":   checkCopyLine,
		"list":       checkList,
		"table":      checkTable,
		"keyValue":   checkKeyValue,
		"progress":   checkProgress,
		"form":       checkForm,
		"field":      checkField,
		"select":     checkSelect,
		"pick":       checkPick,
		"filePick":   checkFilePick,
		"button":     checkButton,
		"switch":     checkSwitch,
		"deviceCode": checkDeviceCode,
		"terminal":   checkTerminal,
		"log":        checkLog,
	}
}

func checkStack(v value, path string, w *walk) error { return checkChildren(path, v, w) }
func checkRow(v value, path string, w *walk) error   { return checkChildren(path, v, w) }

func checkSection(v value, path string, w *walk) error {
	if err := propsObject(path, v); err != nil {
		return err
	}
	if err := unknownProps(path, v, "title", "children"); err != nil {
		return err
	}
	if err := requireProps(path, v, "children"); err != nil {
		return err
	}
	if v.has("title") {
		if err := checkString(path+".title", v.get("title"), true); err != nil {
			return err
		}
	}
	return checkChildren(path+".children", v.get("children"), w)
}

func checkTabs(v value, path string, w *walk) error {
	if err := propsObject(path, v); err != nil {
		return err
	}
	if err := unknownProps(path, v, "id", "selected", "tabs"); err != nil {
		return err
	}
	if err := requireProps(path, v, "id", "tabs"); err != nil {
		return err
	}
	if err := checkID(path+".id", v.get("id")); err != nil {
		return err
	}
	if err := w.remember(path+".id", v.get("id").s); err != nil {
		return err
	}
	tabs := v.get("tabs")
	if tabs.k != kindArr || len(tabs.arr) == 0 {
		return treeErr(path+".tabs", "expected non-empty tabs array")
	}
	tabIDs := map[string]struct{}{}
	for i, tab := range tabs.arr {
		p := fmt.Sprintf("%s.tabs[%d]", path, i)
		if tab.k != kindObj {
			return treeErr(p, "expected tab object")
		}
		if err := unknownProps(p, tab, "id", "label", "children"); err != nil {
			return err
		}
		if err := requireProps(p, tab, "id", "label", "children"); err != nil {
			return err
		}
		if err := checkID(p+".id", tab.get("id")); err != nil {
			return err
		}
		if _, ok := tabIDs[tab.get("id").s]; ok {
			return treeErr(p+".id", "duplicate tab id")
		}
		tabIDs[tab.get("id").s] = struct{}{}
		if err := checkString(p+".label", tab.get("label"), true); err != nil {
			return err
		}
		if err := checkChildren(p+".children", tab.get("children"), w); err != nil {
			return err
		}
	}
	if v.has("selected") {
		if err := checkString(path+".selected", v.get("selected"), true); err != nil {
			return err
		}
		if _, ok := tabIDs[v.get("selected").s]; !ok {
			return treeErr(path+".selected", "unknown tab id")
		}
	}
	return nil
}

func checkDivider(v value, path string, _ *walk) error {
	if err := propsObject(path, v); err != nil {
		return err
	}
	return unknownProps(path, v)
}

func checkText(v value, path string, _ *walk) error {
	if err := propsObject(path, v); err != nil {
		return err
	}
	if err := unknownProps(path, v, "value", "tone"); err != nil {
		return err
	}
	if err := requireProps(path, v, "value"); err != nil {
		return err
	}
	if err := checkString(path+".value", v.get("value"), true); err != nil {
		return err
	}
	if v.has("tone") {
		return checkEnum(path+".tone", v.get("tone"), "default", "muted", "error")
	}
	return nil
}

func checkHeading(v value, path string, _ *walk) error {
	if err := propsObject(path, v); err != nil {
		return err
	}
	if err := unknownProps(path, v, "value", "level"); err != nil {
		return err
	}
	if err := requireProps(path, v, "value"); err != nil {
		return err
	}
	if err := checkString(path+".value", v.get("value"), true); err != nil {
		return err
	}
	if v.has("level") {
		lv := v.get("level")
		if lv.k != kindNum || (lv.n != 1 && lv.n != 2 && lv.n != 3) {
			return treeErr(path+".level", "expected 1, 2 or 3")
		}
	}
	return nil
}

func checkStatus(v value, path string, w *walk) error {
	if err := propsObject(path, v); err != nil {
		return err
	}
	if err := unknownProps(path, v, "level", "text", "fixId"); err != nil {
		return err
	}
	if err := requireProps(path, v, "level", "text"); err != nil {
		return err
	}
	if err := checkEnum(path+".level", v.get("level"), "ready", "warning", "error"); err != nil {
		return err
	}
	if err := checkString(path+".text", v.get("text"), true); err != nil {
		return err
	}
	if v.has("fixId") {
		if err := checkID(path+".fixId", v.get("fixId")); err != nil {
			return err
		}
		if err := w.remember(path+".fixId", v.get("fixId").s); err != nil {
			return err
		}
	}
	return nil
}

func checkBadge(v value, path string, _ *walk) error {
	if err := propsObject(path, v); err != nil {
		return err
	}
	if err := unknownProps(path, v, "text", "tone"); err != nil {
		return err
	}
	if err := requireProps(path, v, "text"); err != nil {
		return err
	}
	if err := checkString(path+".text", v.get("text"), true); err != nil {
		return err
	}
	if v.has("tone") {
		return checkEnum(path+".tone", v.get("tone"), "neutral", "ready", "warning", "error")
	}
	return nil
}

func checkCode(v value, path string, _ *walk) error {
	if err := propsObject(path, v); err != nil {
		return err
	}
	if err := unknownProps(path, v, "value"); err != nil {
		return err
	}
	if err := requireProps(path, v, "value"); err != nil {
		return err
	}
	return checkString(path+".value", v.get("value"), true)
}

func checkCopyLine(v value, path string, _ *walk) error {
	if err := propsObject(path, v); err != nil {
		return err
	}
	if err := unknownProps(path, v, "value", "label"); err != nil {
		return err
	}
	if err := requireProps(path, v, "value"); err != nil {
		return err
	}
	if err := checkString(path+".value", v.get("value"), true); err != nil {
		return err
	}
	if v.has("label") {
		return checkString(path+".label", v.get("label"), true)
	}
	return nil
}

func checkList(v value, path string, w *walk) error {
	if err := propsObject(path, v); err != nil {
		return err
	}
	if err := unknownProps(path, v, "id", "items", "empty"); err != nil {
		return err
	}
	if err := requireProps(path, v, "items"); err != nil {
		return err
	}
	if v.has("id") {
		if err := checkID(path+".id", v.get("id")); err != nil {
			return err
		}
		if err := w.remember(path+".id", v.get("id").s); err != nil {
			return err
		}
	}
	items := v.get("items")
	if items.k != kindArr {
		return treeErr(path+".items", "expected array")
	}
	for i, item := range items.arr {
		p := fmt.Sprintf("%s.items[%d]", path, i)
		if item.k != kindObj {
			return treeErr(p, "expected item object")
		}
		if err := unknownProps(p, item, "id", "label", "detail"); err != nil {
			return err
		}
		if err := requireProps(p, item, "id", "label"); err != nil {
			return err
		}
		if err := checkID(p+".id", item.get("id")); err != nil {
			return err
		}
		if err := checkString(p+".label", item.get("label"), true); err != nil {
			return err
		}
		if item.has("detail") {
			if err := checkString(p+".detail", item.get("detail"), true); err != nil {
				return err
			}
		}
	}
	if v.has("empty") {
		return checkString(path+".empty", v.get("empty"), true)
	}
	return nil
}

func checkTable(v value, path string, w *walk) error {
	if err := propsObject(path, v); err != nil {
		return err
	}
	if err := unknownProps(path, v, "id", "columns", "rows", "select", "sortable", "searchable", "empty", "selected"); err != nil {
		return err
	}
	if err := requireProps(path, v, "id", "columns", "rows", "select", "sortable", "searchable"); err != nil {
		return err
	}
	if err := checkID(path+".id", v.get("id")); err != nil {
		return err
	}
	if err := w.remember(path+".id", v.get("id").s); err != nil {
		return err
	}
	// Stored before the enum check, matching the lab. An invalid select fails
	// later, before button.needs is resolved.
	if v.get("select").k == kindStr {
		w.tables[v.get("id").s] = v.get("select").s
	}
	cols := v.get("columns")
	if cols.k != kindArr || len(cols.arr) == 0 {
		return treeErr(path+".columns", "expected non-empty columns array")
	}
	colIDs := make([]string, 0, len(cols.arr))
	colSet := map[string]struct{}{}
	for i, col := range cols.arr {
		p := fmt.Sprintf("%s.columns[%d]", path, i)
		if col.k != kindObj {
			return treeErr(p, "expected column object")
		}
		if err := unknownProps(p, col, "id", "label"); err != nil {
			return err
		}
		if err := requireProps(p, col, "id", "label"); err != nil {
			return err
		}
		if err := checkID(p+".id", col.get("id")); err != nil {
			return err
		}
		id := col.get("id").s
		if _, ok := colSet[id]; ok {
			return treeErr(p+".id", "duplicate column id")
		}
		colSet[id] = struct{}{}
		colIDs = append(colIDs, id)
		if err := checkString(p+".label", col.get("label"), true); err != nil {
			return err
		}
	}
	rows := v.get("rows")
	if rows.k != kindArr {
		return treeErr(path+".rows", "expected array")
	}
	if len(rows.arr) > MaxRows {
		return treeErr(path+".rows", "too many rows")
	}
	rowIDs := map[string]struct{}{}
	for i, row := range rows.arr {
		p := fmt.Sprintf("%s.rows[%d]", path, i)
		if row.k != kindObj {
			return treeErr(p, "expected row object")
		}
		if err := unknownProps(p, row, "id", "cells"); err != nil {
			return err
		}
		if err := requireProps(p, row, "id", "cells"); err != nil {
			return err
		}
		if err := checkID(p+".id", row.get("id")); err != nil {
			return err
		}
		id := row.get("id").s
		if _, ok := rowIDs[id]; ok {
			return treeErr(p+".id", "duplicate row id")
		}
		rowIDs[id] = struct{}{}
		cells := row.get("cells")
		if cells.k != kindObj {
			return treeErr(p+".cells", "expected object")
		}
		// Cell keys are in Object.keys order. An array-index key is reported
		// before a later unknown column and before a bad value on a known column.
		for _, key := range cells.keys {
			if _, ok := colSet[key]; !ok {
				return treeErr(p+".cells."+key, "unknown column")
			}
			if err := checkString(p+".cells."+key, cells.get(key), true); err != nil {
				return err
			}
		}
		for _, colID := range colIDs {
			if !cells.has(colID) {
				return treeErr(p+".cells."+colID, "missing cell")
			}
		}
	}
	if err := checkEnum(path+".select", v.get("select"), "none", "single", "many"); err != nil {
		return err
	}
	if err := checkBool(path+".sortable", v.get("sortable")); err != nil {
		return err
	}
	if err := checkBool(path+".searchable", v.get("searchable")); err != nil {
		return err
	}
	// selected, when given, is the selection the plugin wants shown: the
	// page uses it instead of the one it kept (so a plugin can clear it,
	// for example after saving). Row ids must be listed; single takes one.
	if v.has("selected") {
		sel := v.get("selected")
		if sel.k != kindArr {
			return treeErr(path+".selected", "expected array")
		}
		if v.get("select").s == "single" && len(sel.arr) > 1 {
			return treeErr(path+".selected", "single select takes at most one row")
		}
		if v.get("select").s == "none" && len(sel.arr) > 0 {
			return treeErr(path+".selected", "select none takes no rows")
		}
		for i, r := range sel.arr {
			p := fmt.Sprintf("%s.selected[%d]", path, i)
			if r.k != kindStr {
				return treeErr(p, "expected row id")
			}
			if _, ok := rowIDs[r.s]; !ok {
				return treeErr(p, "unknown row")
			}
		}
	}
	if v.has("empty") {
		return checkString(path+".empty", v.get("empty"), true)
	}
	return nil
}

func checkKeyValue(v value, path string, _ *walk) error {
	if err := propsObject(path, v); err != nil {
		return err
	}
	if err := unknownProps(path, v, "items"); err != nil {
		return err
	}
	if err := requireProps(path, v, "items"); err != nil {
		return err
	}
	items := v.get("items")
	if items.k != kindArr {
		return treeErr(path+".items", "expected array")
	}
	for i, item := range items.arr {
		p := fmt.Sprintf("%s.items[%d]", path, i)
		if item.k != kindObj {
			return treeErr(p, "expected item object")
		}
		if err := unknownProps(p, item, "key", "value"); err != nil {
			return err
		}
		if err := requireProps(p, item, "key", "value"); err != nil {
			return err
		}
		if err := checkString(p+".key", item.get("key"), true); err != nil {
			return err
		}
		if err := checkString(p+".value", item.get("value"), true); err != nil {
			return err
		}
	}
	return nil
}

func checkProgress(v value, path string, _ *walk) error {
	if err := propsObject(path, v); err != nil {
		return err
	}
	if err := unknownProps(path, v, "value", "label"); err != nil {
		return err
	}
	if err := requireProps(path, v, "value"); err != nil {
		return err
	}
	n := v.get("value")
	if n.k != kindNum || !isFinite(n.n) {
		return treeErr(path+".value", "expected number")
	}
	if n.n < 0 || n.n > 100 {
		return treeErr(path+".value", "expected 0..100")
	}
	if v.has("label") {
		return checkString(path+".label", v.get("label"), true)
	}
	return nil
}

func checkForm(v value, path string, w *walk) error {
	if err := propsObject(path, v); err != nil {
		return err
	}
	if err := unknownProps(path, v, "id", "children", "submitLabel", "cancel"); err != nil {
		return err
	}
	if err := requireProps(path, v, "id", "children"); err != nil {
		return err
	}
	if err := checkID(path+".id", v.get("id")); err != nil {
		return err
	}
	if err := w.remember(path+".id", v.get("id").s); err != nil {
		return err
	}
	if v.has("submitLabel") {
		if err := checkString(path+".submitLabel", v.get("submitLabel"), true); err != nil {
			return err
		}
	}
	// cancel is a second button beside submit: it sends a click with its
	// id and the form's values are not sent.
	if v.has("cancel") {
		c := v.get("cancel")
		p := path + ".cancel"
		if err := propsObject(p, c); err != nil {
			return err
		}
		if err := unknownProps(p, c, "id", "label"); err != nil {
			return err
		}
		if err := requireProps(p, c, "id"); err != nil {
			return err
		}
		if err := checkID(p+".id", c.get("id")); err != nil {
			return err
		}
		if err := w.remember(p+".id", c.get("id").s); err != nil {
			return err
		}
		if c.has("label") {
			if err := checkString(p+".label", c.get("label"), true); err != nil {
				return err
			}
		}
	}
	w.forms++
	defer func() { w.forms-- }()
	return checkChildren(path+".children", v.get("children"), w)
}

func checkField(v value, path string, w *walk) error {
	if err := propsObject(path, v); err != nil {
		return err
	}
	if err := unknownProps(path, v, "id", "kind", "label", "value", "placeholder"); err != nil {
		return err
	}
	if err := requireProps(path, v, "id", "kind", "label"); err != nil {
		return err
	}
	if err := checkID(path+".id", v.get("id")); err != nil {
		return err
	}
	if err := w.remember(path+".id", v.get("id").s); err != nil {
		return err
	}
	if err := checkEnum(path+".kind", v.get("kind"), "text", "secret", "number", "name"); err != nil {
		return err
	}
	if err := checkString(path+".label", v.get("label"), true); err != nil {
		return err
	}
	if v.has("value") {
		val := v.get("value")
		if v.get("kind").s == "number" {
			if val.k != kindNum || !isFinite(val.n) {
				return treeErr(path+".value", "expected number")
			}
		} else if err := checkString(path+".value", val, true); err != nil {
			return err
		}
	}
	if v.has("placeholder") {
		return checkString(path+".placeholder", v.get("placeholder"), true)
	}
	return nil
}

func checkSelect(v value, path string, w *walk) error {
	if err := propsObject(path, v); err != nil {
		return err
	}
	if err := unknownProps(path, v, "id", "label", "value", "options"); err != nil {
		return err
	}
	if err := requireProps(path, v, "id", "options"); err != nil {
		return err
	}
	if err := checkID(path+".id", v.get("id")); err != nil {
		return err
	}
	if err := w.remember(path+".id", v.get("id").s); err != nil {
		return err
	}
	if v.has("label") {
		if err := checkString(path+".label", v.get("label"), true); err != nil {
			return err
		}
	}
	if err := checkOptions(path+".options", v.get("options")); err != nil {
		return err
	}
	opts := v.get("options")
	if len(opts.arr) == 0 {
		return treeErr(path+".options", "expected non-empty options")
	}
	if v.has("value") {
		if err := checkString(path+".value", v.get("value"), true); err != nil {
			return err
		}
		want := v.get("value").s
		found := false
		for _, opt := range opts.arr {
			if opt.get("value").s == want {
				found = true
				break
			}
		}
		if !found {
			return treeErr(path+".value", "value is not an option")
		}
	}
	return nil
}

func checkPick(v value, path string, w *walk) error {
	if err := propsObject(path, v); err != nil {
		return err
	}
	if err := unknownProps(path, v, "id", "mode", "options", "groups", "value", "label"); err != nil {
		return err
	}
	if err := requireProps(path, v, "id", "mode"); err != nil {
		return err
	}
	if err := checkID(path+".id", v.get("id")); err != nil {
		return err
	}
	if err := w.remember(path+".id", v.get("id").s); err != nil {
		return err
	}
	if err := checkEnum(path+".mode", v.get("mode"), "single", "many", "grouped"); err != nil {
		return err
	}
	if v.has("label") {
		if err := checkString(path+".label", v.get("label"), true); err != nil {
			return err
		}
	}
	if v.get("mode").s == "grouped" {
		if v.has("options") {
			return treeErr(path+".options", "grouped pick uses groups")
		}
		groups := v.get("groups")
		if !v.has("groups") || groups.k != kindArr || len(groups.arr) == 0 {
			return treeErr(path+".groups", "expected non-empty groups array")
		}
		for i, g := range groups.arr {
			p := fmt.Sprintf("%s.groups[%d]", path, i)
			if g.k != kindObj {
				return treeErr(p, "expected group object")
			}
			if err := unknownProps(p, g, "label", "options"); err != nil {
				return err
			}
			if err := requireProps(p, g, "label", "options"); err != nil {
				return err
			}
			if err := checkString(p+".label", g.get("label"), true); err != nil {
				return err
			}
			if err := checkOptions(p+".options", g.get("options")); err != nil {
				return err
			}
		}
	} else {
		if v.has("groups") {
			return treeErr(path+".groups", "only grouped pick uses groups")
		}
		if err := checkOptions(path+".options", v.get("options")); err != nil {
			return err
		}
	}
	if v.has("value") {
		val := v.get("value")
		if v.get("mode").s == "many" {
			if val.k != kindArr {
				return treeErr(path+".value", "expected string array")
			}
			for i, item := range val.arr {
				if err := checkString(fmt.Sprintf("%s.value[%d]", path, i), item, true); err != nil {
					return err
				}
			}
		} else if err := checkString(path+".value", val, true); err != nil {
			return err
		}
	}
	return nil
}

func checkFilePick(v value, path string, w *walk) error {
	if err := propsObject(path, v); err != nil {
		return err
	}
	if err := unknownProps(path, v, "id", "label", "accept"); err != nil {
		return err
	}
	if err := requireProps(path, v, "id", "label"); err != nil {
		return err
	}
	if err := checkID(path+".id", v.get("id")); err != nil {
		return err
	}
	if err := w.remember(path+".id", v.get("id").s); err != nil {
		return err
	}
	if err := checkString(path+".label", v.get("label"), true); err != nil {
		return err
	}
	if v.has("accept") {
		return checkString(path+".accept", v.get("accept"), true)
	}
	return nil
}

func checkButton(v value, path string, w *walk) error {
	if err := propsObject(path, v); err != nil {
		return err
	}
	if err := unknownProps(path, v, "id", "label", "needs", "approval"); err != nil {
		return err
	}
	if err := requireProps(path, v, "id", "label"); err != nil {
		return err
	}
	if err := checkID(path+".id", v.get("id")); err != nil {
		return err
	}
	if err := w.remember(path+".id", v.get("id").s); err != nil {
		return err
	}
	if err := checkString(path+".label", v.get("label"), true); err != nil {
		return err
	}
	if v.has("needs") {
		if err := checkID(path+".needs", v.get("needs")); err != nil {
			return err
		}
		w.needs = append(w.needs, need{path: path + ".needs", id: v.get("needs").s})
	}
	// approval: true marks a button whose click asks the person to approve.
	// The app adds "with <the method that will be asked>" to the label; a
	// plugin cannot know the method, so it never names one.
	if v.has("approval") {
		if err := checkBool(path+".approval", v.get("approval")); err != nil {
			return err
		}
	}
	return nil
}

// checkSwitch: an on/off switch. Flipping it sends ui toggle with its id
// and the new state at once, so it is never inside a form.
func checkSwitch(v value, path string, w *walk) error {
	if err := propsObject(path, v); err != nil {
		return err
	}
	if err := unknownProps(path, v, "id", "label", "value", "hint", "disabled"); err != nil {
		return err
	}
	if err := requireProps(path, v, "id", "label", "value"); err != nil {
		return err
	}
	if w.forms > 0 {
		return treeErr(path, "a switch acts at once and cannot be inside a form")
	}
	if err := checkID(path+".id", v.get("id")); err != nil {
		return err
	}
	if err := w.remember(path+".id", v.get("id").s); err != nil {
		return err
	}
	if err := checkString(path+".label", v.get("label"), true); err != nil {
		return err
	}
	if err := checkBool(path+".value", v.get("value")); err != nil {
		return err
	}
	if v.has("hint") {
		if err := checkString(path+".hint", v.get("hint"), true); err != nil {
			return err
		}
	}
	if v.has("disabled") {
		if err := checkBool(path+".disabled", v.get("disabled")); err != nil {
			return err
		}
	}
	return nil
}

func checkDeviceCode(v value, path string, _ *walk) error {
	if err := propsObject(path, v); err != nil {
		return err
	}
	if err := unknownProps(path, v, "url", "code", "expiresAt", "nextCheckAt", "every"); err != nil {
		return err
	}
	if err := requireProps(path, v, "url", "code"); err != nil {
		return err
	}
	if err := checkHTTPSURL(path+".url", v.get("url")); err != nil {
		return err
	}
	if err := checkString(path+".code", v.get("code"), false); err != nil {
		return err
	}
	// Optional countdown: RFC 3339 times and a check interval in seconds.
	for _, k := range []string{"expiresAt", "nextCheckAt"} {
		if !v.has(k) {
			continue
		}
		t := v.get(k)
		if t.k != kindStr {
			return treeErr(path+"."+k, "expected RFC 3339 time")
		}
		if _, err := time.Parse(time.RFC3339, t.s); err != nil {
			return treeErr(path+"."+k, "expected RFC 3339 time")
		}
	}
	if v.has("every") {
		n := v.get("every")
		if n.k != kindNum || !isFinite(n.n) || n.n < 1 || n.n > 600 || n.n != float64(int(n.n)) {
			return treeErr(path+".every", "expected 1..600 seconds")
		}
	}
	return nil
}

func checkTerminal(v value, path string, _ *walk) error {
	if err := propsObject(path, v); err != nil {
		return err
	}
	if err := unknownProps(path, v, "channel"); err != nil {
		return err
	}
	if err := requireProps(path, v, "channel"); err != nil {
		return err
	}
	// channel is an id shape only. It is not registered, matching the lab.
	return checkID(path+".channel", v.get("channel"))
}

func checkLog(v value, path string, _ *walk) error {
	if err := propsObject(path, v); err != nil {
		return err
	}
	if err := unknownProps(path, v, "lines"); err != nil {
		return err
	}
	if err := requireProps(path, v, "lines"); err != nil {
		return err
	}
	lines := v.get("lines")
	if lines.k != kindArr {
		return treeErr(path+".lines", "expected array")
	}
	for i, line := range lines.arr {
		if err := checkString(fmt.Sprintf("%s.lines[%d]", path, i), line, true); err != nil {
			return err
		}
	}
	return nil
}

func propsObject(path string, v value) error {
	if v.k != kindObj {
		return treeErr(path, "expected props object")
	}
	return nil
}

func unknownProps(path string, v value, allowed ...string) error {
	ok := make(map[string]struct{}, len(allowed))
	for _, name := range allowed {
		ok[name] = struct{}{}
	}
	// v.keys is Object.keys order, so "1" is reported before "zebra".
	for _, key := range v.keys {
		if _, allowed := ok[key]; !allowed {
			return treeErr(path+"."+key, "unknown prop")
		}
	}
	return nil
}

func requireProps(path string, v value, required ...string) error {
	for _, key := range required {
		if !v.has(key) {
			return treeErr(path+"."+key, "missing prop")
		}
	}
	return nil
}

func checkChildren(path string, v value, w *walk) error {
	if v.k != kindArr {
		return treeErr(path, "expected children array")
	}
	for i, child := range v.arr {
		if err := validateNode(child, fmt.Sprintf("%s[%d]", path, i), w); err != nil {
			return err
		}
	}
	return nil
}

func checkOptions(path string, v value) error {
	if v.k != kindArr {
		return treeErr(path, "expected options array")
	}
	for i, opt := range v.arr {
		if err := checkOption(fmt.Sprintf("%s[%d]", path, i), opt); err != nil {
			return err
		}
	}
	return nil
}

func checkOption(path string, opt value) error {
	if opt.k != kindObj {
		return treeErr(path, "expected option object")
	}
	if err := unknownProps(path, opt, "value", "label"); err != nil {
		return err
	}
	if err := requireProps(path, opt, "value", "label"); err != nil {
		return err
	}
	if err := checkString(path+".value", opt.get("value"), false); err != nil {
		return err
	}
	return checkString(path+".label", opt.get("label"), true)
}

func checkString(path string, v value, allowEmpty bool) error {
	if v.k != kindStr {
		return treeErr(path, "expected string")
	}
	if utf16Len(v.s) > MaxString {
		return treeErr(path, fmt.Sprintf("string longer than %d", MaxString))
	}
	if !allowEmpty && v.s == "" {
		return treeErr(path, "expected non-empty string")
	}
	return nil
}

func checkBool(path string, v value) error {
	if v.k != kindBool {
		return treeErr(path, "expected boolean")
	}
	return nil
}

func checkID(path string, v value) error {
	if err := checkString(path, v, false); err != nil {
		return err
	}
	if !idPattern.MatchString(v.s) {
		return treeErr(path, "invalid id")
	}
	return nil
}

func checkEnum(path string, v value, allowed ...string) error {
	if err := checkString(path, v, true); err != nil {
		return err
	}
	for _, name := range allowed {
		if v.s == name {
			return nil
		}
	}
	msg := "expected one of "
	for i, name := range allowed {
		if i > 0 {
			msg += "|"
		}
		msg += name
	}
	return treeErr(path, msg)
}

func checkHTTPSURL(path string, v value) error {
	if err := checkString(path, v, false); err != nil {
		return err
	}
	if !isHTTPSURL(v.s) {
		return treeErr(path, "url must be https")
	}
	return nil
}

func isFinite(n float64) bool {
	return !math.IsNaN(n) && !math.IsInf(n, 0)
}

// utf16Len is JavaScript's String.length: one for each BMP code point and
// two for a supplementary-plane character.
func utf16Len(s string) int {
	n := 0
	for _, r := range s {
		n++
		if r > 0xFFFF {
			n++
		}
	}
	return n
}
