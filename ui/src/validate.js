// Strict validator for plugin UI trees. Unknown components or props are
// refused with the JSON path. Text is never treated as HTML.

export const COMPONENTS = [
  "stack",
  "row",
  "section",
  "tabs",
  "divider",
  "text",
  "heading",
  "status",
  "badge",
  "code",
  "copyLine",
  "list",
  "table",
  "keyValue",
  "progress",
  "form",
  "field",
  "select",
  "pick",
  "filePick",
  "button",
  "switch",
  "deviceCode",
  "terminal",
  "log",
];

const COMPONENT_SET = new Set(COMPONENTS);
const MAX_DEPTH = 32;
const MAX_NODES = 500;
const MAX_STRING = 16384;
const MAX_ROWS = 1000;
const ID_RE = /^[A-Za-z][A-Za-z0-9._:-]{0,63}$/;

export class TreeError extends Error {
  constructor(path, message) {
    super(path + ": " + message);
    this.path = path;
    this.detail = message;
  }
}

function fail(path, message) {
  throw new TreeError(path, message);
}

function isPlainObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function checkString(path, v, { allowEmpty = true } = {}) {
  if (typeof v !== "string") fail(path, "expected string");
  if (v.length > MAX_STRING) fail(path, "string longer than " + MAX_STRING);
  if (!allowEmpty && v.length === 0) fail(path, "expected non-empty string");
  return v;
}

function checkBool(path, v) {
  if (typeof v !== "boolean") fail(path, "expected boolean");
  return v;
}

function checkId(path, v) {
  checkString(path, v, { allowEmpty: false });
  if (!ID_RE.test(v)) fail(path, "invalid id");
  return v;
}

function checkEnum(path, v, allowed) {
  checkString(path, v);
  if (!allowed.includes(v)) fail(path, "expected one of " + allowed.join("|"));
  return v;
}

function checkHttpsUrl(path, v) {
  checkString(path, v, { allowEmpty: false });
  let url;
  try {
    url = new URL(v);
  } catch {
    fail(path, "url must be https");
  }
  if (url.protocol !== "https:") fail(path, "url must be https");
  if (url.username || url.password) fail(path, "url must be https");
  return v;
}

function unknownProps(path, obj, allowed) {
  for (const key of Object.keys(obj)) {
    if (!allowed.includes(key)) fail(path + "." + key, "unknown prop");
  }
}

function requireProps(path, obj, required) {
  for (const key of required) {
    if (!Object.prototype.hasOwnProperty.call(obj, key)) {
      fail(path + "." + key, "missing prop");
    }
  }
}

function checkChildren(path, children, ctx) {
  if (!Array.isArray(children)) fail(path, "expected children array");
  children.forEach((child, i) => validateNode(child, path + "[" + i + "]", ctx));
}

function checkOption(path, opt) {
  if (!isPlainObject(opt)) fail(path, "expected option object");
  unknownProps(path, opt, ["value", "label"]);
  requireProps(path, opt, ["value", "label"]);
  checkString(path + ".value", opt.value, { allowEmpty: false });
  checkString(path + ".label", opt.label);
}

function checkOptions(path, options) {
  if (!Array.isArray(options)) fail(path, "expected options array");
  options.forEach((opt, i) => checkOption(path + "[" + i + "]", opt));
}

function rememberId(ctx, path, id) {
  if (ctx.ids.has(id)) fail(path, "duplicate id " + id);
  ctx.ids.set(id, path);
}

const VALIDATORS = {
  stack(value, path, ctx) {
    checkChildren(path, value, ctx);
  },
  row(value, path, ctx) {
    checkChildren(path, value, ctx);
  },
  section(value, path, ctx) {
    if (!isPlainObject(value)) fail(path, "expected props object");
    unknownProps(path, value, ["title", "children"]);
    requireProps(path, value, ["children"]);
    if (value.title !== undefined) checkString(path + ".title", value.title);
    checkChildren(path + ".children", value.children, ctx);
  },
  tabs(value, path, ctx) {
    if (!isPlainObject(value)) fail(path, "expected props object");
    unknownProps(path, value, ["id", "selected", "tabs"]);
    requireProps(path, value, ["id", "tabs"]);
    checkId(path + ".id", value.id);
    rememberId(ctx, path + ".id", value.id);
    if (!Array.isArray(value.tabs) || value.tabs.length === 0) {
      fail(path + ".tabs", "expected non-empty tabs array");
    }
    const tabIds = new Set();
    value.tabs.forEach((tab, i) => {
      const p = path + ".tabs[" + i + "]";
      if (!isPlainObject(tab)) fail(p, "expected tab object");
      unknownProps(p, tab, ["id", "label", "children"]);
      requireProps(p, tab, ["id", "label", "children"]);
      checkId(p + ".id", tab.id);
      if (tabIds.has(tab.id)) fail(p + ".id", "duplicate tab id");
      tabIds.add(tab.id);
      checkString(p + ".label", tab.label);
      checkChildren(p + ".children", tab.children, ctx);
    });
    if (value.selected !== undefined) {
      checkString(path + ".selected", value.selected);
      if (!tabIds.has(value.selected)) fail(path + ".selected", "unknown tab id");
    }
  },
  divider(value, path) {
    if (!isPlainObject(value)) fail(path, "expected props object");
    unknownProps(path, value, []);
  },
  text(value, path) {
    if (!isPlainObject(value)) fail(path, "expected props object");
    unknownProps(path, value, ["value", "tone"]);
    requireProps(path, value, ["value"]);
    checkString(path + ".value", value.value);
    if (value.tone !== undefined) {
      checkEnum(path + ".tone", value.tone, ["default", "muted", "error"]);
    }
  },
  heading(value, path) {
    if (!isPlainObject(value)) fail(path, "expected props object");
    unknownProps(path, value, ["value", "level"]);
    requireProps(path, value, ["value"]);
    checkString(path + ".value", value.value);
    if (value.level !== undefined) {
      if (value.level !== 1 && value.level !== 2 && value.level !== 3) {
        fail(path + ".level", "expected 1, 2 or 3");
      }
    }
  },
  status(value, path, ctx) {
    if (!isPlainObject(value)) fail(path, "expected props object");
    unknownProps(path, value, ["level", "text", "fixId"]);
    requireProps(path, value, ["level", "text"]);
    checkEnum(path + ".level", value.level, ["ready", "warning", "error"]);
    checkString(path + ".text", value.text);
    if (value.fixId !== undefined) {
      checkId(path + ".fixId", value.fixId);
      rememberId(ctx, path + ".fixId", value.fixId);
    }
  },
  badge(value, path) {
    if (!isPlainObject(value)) fail(path, "expected props object");
    unknownProps(path, value, ["text", "tone"]);
    requireProps(path, value, ["text"]);
    checkString(path + ".text", value.text);
    if (value.tone !== undefined) {
      checkEnum(path + ".tone", value.tone, ["neutral", "ready", "warning", "error"]);
    }
  },
  code(value, path) {
    if (!isPlainObject(value)) fail(path, "expected props object");
    unknownProps(path, value, ["value"]);
    requireProps(path, value, ["value"]);
    checkString(path + ".value", value.value);
  },
  copyLine(value, path) {
    if (!isPlainObject(value)) fail(path, "expected props object");
    unknownProps(path, value, ["value", "label"]);
    requireProps(path, value, ["value"]);
    checkString(path + ".value", value.value);
    if (value.label !== undefined) checkString(path + ".label", value.label);
  },
  list(value, path, ctx) {
    if (!isPlainObject(value)) fail(path, "expected props object");
    unknownProps(path, value, ["id", "items", "empty"]);
    requireProps(path, value, ["items"]);
    if (value.id !== undefined) {
      checkId(path + ".id", value.id);
      rememberId(ctx, path + ".id", value.id);
    }
    if (!Array.isArray(value.items)) fail(path + ".items", "expected array");
    value.items.forEach((item, i) => {
      const p = path + ".items[" + i + "]";
      if (!isPlainObject(item)) fail(p, "expected item object");
      unknownProps(p, item, ["id", "label", "detail"]);
      requireProps(p, item, ["id", "label"]);
      checkId(p + ".id", item.id);
      checkString(p + ".label", item.label);
      if (item.detail !== undefined) checkString(p + ".detail", item.detail);
    });
    if (value.empty !== undefined) checkString(path + ".empty", value.empty);
  },
  table(value, path, ctx) {
    if (!isPlainObject(value)) fail(path, "expected props object");
    unknownProps(path, value, [
      "id",
      "columns",
      "rows",
      "select",
      "sortable",
      "searchable",
      "empty",
      "selected",
    ]);
    requireProps(path, value, ["id", "columns", "rows", "select", "sortable", "searchable"]);
    checkId(path + ".id", value.id);
    rememberId(ctx, path + ".id", value.id);
    ctx.tables.set(value.id, value.select);
    if (!Array.isArray(value.columns) || value.columns.length === 0) {
      fail(path + ".columns", "expected non-empty columns array");
    }
    const colIds = new Set();
    value.columns.forEach((col, i) => {
      const p = path + ".columns[" + i + "]";
      if (!isPlainObject(col)) fail(p, "expected column object");
      unknownProps(p, col, ["id", "label"]);
      requireProps(p, col, ["id", "label"]);
      checkId(p + ".id", col.id);
      if (colIds.has(col.id)) fail(p + ".id", "duplicate column id");
      colIds.add(col.id);
      checkString(p + ".label", col.label);
    });
    if (!Array.isArray(value.rows)) fail(path + ".rows", "expected array");
    if (value.rows.length > MAX_ROWS) fail(path + ".rows", "too many rows");
    const rowIds = new Set();
    value.rows.forEach((row, i) => {
      const p = path + ".rows[" + i + "]";
      if (!isPlainObject(row)) fail(p, "expected row object");
      unknownProps(p, row, ["id", "cells"]);
      requireProps(p, row, ["id", "cells"]);
      checkId(p + ".id", row.id);
      if (rowIds.has(row.id)) fail(p + ".id", "duplicate row id");
      rowIds.add(row.id);
      if (!isPlainObject(row.cells)) fail(p + ".cells", "expected object");
      for (const key of Object.keys(row.cells)) {
        if (!colIds.has(key)) fail(p + ".cells." + key, "unknown column");
        checkString(p + ".cells." + key, row.cells[key]);
      }
      for (const colId of colIds) {
        if (!Object.prototype.hasOwnProperty.call(row.cells, colId)) {
          fail(p + ".cells." + colId, "missing cell");
        }
      }
    });
    checkEnum(path + ".select", value.select, ["none", "single", "many"]);
    checkBool(path + ".sortable", value.sortable);
    checkBool(path + ".searchable", value.searchable);
    if (value.selected !== undefined) {
      if (!Array.isArray(value.selected)) fail(path + ".selected", "expected array");
      if (value.select === "single" && value.selected.length > 1) fail(path + ".selected", "single select takes at most one row");
      if (value.select === "none" && value.selected.length > 0) fail(path + ".selected", "select none takes no rows");
      const ids = new Set(value.rows.map((r) => r.id));
      value.selected.forEach((r, i) => {
        if (typeof r !== "string") fail(path + ".selected[" + i + "]", "expected row id");
        if (!ids.has(r)) fail(path + ".selected[" + i + "]", "unknown row");
      });
    }
    if (value.empty !== undefined) checkString(path + ".empty", value.empty);
  },
  keyValue(value, path) {
    if (!isPlainObject(value)) fail(path, "expected props object");
    unknownProps(path, value, ["items"]);
    requireProps(path, value, ["items"]);
    if (!Array.isArray(value.items)) fail(path + ".items", "expected array");
    value.items.forEach((item, i) => {
      const p = path + ".items[" + i + "]";
      if (!isPlainObject(item)) fail(p, "expected item object");
      unknownProps(p, item, ["key", "value"]);
      requireProps(p, item, ["key", "value"]);
      checkString(p + ".key", item.key);
      checkString(p + ".value", item.value);
    });
  },
  progress(value, path) {
    if (!isPlainObject(value)) fail(path, "expected props object");
    unknownProps(path, value, ["value", "label"]);
    requireProps(path, value, ["value"]);
    if (typeof value.value !== "number" || !Number.isFinite(value.value)) {
      fail(path + ".value", "expected number");
    }
    if (value.value < 0 || value.value > 100) fail(path + ".value", "expected 0..100");
    if (value.label !== undefined) checkString(path + ".label", value.label);
  },
  form(value, path, ctx) {
    if (!isPlainObject(value)) fail(path, "expected props object");
    unknownProps(path, value, ["id", "children", "submitLabel", "cancel"]);
    requireProps(path, value, ["id", "children"]);
    checkId(path + ".id", value.id);
    rememberId(ctx, path + ".id", value.id);
    if (value.submitLabel !== undefined) checkString(path + ".submitLabel", value.submitLabel);
    if (value.cancel !== undefined) {
      const p = path + ".cancel";
      if (!isPlainObject(value.cancel)) fail(p, "expected props object");
      unknownProps(p, value.cancel, ["id", "label"]);
      requireProps(p, value.cancel, ["id"]);
      checkId(p + ".id", value.cancel.id);
      rememberId(ctx, p + ".id", value.cancel.id);
      if (value.cancel.label !== undefined) checkString(p + ".label", value.cancel.label);
    }
    ctx.forms = (ctx.forms || 0) + 1;
    try {
      checkChildren(path + ".children", value.children, ctx);
    } finally {
      ctx.forms -= 1;
    }
  },
  field(value, path, ctx) {
    if (!isPlainObject(value)) fail(path, "expected props object");
    unknownProps(path, value, ["id", "kind", "label", "value", "placeholder"]);
    requireProps(path, value, ["id", "kind", "label"]);
    checkId(path + ".id", value.id);
    rememberId(ctx, path + ".id", value.id);
    checkEnum(path + ".kind", value.kind, ["text", "secret", "number", "name"]);
    checkString(path + ".label", value.label);
    if (value.value !== undefined) {
      if (value.kind === "number") {
        if (typeof value.value !== "number" || !Number.isFinite(value.value)) {
          fail(path + ".value", "expected number");
        }
      } else {
        checkString(path + ".value", value.value);
      }
    }
    if (value.placeholder !== undefined) checkString(path + ".placeholder", value.placeholder);
  },
  select(value, path, ctx) {
    if (!isPlainObject(value)) fail(path, "expected props object");
    unknownProps(path, value, ["id", "label", "value", "options"]);
    requireProps(path, value, ["id", "options"]);
    checkId(path + ".id", value.id);
    rememberId(ctx, path + ".id", value.id);
    if (value.label !== undefined) checkString(path + ".label", value.label);
    checkOptions(path + ".options", value.options);
    if (value.options.length === 0) fail(path + ".options", "expected non-empty options");
    if (value.value !== undefined) {
      checkString(path + ".value", value.value);
      if (!value.options.some((o) => o.value === value.value)) {
        fail(path + ".value", "value is not an option");
      }
    }
  },
  pick(value, path, ctx) {
    if (!isPlainObject(value)) fail(path, "expected props object");
    unknownProps(path, value, ["id", "mode", "options", "groups", "value", "label"]);
    requireProps(path, value, ["id", "mode"]);
    checkId(path + ".id", value.id);
    rememberId(ctx, path + ".id", value.id);
    checkEnum(path + ".mode", value.mode, ["single", "many", "grouped"]);
    if (value.label !== undefined) checkString(path + ".label", value.label);
    if (value.mode === "grouped") {
      if (value.options !== undefined) fail(path + ".options", "grouped pick uses groups");
      if (!Array.isArray(value.groups) || value.groups.length === 0) {
        fail(path + ".groups", "expected non-empty groups array");
      }
      value.groups.forEach((g, i) => {
        const p = path + ".groups[" + i + "]";
        if (!isPlainObject(g)) fail(p, "expected group object");
        unknownProps(p, g, ["label", "options"]);
        requireProps(p, g, ["label", "options"]);
        checkString(p + ".label", g.label);
        checkOptions(p + ".options", g.options);
      });
    } else {
      if (value.groups !== undefined) fail(path + ".groups", "only grouped pick uses groups");
      checkOptions(path + ".options", value.options);
    }
    if (value.value !== undefined) {
      if (value.mode === "many") {
        if (!Array.isArray(value.value)) fail(path + ".value", "expected string array");
        value.value.forEach((v, i) => checkString(path + ".value[" + i + "]", v));
      } else {
        checkString(path + ".value", value.value);
      }
    }
  },
  filePick(value, path, ctx) {
    if (!isPlainObject(value)) fail(path, "expected props object");
    unknownProps(path, value, ["id", "label", "accept"]);
    requireProps(path, value, ["id", "label"]);
    checkId(path + ".id", value.id);
    rememberId(ctx, path + ".id", value.id);
    checkString(path + ".label", value.label);
    if (value.accept !== undefined) checkString(path + ".accept", value.accept);
  },
  button(value, path, ctx) {
    if (!isPlainObject(value)) fail(path, "expected props object");
    unknownProps(path, value, ["id", "label", "needs", "approval"]);
    requireProps(path, value, ["id", "label"]);
    checkId(path + ".id", value.id);
    rememberId(ctx, path + ".id", value.id);
    checkString(path + ".label", value.label);
    if (value.needs !== undefined) {
      checkId(path + ".needs", value.needs);
      ctx.needs.push({ path: path + ".needs", tableId: value.needs });
    }
    // The app adds "with <method>" to an approval button's label.
    if (value.approval !== undefined) checkBool(path + ".approval", value.approval);
  },
  // An on/off switch. Flipping it sends a toggle event at once, so it is
  // never inside a form.
  switch(value, path, ctx) {
    if (!isPlainObject(value)) fail(path, "expected props object");
    unknownProps(path, value, ["id", "label", "value", "hint", "disabled"]);
    requireProps(path, value, ["id", "label", "value"]);
    if (ctx.forms > 0) fail(path, "a switch acts at once and cannot be inside a form");
    checkId(path + ".id", value.id);
    rememberId(ctx, path + ".id", value.id);
    checkString(path + ".label", value.label);
    checkBool(path + ".value", value.value);
    if (value.hint !== undefined) checkString(path + ".hint", value.hint);
    if (value.disabled !== undefined) checkBool(path + ".disabled", value.disabled);
  },
  deviceCode(value, path) {
    if (!isPlainObject(value)) fail(path, "expected props object");
    unknownProps(path, value, ["url", "code", "expiresAt", "nextCheckAt", "every"]);
    requireProps(path, value, ["url", "code"]);
    checkHttpsUrl(path + ".url", value.url);
    checkString(path + ".code", value.code, { allowEmpty: false });
    for (const k of ["expiresAt", "nextCheckAt"]) {
      if (value[k] === undefined) continue;
      if (typeof value[k] !== "string" || Number.isNaN(Date.parse(value[k]))) fail(path + "." + k, "expected RFC 3339 time");
    }
    if (value.every !== undefined) {
      if (!Number.isInteger(value.every) || value.every < 1 || value.every > 600) fail(path + ".every", "expected 1..600 seconds");
    }
  },
  terminal(value, path) {
    if (!isPlainObject(value)) fail(path, "expected props object");
    unknownProps(path, value, ["channel"]);
    requireProps(path, value, ["channel"]);
    checkId(path + ".channel", value.channel);
  },
  log(value, path) {
    if (!isPlainObject(value)) fail(path, "expected props object");
    unknownProps(path, value, ["lines"]);
    requireProps(path, value, ["lines"]);
    if (!Array.isArray(value.lines)) fail(path + ".lines", "expected array");
    value.lines.forEach((line, i) => checkString(path + ".lines[" + i + "]", line));
  },
};

function validateNode(node, path, ctx) {
  ctx.nodes += 1;
  if (ctx.nodes > MAX_NODES) fail(path, "too many nodes");
  if (ctx.depth > MAX_DEPTH) fail(path, "tree too deep");
  if (!isPlainObject(node)) fail(path, "expected node object");
  const keys = Object.keys(node);
  if (keys.length !== 1) fail(path, "node must have exactly one key");
  const name = keys[0];
  if (!COMPONENT_SET.has(name)) fail(path, 'unknown component "' + name + '"');
  ctx.depth += 1;
  VALIDATORS[name](node[name], path + "." + name, ctx);
  ctx.depth -= 1;
}

export function validateTree(tree) {
  const ctx = {
    ids: new Map(),
    tables: new Map(),
    needs: [],
    nodes: 0,
    depth: 0,
  };
  try {
    validateNode(tree, "$", ctx);
    for (const n of ctx.needs) {
      if (!ctx.tables.has(n.tableId)) fail(n.path, "needs unknown table " + n.tableId);
      const sel = ctx.tables.get(n.tableId);
      if (sel === "none") fail(n.path, "needs a table with select single or many");
    }
    return { ok: true, nodes: ctx.nodes };
  } catch (err) {
    if (err instanceof TreeError) {
      return { ok: false, error: err.message, path: err.path, detail: err.detail };
    }
    throw err;
  }
}

export function assertTree(tree) {
  const result = validateTree(tree);
  if (!result.ok) throw new TreeError(result.path, result.detail);
  return result;
}

export function countNodes(tree) {
  const result = validateTree(tree);
  return result.ok ? result.nodes : 0;
}
