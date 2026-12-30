import { useMemo, useRef, useState } from "preact/hooks";
import { assertTree } from "../validate.js";
import {
  Stack,
  Row,
  Section,
  Tabs,
  Divider,
  Text,
  Heading,
  Status,
  Badge,
  Code,
  CopyLine,
  List,
  Table,
  KeyValue,
  Progress,
  Form,
  Field,
  Select,
  Pick,
  FilePick,
  Button, Switch,
  DeviceCode,
  Terminal,
  Log,
} from "./components.jsx";

function walk(node, visit) {
  const name = Object.keys(node)[0];
  const value = node[name];
  visit(name, value, node);
  if (name === "stack" || name === "row") value.forEach((c) => walk(c, visit));
  else if (name === "section" || name === "form") value.children.forEach((c) => walk(c, visit));
  else if (name === "tabs") value.tabs.forEach((t) => t.children.forEach((c) => walk(c, visit)));
}

function seedValues(tree) {
  const values = {};
  walk(tree, (name, value) => {
    if (name === "field" || name === "select" || name === "pick") {
      if (value.value !== undefined) values[value.id] = value.value;
      else if (name === "select") values[value.id] = value.options[0].value;
      else if (name === "pick") {
        if (value.mode === "many") values[value.id] = [];
        else if (value.mode === "grouped") values[value.id] = value.groups[0].options[0]?.value || "";
        else values[value.id] = value.options[0]?.value || "";
      } else values[value.id] = value.kind === "number" ? "" : "";
    }
  });
  return values;
}

function collectFrom(tree, formId) {
  let formNode = null;
  walk(tree, (name, value) => {
    if (name === "form" && value.id === formId) formNode = value;
  });
  const values = {};
  if (!formNode) return values;
  const fake = { stack: formNode.children };
  walk(fake, (name, value) => {
    if (name === "field" || name === "select" || name === "pick") values[value.id] = true;
  });
  return values;
}

export function PluginScreen({ tree, onEvent, loginBox }) {
  const checked = useMemo(() => {
    try {
      assertTree(tree);
      return { ok: true };
    } catch (err) {
      return { ok: false, error: err.message };
    }
  }, [tree]);

  const [values, setValues] = useState(() => (checked.ok ? seedValues(tree) : {}));
  const [selections, setSelections] = useState(() => (checked.ok ? keepSelections({}, tree) : {}));
  const [tabState, setTabState] = useState({});
  const treeRef = useRef(tree);

  if (treeRef.current !== tree) {
    treeRef.current = tree;
    setValues(checked.ok ? seedValues(tree) : {});
    // A plugin answers each select with a new view: keep what is picked in
    // tables that are still there, for rows that are still there.
    setSelections((prev) => keepSelections(prev, tree));
    // Keep the sub-tab the user is on while the plugin redraws.
    setTabState((prev) => keepTabs(prev, tree));
  }

  if (!checked.ok) {
    return (
      <div class="cv-error" role="alert">
        {checked.error}
      </div>
    );
  }

  const host = {
    loginBox,
    values,
    selections,
    tabState,
    emit(event) {
      if (onEvent) onEvent(event);
    },
    setValue(id, v) {
      setValues((prev) => ({ ...prev, [id]: v }));
    },
    setSelection(id, rows) {
      setSelections((prev) => ({ ...prev, [id]: rows }));
    },
    setTab(id, tabId) {
      setTabState((prev) => ({ ...prev, [id]: tabId }));
    },
    collectForm(formId) {
      const ids = collectFrom(tree, formId);
      const out = {};
      for (const id of Object.keys(ids)) out[id] = values[id];
      return out;
    },
  };

  function renderChildren(children) {
    return children.map((child, i) => <Node key={i} node={child} host={host} renderChildren={renderChildren} />);
  }

  return (
    <div class="cv-plugin">
      <Node node={tree} host={host} renderChildren={renderChildren} />
    </div>
  );
}

function Node({ node, host, renderChildren }) {
  const name = Object.keys(node)[0];
  const value = node[name];
  switch (name) {
    case "stack":
      return <Stack>{renderChildren(value)}</Stack>;
    case "row":
      return <Row>{renderChildren(value)}</Row>;
    case "section":
      return <Section title={value.title}>{renderChildren(value.children)}</Section>;
    case "tabs":
      return <Tabs id={value.id} selected={value.selected} tabs={value.tabs} host={host} renderChildren={renderChildren} />;
    case "divider":
      return <Divider />;
    case "text":
      return <Text value={value.value} tone={value.tone} />;
    case "heading":
      return <Heading value={value.value} level={value.level} />;
    case "status":
      return <Status level={value.level} text={value.text} fixId={value.fixId} host={host} />;
    case "badge":
      return <Badge text={value.text} tone={value.tone} />;
    case "code":
      return <Code value={value.value} />;
    case "copyLine":
      return <CopyLine value={value.value} label={value.label} />;
    case "list":
      return <List items={value.items} empty={value.empty} />;
    case "table":
      return (
        <Table
          id={value.id}
          columns={value.columns}
          rows={value.rows}
          select={value.select}
          sortable={value.sortable}
          searchable={value.searchable}
          empty={value.empty}
          host={host}
        />
      );
    case "keyValue":
      return <KeyValue items={value.items} />;
    case "progress":
      return <Progress value={value.value} label={value.label} />;
    case "form":
      return (
        <Form id={value.id} submitLabel={value.submitLabel} cancel={value.cancel} host={host}>
          {renderChildren(value.children)}
        </Form>
      );
    case "field":
      return (
        <Field
          id={value.id}
          kind={value.kind}
          label={value.label}
          value={value.value}
          placeholder={value.placeholder}
          host={host}
        />
      );
    case "select":
      return <Select id={value.id} label={value.label} value={value.value} options={value.options} host={host} />;
    case "pick":
      return (
        <Pick
          id={value.id}
          mode={value.mode}
          options={value.options}
          groups={value.groups}
          value={value.value}
          label={value.label}
          host={host}
        />
      );
    case "filePick":
      return <FilePick id={value.id} label={value.label} accept={value.accept} host={host} />;
    case "button":
      return <Button id={value.id} label={value.label} needs={value.needs} approval={value.approval === true} host={host} />;
    case "switch":
      return <Switch id={value.id} label={value.label} on={value.value} hint={value.hint} disabled={value.disabled} host={host} />;
    case "deviceCode":
      return (
        <DeviceCode
          url={value.url}
          code={value.code}
          expiresAt={value.expiresAt}
          nextCheckAt={value.nextCheckAt}
          every={value.every}
          box={host.loginBox}
        />
      );
    case "terminal":
      return <Terminal channel={value.channel} />;
    case "log":
      return <Log lines={value.lines} />;
    default:
      return (
        <div class="cv-error" role="alert">
          unknown component
        </div>
      );
  }
}

// keepSelections carries selections into a new tree: only tables with the
// same id, and only row ids those tables still list.
export function keepSelections(prev, tree) {
  const rows = {};
  const forced = {};
  const walk = (n) => {
    if (Array.isArray(n)) {
      n.forEach(walk);
      return;
    }
    if (!n || typeof n !== "object") return;
    const t = n.table;
    if (t && typeof t === "object" && typeof t.id === "string" && Array.isArray(t.rows)) {
      rows[t.id] = new Set(t.rows.map((r) => r && r.id));
      // The plugin says which rows are selected: that wins over what the
      // page kept, so a plugin can clear a selection (after saving, say).
      if (Array.isArray(t.selected)) forced[t.id] = t.selected.filter((r) => rows[t.id].has(r));
    }
    Object.values(n).forEach(walk);
  };
  walk(tree);
  const next = {};
  for (const [id, picked] of Object.entries(prev || {})) {
    if (!rows[id] || !Array.isArray(picked)) continue;
    const kept = picked.filter((r) => rows[id].has(r));
    if (kept.length) next[id] = kept;
  }
  for (const [id, picked] of Object.entries(forced)) {
    if (picked.length) next[id] = picked;
    else delete next[id];
  }
  return next;
}

// keepTabs carries the chosen sub-tab into a new tree, for tabs components
// that are still there with that tab.
export function keepTabs(prev, tree) {
  const tabs = {};
  const walk = (n) => {
    if (Array.isArray(n)) {
      n.forEach(walk);
      return;
    }
    if (!n || typeof n !== "object") return;
    const t = n.tabs;
    if (t && typeof t === "object" && !Array.isArray(t) && typeof t.id === "string" && Array.isArray(t.tabs)) {
      tabs[t.id] = new Set(t.tabs.map((x) => x && x.id));
    }
    Object.values(n).forEach(walk);
  };
  walk(tree);
  const next = {};
  for (const [id, tab] of Object.entries(prev || {})) {
    if (tabs[id] && tabs[id].has(tab)) next[id] = tab;
  }
  return next;
}
