import { describe, expect, it } from "vitest";
import { render } from "preact";
import { validateTree } from "../src/validate.js";
import { PluginScreen, keepSelections, keepTabs } from "../src/components/render.jsx";
import { KUBERNETES_VIEW } from "./fake-bridge.js";
import { setAuthName } from "../src/authname.js";

describe("component validator", () => {
  it("accepts a plugin tree", () => {
    expect(validateTree(KUBERNETES_VIEW).ok).toBe(true);
  });

  it("names the unlock method on an approval button; the plugin never does", () => {
    const tree = { stack: [{ button: { id: "a", label: "Add selected", approval: true } }, { button: { id: "b", label: "Refresh" } }] };
    expect(validateTree(tree).ok).toBe(true);
    expect(validateTree({ button: { id: "a", label: "Add", approval: "yes" } }).error).toMatch(/expected boolean/);
    const labels = () => {
      const root = document.createElement("div");
      render(<PluginScreen tree={tree} />, root);
      return [...root.querySelectorAll("button")].map((b) => b.textContent);
    };
    try {
      setAuthName("Mac password");
      expect(labels()).toEqual(["Add selected with Mac password", "Refresh"]);
      setAuthName("");
      expect(labels()).toEqual(["Add selected with authentication", "Refresh"]);
    } finally {
      setAuthName("");
    }
  });

  it("refuses unknown components and props", () => {
    expect(validateTree({ html: { value: "x" } }).ok).toBe(false);
    expect(validateTree({ text: { value: "x", onclick: "alert(1)" } }).error).toMatch(/unknown prop/);
  });

  it("keeps hostile strings as text", async () => {
    const tree = { text: { value: "<script>alert(1)</script><img src=x onerror=alert(1)>" } };
    expect(validateTree(tree).ok).toBe(true);
    const root = document.createElement("div");
    render(<PluginScreen tree={tree} />, root);
    expect(root.textContent).toContain("<script>alert(1)</script>");
    expect(root.querySelector("script")).toBeFalsy();
    expect(root.querySelector("img")).toBeFalsy();
  });

  it("shows a visible error box for a bad tree", () => {
    const root = document.createElement("div");
    render(<PluginScreen tree={{ nope: {} }} />, root);
    expect(root.querySelector("[role=alert]")).toBeTruthy();
    expect(root.textContent).toMatch(/unknown component/);
  });
});

describe("table select all", () => {
  it("selects every shown row, follows the search, and clears", async () => {
    const { render } = await import("preact");
    const { PluginScreen } = await import("../src/components/render.jsx");
    const events = [];
    const tree = {
      table: {
        id: "add-table",
        columns: [{ id: "cluster", label: "Cluster" }, { id: "where", label: "Where" }],
        rows: [
          { id: "a", cells: { cluster: "aks-prod", where: "Azure CLI · Sub A" } },
          { id: "b", cells: { cluster: "aks-stage", where: "Azure CLI · Sub B" } },
          { id: "c", cells: { cluster: "doks-1", where: "DigitalOcean" } },
        ],
        select: "many",
        searchable: true,
        sortable: false,
      },
    };
    const root = document.createElement("div");
    document.body.appendChild(root);
    render(<PluginScreen tree={tree} onEvent={(e) => events.push(e)} />, root);
    const box = () => root.querySelector("th.cv-check input");
    expect(root.querySelectorAll("td.cv-check input").length).toBe(3);
    expect(root.querySelector(".cv-select-all").textContent).toContain("3 rows");
    box().click();
    await new Promise((r) => setTimeout(r, 0));
    expect(events.at(-1)).toMatchObject({ kind: "select", id: "add-table", rows: ["a", "b", "c"] });
    box().click();
    await new Promise((r) => setTimeout(r, 0));
    expect(events.at(-1).rows).toEqual([]);
    const search = root.querySelector('input[type="search"]');
    search.value = "Sub A";
    search.dispatchEvent(new Event("input", { bubbles: true }));
    await new Promise((r) => setTimeout(r, 0));
    expect(root.querySelector(".cv-select-all").textContent).toContain("1 matching");
    expect(box().getAttribute("aria-label")).toBe("Select all matching");
    box().click();
    await new Promise((r) => setTimeout(r, 0));
    expect(events.at(-1).rows).toEqual(["a"]);
  });
});

describe("selections across views", () => {
  it("keeps picks in tables and rows that are still there", () => {
    const tree = {
      stack: [
        { table: { id: "add-table", rows: [{ id: "c0" }, { id: "c2" }] } },
        { table: { id: "other", rows: [{ id: "x" }] } },
      ],
    };
    const kept = keepSelections({ "add-table": ["c0", "c1"], gone: ["a"], other: ["y"] }, tree);
    expect(kept).toEqual({ "add-table": ["c0"] });
  });
});

describe("sub-tab across views", () => {
  it("keeps the chosen tab while it still exists", () => {
    const tree = { stack: [{ tabs: { id: "k8s", tabs: [{ id: "use", label: "Use", children: [] }, { id: "clusters", label: "Clusters", children: [] }] } }] };
    expect(keepTabs({ k8s: "clusters", gone: "x" }, tree)).toEqual({ k8s: "clusters" });
    expect(keepTabs({ k8s: "removed" }, tree)).toEqual({});
  });
});

describe("table selected", () => {
  const table = (selected, select = "single") => ({
    table: {
      id: "t",
      columns: [{ id: "a", label: "A" }],
      rows: [
        { id: "r1", cells: { a: "x" } },
        { id: "r2", cells: { a: "y" } },
      ],
      select,
      sortable: false,
      searchable: false,
      selected,
    },
  });

  it("accepts listed rows and refuses unknown or too many", () => {
    expect(validateTree(table(["r1"])).ok).toBe(true);
    expect(validateTree(table([])).ok).toBe(true);
    expect(validateTree(table(["nope"])).ok).toBe(false);
    expect(validateTree(table(["r1", "r2"])).ok).toBe(false);
  });

  // The plugin's selected wins over what the page kept: an empty list
  // clears it (Git closes a host's editor after Save host).
  it("lets the plugin set or clear the selection", () => {
    expect(keepSelections({ t: ["r1"] }, table([]))).toEqual({});
    expect(keepSelections({ t: ["r1"] }, table(["r2"]))).toEqual({ t: ["r2"] });
    const kept = table(undefined);
    delete kept.table.selected;
    expect(keepSelections({ t: ["r1"] }, kept)).toEqual({ t: ["r1"] });
  });
});

describe("form cancel", () => {
  // Cancel sits beside the submit button and sends a click, not the form.
  it("renders beside submit and sends its click", async () => {
    const events = [];
    const tree = {
      form: { id: "edit", submitLabel: "Save", cancel: { id: "edit-cancel" }, children: [{ field: { id: "x", kind: "text", label: "X" } }] },
    };
    expect(validateTree(tree).ok).toBe(true);
    const root = document.createElement("div");
    document.body.appendChild(root);
    render(<PluginScreen tree={tree} onEvent={(e) => events.push(e)} />, root);
    const buttons = root.querySelectorAll("form .cv-row button");
    expect([...buttons].map((b) => b.textContent)).toEqual(["Save", "Cancel"]);
    buttons[1].click();
    await new Promise((r) => setTimeout(r, 0));
    expect(events.at(-1)).toEqual({ kind: "click", id: "edit-cancel" });
    root.remove();
  });
});

describe("name field", () => {
  // macOS puts capitals in while typing; the box makes the name valid at once.
  it("keeps small letters, digits and dashes, and submits that", async () => {
    const events = [];
    const tree = { form: { id: "make", submitLabel: "Make key", children: [{ field: { id: "n", kind: "name", label: "Name" } }] } };
    expect(validateTree(tree).ok).toBe(true);
    const root = document.createElement("div");
    document.body.appendChild(root);
    render(<PluginScreen tree={tree} onEvent={(e) => events.push(e)} />, root);
    const box = root.querySelector("input");
    expect(box.getAttribute("autocorrect")).toBe("off");
    for (const [typed, want] of [["Dabomb", "dabomb"], ["My Prod_EU!", "my-prod-eu"]]) {
      box.value = typed;
      box.dispatchEvent(new Event("input", { bubbles: true }));
      await new Promise((r) => setTimeout(r, 0));
      expect(box.value).toBe(want);
      root.querySelector("form button").click();
      await new Promise((r) => setTimeout(r, 0));
      expect(events.at(-1)).toMatchObject({ kind: "submit", id: "make", values: { n: want } });
    }
    root.remove();
  });
});
