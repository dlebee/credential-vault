import { expect, it } from "vitest";
import { render } from "preact";
import { act } from "preact/test-utils";
import { PluginScreen } from "../src/components/render.jsx";

it("shows the row a plugin selected from the first view on", () => {
  const root = document.createElement("div");
  document.body.appendChild(root);
  const table = {
    id: "t",
    columns: [{ id: "a", label: "A" }],
    rows: [{ id: "one", cells: { a: "1" } }],
    select: "single",
    sortable: false,
    searchable: false,
    selected: ["one"],
  };
  act(() => render(<PluginScreen tree={{ table }} />, root));
  expect(root.querySelector('[data-row="one"]').getAttribute("aria-selected")).toBe("true");
  root.remove();
});
