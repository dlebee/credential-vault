import { describe, expect, it } from "vitest";
import { render } from "preact";
import { act } from "preact/test-utils";
import { validateTree } from "../src/validate.js";
import { PluginScreen } from "../src/components/render.jsx";

const tree = {
  stack: [
    { switch: { id: "gh-on-mac", label: "gh on this Mac uses this vault", value: true, hint: "sign-in stays in the vault" } },
    { switch: { id: "k8s-azure", label: "Clusters from Azure CLI", value: false, disabled: true } },
  ],
};

describe("switch", () => {
  it("validates, and refuses bad shapes", () => {
    expect(validateTree(tree).ok).toBe(true);
    expect(validateTree({ switch: { id: "s", label: "On" } }).error).toMatch(/value/);
    expect(validateTree({ switch: { id: "s", label: "On", value: "yes" } }).error).toMatch(/expected boolean/);
    expect(validateTree({ form: { id: "f", children: [{ switch: { id: "s", label: "On", value: true } }] } }).error).toBe(
      "$.form.children[0].switch: a switch acts at once and cannot be inside a form",
    );
  });

  it("shows the plugin's state and sends toggle with the new state", () => {
    const root = document.createElement("div");
    document.body.appendChild(root);
    const events = [];
    act(() => render(<PluginScreen tree={tree} onEvent={(e) => events.push(e)} />, root));
    const [gh, k8s] = root.querySelectorAll('[role="switch"]');
    expect(gh.getAttribute("aria-checked")).toBe("true");
    expect(k8s.getAttribute("aria-checked")).toBe("false");
    expect(root.textContent).toContain("sign-in stays in the vault");
    act(() => gh.click());
    expect(events).toEqual([{ kind: "toggle", id: "gh-on-mac", on: false }]);
    act(() => k8s.click());
    expect(events).toHaveLength(1);
    root.remove();
  });
});
