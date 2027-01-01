import { beforeEach, describe, expect, it } from "vitest";
import { mount, text, waitFor } from "./helpers.jsx";
import { createFakeBridge } from "./fake-bridge.js";
import { moved } from "../src/reorder.js";
import { usedElsewhere, usedNow } from "../src/screens.jsx";

beforeEach(() => {
  document.body.innerHTML = "";
  location.hash = "";
});

const rows = (root) => [...root.querySelectorAll(".vrow-name > span")].map((e) => e.textContent);
const button = (root, label) => root.querySelector(`button[aria-label="${label}"]`);
const line = "When several open vaults can serve a tool, the top one is used.";

describe("the order of the vaults", () => {
  it("moves a vault with the buttons and the arrow keys", async () => {
    const { root, bridge } = await mount("#/DVaults");
    const before = rows(root);
    expect(before.length).toBeGreaterThan(1);
    expect(text(root)).toContain(line);
    expect(button(root, "Move " + before[0] + " up").disabled).toBe(true);
    button(root, "Move " + before[1] + " up").click();
    await waitFor(() => rows(root)[0] === before[1]);
    expect(bridge.state.orders).toHaveLength(1);
    const grip = button(root, "Move " + before[1] + ": drag, or use the arrow keys");
    grip.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowUp", bubbles: true })); // the first stays
    grip.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowDown", bubbles: true }));
    await waitFor(() => rows(root)[0] === before[0]);
    expect(rows(root)).toEqual(before);
    expect(bridge.state.orders).toHaveLength(2);
    // The sidebar has the same order.
    const nav = text(root.querySelector("nav[aria-label='Vaults']"));
    expect(nav.indexOf(before[0])).toBeLessThan(nav.indexOf(before[1]));
  });

  it("puts the list back when the order is not saved", async () => {
    const { root, bridge } = await mount("#/DVaults");
    const before = rows(root);
    bridge.state.fail["vault.order"] = "the disk is full";
    button(root, "Move " + before[1] + " up").click();
    await waitFor(() => text(root).includes("the disk is full"));
    expect(rows(root)).toEqual(before);
  });

  it("has nothing to order with one vault", async () => {
    const bridge = createFakeBridge();
    bridge.state.vaults = bridge.state.vaults.slice(0, 1);
    const { root } = await mount("#/DVaults", bridge);
    expect(rows(root)).toHaveLength(1);
    expect(root.querySelector(".vgrip")).toBeFalsy();
    expect(text(root)).not.toContain(line);
  });

  it("says which vault a tool uses only where two could serve it", async () => {
    const uses = [
      { plugin: "azure-cli", tool: "az", vault: "prod", over: ["dev"] },
      { plugin: "github-cli", tool: "gh", vault: "prod" },
      { plugin: "git", tool: "git", vault: "prod", over: ["dev"], for: "github.com" },
      { plugin: "git", tool: "git", vault: "prod", over: ["dev"], for: "gitlab.com" },
    ];
    expect(usedNow(uses, "prod")).toBe("used now by az, git");
    expect(usedNow(uses, "dev")).toBe("");
    expect(usedElsewhere(uses, "dev", "azure-cli")).toEqual(["az on this Mac uses vault prod now: it is above this one in All vaults."]);
    expect(usedElsewhere(uses, "dev", "git")).toEqual(["git on this Mac uses vault prod now for github.com, gitlab.com: it is above this one in All vaults."]);
    expect(usedElsewhere(uses, "prod", "git")).toEqual([]);
    expect(usedElsewhere(uses, "dev", "github-cli")).toEqual([]);
    const bridge = createFakeBridge();
    bridge.state.uses = uses;
    const { root } = await mount("#/DVaults", bridge);
    await waitFor(() => text(root).includes("used now by az, git"));
    expect(text(root)).not.toContain("gitlab.com");
  });

  it("moves one name", () => {
    expect(moved(["a", "b", "c"], 2, 0)).toEqual(["c", "a", "b"]);
    expect(moved(["a", "b", "c"], 0, 9)).toEqual(["b", "c", "a"]);
  });
});
