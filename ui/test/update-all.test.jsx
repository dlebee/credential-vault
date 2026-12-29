// The "Update all" button: one list, one approval.
import { beforeEach, describe, expect, it } from "vitest";
import { mount, text, tick, waitFor } from "./helpers.jsx";
import { createFakeBridge } from "./fake-bridge.js";
import { resetEngineClock } from "../src/format.js";

beforeEach(() => {
  document.body.innerHTML = "";
  location.hash = "";
  resetEngineClock();
});

async function page(state) {
  const bridge = createFakeBridge();
  Object.assign(bridge.state, state);
  const vault = bridge.state.vaults.find((v) => v.state === "open" && (bridge.state.plugins[v.name] || []).length > 1).name;
  const calls = [];
  const call = bridge.call.bind(bridge);
  const hold = { on: false, go: () => {} };
  bridge.call = (cmd, args) => {
    if (cmd !== "plugin.updateAll") return call(cmd, args);
    calls.push({ ...args });
    if (!hold.on) return call(cmd, args);
    return new Promise((resolve) => (hold.go = () => resolve(call(cmd, args))));
  };
  const { root } = await mount("#/DVault/" + vault, bridge);
  const button = () => [...root.querySelectorAll(".plugin-tabs button")].find((b) => /^(Update all|Checking)/.test(b.textContent.trim()));
  await waitFor(button);
  return { bridge, vault, root, calls, hold, button };
}
const dialog = () => document.querySelector("[role=dialog]");
const press = (re) => [...dialog().querySelectorAll("button")].find((b) => re.test(b.textContent.trim())).click();

describe("update all", () => {
  it("shows every update and what it adds, then applies that list once", async () => {
    const { bridge, vault, root, calls, hold, button } = await page({ newer: ["git", "github-cli"], batchAsks: { git: { newHosts: ["a.example.com:443"] } } });
    button().click();
    button().click();
    await waitFor(dialog);
    expect(calls).toEqual([{ vault }]);
    expect(text(dialog())).toContain("Update 2 plugins?");
    expect(text(dialog())).toMatch(/Git\s*0\.1\.0 → 9\.9\.9/);
    expect(text(dialog())).toContain("New hosts: a.example.com:443");
    expect(text(dialog()).split("This update asks for").length).toBe(2);

    hold.on = true;
    press(/^Update/);
    await tick();
    expect(calls).toEqual([{ vault }, { vault, planId: "batch-1" }]);
    expect(dialog()).toBeNull();
    expect(button().disabled).toBe(true);
    expect(text(root)).toContain("Getting the new versions");
    bridge.emit("install.progress", { vault, plugin: "git", phase: "approve" });
    await tick();
    expect(root.querySelector(".touch-wait")).toBeTruthy();
    bridge.emit("install.progress", { vault, plugin: "github-cli", phase: "transfer" });
    await tick();
    expect(root.querySelector(".touch-wait")).toBeNull();
    hold.go();
    await waitFor(() => root.querySelector(".batch-note"));
    expect(text(root.querySelector(".batch-note"))).toMatch(/^Updated (Git, GitHub CLI|GitHub CLI, Git)$/);
    expect(root.querySelector(".install-progress")).toBeNull();
    expect(button().disabled).toBe(false);
  });

  it("changes nothing on Cancel", async () => {
    const { calls, button } = await page({ newer: ["git"] });
    button().click();
    await waitFor(dialog);
    expect(text(dialog())).toContain("Update 1 plugin?");
    press(/Cancel/);
    await waitFor(() => !dialog());
    expect(calls).toHaveLength(1);
  });

  it("says so when there is nothing newer", async () => {
    const { root, button } = await page({ newer: [] });
    button().click();
    await waitFor(() => root.querySelector(".batch-note"));
    expect(text(root.querySelector(".batch-note"))).toBe("All plugins are up to date");
    expect(dialog()).toBeNull();
  });

  it("names a plugin that could not be updated", async () => {
    const { root, button } = await page({ newer: ["git", "github-cli"], batchFails: { git: "disk full" } });
    button().click();
    await waitFor(dialog);
    press(/^Update/);
    await waitFor(() => text(root).includes("Not updated"));
    expect(text(root)).toContain("Updated GitHub CLI. Not updated: Git (disk full)");
  });

  it("says a reason that plugins share once", async () => {
    const { root, button } = await page({ newer: ["git", "github-cli"], batchFails: { git: "GitHub is limiting requests.", "github-cli": "GitHub is limiting requests." } });
    button().click();
    await waitFor(dialog);
    press(/^Update/);
    await waitFor(() => text(root).includes("Not updated"));
    expect(text(root)).toMatch(/Not updated: (Git, GitHub CLI|GitHub CLI, Git) \(GitHub is limiting requests\.\)/);
    expect(text(root).split("GitHub is limiting requests").length).toBe(2);
  });
});
