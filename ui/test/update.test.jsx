// A plugin's Update button and what the page says while an update runs.
import { beforeEach, describe, expect, it } from "vitest";
import { mount, text, tick, waitFor } from "./helpers.jsx";
import { createFakeBridge } from "./fake-bridge.js";
import { resetEngineClock } from "../src/format.js";

beforeEach(() => {
  document.body.innerHTML = "";
  location.hash = "";
  resetEngineClock();
});

const updates = (root) => [...root.querySelectorAll(".plugin-box button")].filter((b) => b.textContent.trim().startsWith("Update"));

// A bridge whose plugin.update waits until finish() is called.
function held(extra = {}) {
  const bridge = createFakeBridge();
  Object.assign(bridge.state, { newerRelease: true }, extra);
  const call = bridge.call.bind(bridge);
  const run = { count: 0 };
  bridge.call = (cmd, args) => {
    if (cmd !== "plugin.update") return call(cmd, args);
    run.count++;
    run.args = args;
    return new Promise((resolve, reject) => {
      run.finish = () => {
        bridge.state.newerRelease = false;
        resolve(call(cmd, args));
      };
      run.fail = (m) => reject(new Error(m));
    });
  };
  return { bridge, run };
}

const open = (bridge) => bridge.state.vaults.find((v) => v.state === "open" && (bridge.state.plugins[v.name] || []).length).name;

describe("plugin update", () => {
  it("has no Update button when the newest version is installed", async () => {
    const bridge = createFakeBridge();
    const { root } = await mount("#/DVault/" + open(bridge), bridge);
    await waitFor(() => root.querySelector(".plugin-head"));
    expect(root.querySelector(".plugin-head")).toBeTruthy();
    expect(updates(root)).toHaveLength(0);
  });

  it("shows each step, waits for the method only while it is asked, and runs once", async () => {
    const { bridge, run } = held();
    const vault = open(bridge);
    const { root } = await mount("#/DVault/" + vault, bridge);
    await waitFor(() => updates(root).length);
    const button = updates(root)[0];
    button.click();
    button.click();
    await tick();
    expect(run.count).toBe(1);
    expect(updates(root).every((b) => b.disabled)).toBe(true);
    const box = () => text(root.querySelector(".plugin-head + .install-progress") || {});
    expect(box()).toContain("Getting the new version");
    expect(root.querySelector(".install-progress progress")).toBeTruthy();
    expect(root.querySelector(".touch-wait")).toBeNull();

    const at = { vault, plugin: run.args.plugin };
    bridge.emit("install.progress", { vault: "", plugin: "", phase: "download", item: "az", done: 1 << 20, total: 4 << 20 });
    await tick();
    expect(box()).toContain("Downloading az");
    expect(root.querySelector(".touch-wait")).toBeNull();

    bridge.emit("install.progress", { ...at, phase: "approve" });
    await tick();
    expect(box()).toContain("Waiting for");
    expect(root.querySelector(".touch-wait")).toBeTruthy();

    bridge.emit("install.progress", { ...at, phase: "transfer" });
    await tick();
    expect(box()).toContain("Installing in the vault");
    expect(root.querySelector(".touch-wait")).toBeNull();

    bridge.emit("install.progress", { ...at, phase: "done" });
    run.finish();
    await waitFor(() => !root.querySelector(".install-progress"));
    expect(root.querySelector(".install-progress")).toBeNull();
  });

  it("offers Update again after a cancelled prompt", async () => {
    const { bridge, run } = held();
    const vault = open(bridge);
    const { root } = await mount("#/DVault/" + vault, bridge);
    await waitFor(() => updates(root).length);
    updates(root)[0].click();
    await tick();
    bridge.emit("install.progress", { vault, plugin: run.args.plugin, phase: "approve" });
    run.fail("not approved");
    await waitFor(() => !root.querySelector(".install-progress"));
    expect(root.querySelector(".touch-wait")).toBeNull();
    expect(updates(root)[0].disabled).toBe(false);
  });

  it("shows new hosts and tools before anything is asked, then applies that plan", async () => {
    const bridge = createFakeBridge();
    Object.assign(bridge.state, { newerRelease: true, updateAsks: { newHosts: ["a.example.com:443", "b.example.com:443"], newTools: ["jq"] } });
    const calls = [];
    const call = bridge.call.bind(bridge);
    bridge.call = (cmd, args) => {
      if (cmd === "plugin.update") calls.push({ ...args });
      return call(cmd, args);
    };
    const vault = open(bridge);
    const { root } = await mount("#/DVault/" + vault, bridge);
    await waitFor(() => updates(root).length);
    updates(root)[0].click();
    const dialog = () => document.querySelector(".dialog, [role=dialog]");
    await waitFor(() => dialog() && text(dialog()).includes("This update asks for"));
    expect(text(dialog())).toContain("New hosts: a.example.com:443, b.example.com:443");
    expect(text(dialog())).toContain("New tools: jq");

    // The first call named no plan and changed nothing.
    expect(calls).toHaveLength(1);
    expect(calls[0].planId).toBeUndefined();
    expect(bridge.state.updated || []).toHaveLength(0);

    // Saying yes sends the plan that was shown, once.
    const yes = [...dialog().querySelectorAll("button")].find((b) => b.textContent.trim().startsWith("Update"));
    yes.click();
    await waitFor(() => (bridge.state.updated || []).length === 1);
    expect(calls).toHaveLength(2);
    expect(calls[1].planId).toBe("plan-" + vault + "-" + calls[0].plugin);
    expect(calls[1].plugin).toBe(calls[0].plugin);
    await waitFor(() => !dialog());
    expect(dialog()).toBeNull();
  });

  it("changes nothing when the person closes what the update asks for", async () => {
    const bridge = createFakeBridge();
    Object.assign(bridge.state, { newerRelease: true, updateAsks: { newHosts: ["a.example.com:443"], newTools: [] } });
    const calls = [];
    const call = bridge.call.bind(bridge);
    bridge.call = (cmd, args) => {
      if (cmd === "plugin.update") calls.push({ ...args });
      return call(cmd, args);
    };
    const { root } = await mount("#/DVault/" + open(bridge), bridge);
    await waitFor(() => updates(root).length);
    updates(root)[0].click();
    const dialog = () => document.querySelector(".dialog, [role=dialog]");
    await waitFor(() => dialog() && text(dialog()).includes("This update asks for"));
    const no = [...dialog().querySelectorAll("button")].find((b) => /cancel|close|not now/i.test(b.textContent));
    no.click();
    await waitFor(() => !dialog());
    expect(calls).toHaveLength(1);
    expect(bridge.state.updated || []).toHaveLength(0);
    expect(updates(root)[0].disabled).toBe(false);
  });

  it("updates in one call when nothing new is asked for", async () => {
    const bridge = createFakeBridge();
    Object.assign(bridge.state, { newerRelease: true });
    const calls = [];
    const call = bridge.call.bind(bridge);
    bridge.call = (cmd, args) => {
      if (cmd === "plugin.update") calls.push({ ...args });
      return call(cmd, args);
    };
    const { root } = await mount("#/DVault/" + open(bridge), bridge);
    await waitFor(() => updates(root).length);
    updates(root)[0].click();
    await waitFor(() => (bridge.state.updated || []).length === 1);
    expect(calls).toHaveLength(1);
    expect(calls[0].planId).toBeUndefined();
    expect(document.body.textContent).not.toContain("This update asks for");
  });

  it("checks when asked: up to date, then a failure, then an update", async () => {
    const bridge = createFakeBridge();
    const { root } = await mount("#/DVault/" + open(bridge), bridge);
    const button = () => [...root.querySelectorAll(".plugin-head button")].find((b) => b.textContent.trim() === "Check for updates");
    const head = () => text(root.querySelector(".plugin-head"));
    await waitFor(button);
    expect(head()).not.toContain("Up to date");
    button().click();
    await waitFor(() => head().includes("Up to date"));
    expect(head()).toContain("Up to date");

    bridge.state.checkError = "GitHub is limiting requests from your network.";
    button().click();
    await waitFor(() => text(root.querySelector(".plugin-box")).includes("GitHub is limiting"));
    expect(text(root.querySelector(".plugin-box"))).toContain("GitHub is limiting");
    expect(head()).not.toContain("Up to date");

    bridge.state.checkError = "";
    bridge.state.newerRelease = true;
    button().click();
    await waitFor(() => updates(root).length);
    expect(updates(root)).toHaveLength(1);
    expect(button()).toBeUndefined();
    expect(text(root.querySelector(".plugin-box"))).not.toContain("GitHub is limiting");
  });
});
