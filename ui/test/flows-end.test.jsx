// Every add flow ends somewhere you can go on from: Finish (or Not now / Add a
// backup key) after success, a Try again in the failed row after a failure. A
// screen with only Back and Cancel is the bug this guards against.
import { describe, expect, it, beforeEach } from "vitest";
import { mount, text, waitFor } from "./helpers.jsx";
import { createFakeBridge } from "./fake-bridge.js";
import { resetEngineClock } from "../src/format.js";

beforeEach(() => {
  document.body.innerHTML = "";
  location.hash = "";
  resetEngineClock();
});

const button = (root, label) => [...root.querySelectorAll("button")].find((b) => b.textContent.includes(label));
const labels = (root) => [...root.querySelectorAll(".um-flow-actions button, .setup-actions button")].map((b) => b.textContent.trim());
const forward = (root) => labels(root).some((l) => ["Finish", "Not now", "Add a backup key", "Add another", "Done"].includes(l));

const unlockWith = (n) => ({
  ruleFormat: true, k: 1, moveOffered: false, otherMethods: false,
  slots: [["touchid", ...Array.from({ length: n }, (_, i) => (i ? "fido2-" + (i + 1) : "fido2"))]],
  methods: [{ id: "touchid", kind: "touchid", inRule: true, usable: true }, ...Array.from({ length: n }, (_, i) => ({ id: i ? "fido2-" + (i + 1) : "fido2", kind: "fido2", inRule: true, usable: true }))],
  enrollable: { fido2: "" },
});

function fresh(extra = {}) {
  const bridge = createFakeBridge();
  bridge.state.setup = false;
  bridge.state.vaults = [];
  Object.assign(bridge.state, extra);
  return bridge;
}

async function setupToKey(root) {
  await waitFor(() => !!button(root, "Get started"));
  button(root, "Get started").click();
  await waitFor(() => !!button(root, "Use security key"));
  button(root, "Use security key").click();
  await waitFor(() => !!button(root, "Start"));
}

describe("every flow ends with a way forward", () => {
  it("Unlock methods: the first key, and a backup", async () => {
    for (const n of [0, 1]) {
      document.body.innerHTML = "";
      const bridge = createFakeBridge({ unlock: unlockWith(n) });
      const { root } = await mount("#/DUnlock", bridge);
      await waitFor(() => !!(button(root, "Add") || button(root, "Add another key")));
      (n ? button(root, "Add another key") : [...root.querySelectorAll(".um-row button")].find((b) => b.textContent === "Add")).click();
      await waitFor(() => !!button(root, "Start"));
      button(root, "Start").click();
      await waitFor(() => forward(root));
      expect(labels(root)).not.toEqual(["Back", "Cancel"]);
    }
  });

  it("Setup: the first key, and the backup, then Finish moves on", async () => {
    const bridge = fresh({ touchID: "not-available", securityKey: "available" });
    const call = bridge.call.bind(bridge);
    bridge.call = (cmd, args) => (cmd === "unlock.add" ? Promise.resolve({ ok: true }) : call(cmd, args));
    const { root } = await mount("#/DVaults", bridge);
    await setupToKey(root);
    button(root, "Start").click();
    await waitFor(() => forward(root));
    expect(labels(root)).toContain("Add a backup key");
    button(root, "Add a backup key").click();
    await waitFor(() => !!button(root, "Start"));
    button(root, "Start").click();
    await waitFor(() => !!button(root, "Finish"));
    button(root, "Finish").click();
    await waitFor(() => text(root).includes("You're set up"));
  });

  it("a failure always leaves a Try again on a row, even when every step had shown done", async () => {
    const bridge = fresh({ touchID: "not-available", securityKey: "available" });
    const call = bridge.call.bind(bridge);
    bridge.call = (cmd, args) => {
      if (cmd === "setup.finish") {
        for (const step of ["pin", "register", "seal"]) bridge.emit("unlock.step", { step, state: "done" });
        return Promise.reject(new Error("something after the last step"));
      }
      return call(cmd, args);
    };
    const { root } = await mount("#/DVaults", bridge);
    await setupToKey(root);
    button(root, "Start").click();
    await waitFor(() => !!root.querySelector(".lg-row.failed"));
    expect(button(root.querySelector(".lg-row.failed"), "Try again")).toBeTruthy();
  });
});
