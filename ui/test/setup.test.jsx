import { describe, expect, it, beforeEach } from "vitest";
import { mount, text, waitFor } from "./helpers.jsx";
import { createFakeBridge } from "./fake-bridge.js";
import { resetEngineClock } from "../src/format.js";

beforeEach(() => {
  document.body.innerHTML = "";
  location.hash = "";
  resetEngineClock();
});

function fresh(extra = {}) {
  const bridge = createFakeBridge();
  bridge.state.setup = false;
  bridge.state.vaults = [];
  Object.assign(bridge.state, extra);
  const calls = [];
  const inner = bridge.call.bind(bridge);
  bridge.call = (cmd, args) => {
    calls.push([cmd, args]);
    return inner(cmd, args);
  };
  return { bridge, calls };
}

const button = (root, label) => [...root.querySelectorAll("button")].find((b) => b.textContent.includes(label));

describe("first-run setup", () => {
  it("does the recovery code first, then asks for the main method", async () => {
    const { bridge, calls } = fresh();
    const { root } = await mount("#/DVaults", bridge);
    await waitFor(() => !!button(root, "Get started"));
    button(root, "Get started").click();
    await waitFor(() => text(root).includes("Choose how to unlock"));
    const cmds = calls.map((c) => c[0]);
    expect(cmds.indexOf("setup.recovery")).toBeGreaterThan(-1);
    expect(cmds).not.toContain("setup.finish");
    expect(cmds).not.toContain("setup.start");
    expect(text(root)).toContain("You can add more methods later");
    expect(text(root)).toContain("Your recovery code always works too");
    const items = [...root.querySelectorAll("[aria-label='Unlock methods'] [role='listitem']")];
    // Methods this build does not have (security key, passkey) are not shown.
    expect(items.map((i) => i.getAttribute("aria-label"))).toEqual(["Touch ID", "Mac password"]);
    // Only Touch ID can be chosen; the others say Coming soon. Every row
    // has the same kind of button; only Touch ID carries "Recommended".
    const acts = (i) => [...i.querySelectorAll("button")].filter((b) => !b.classList.contains("info-btn"));
    for (const i of items.slice(1)) {
      expect(i.getAttribute("aria-disabled")).toBe("true");
      expect(acts(i).map((b) => b.textContent)).toEqual(["Coming soon"]);
      expect(acts(i)[0].disabled).toBe(true);
    }
    expect(items[0].textContent).toContain("Your fingerprint on this Mac");
    expect(items[0].querySelector(".um-rec").textContent).toBe("Recommended");
    expect(acts(items[0])[0].className).toBe("btn p s");
    button(root, "Use Touch ID").click();
    await waitFor(() => text(root).includes("You're set up"));
    expect(calls.find((c) => c[0] === "setup.finish")[1]).toEqual({ method: "touchid" });
  });

  it("sets up with the Mac password on a Mac without Touch ID, warning that it opens every vault", async () => {
    const { bridge, calls } = fresh({ touchID: "not-available", macPassword: "available" });
    const { root } = await mount("#/DVaults", bridge);
    await waitFor(() => !!button(root, "Get started"));
    expect(button(root, "Get started").disabled).toBe(false);
    button(root, "Get started").click();
    await waitFor(() => text(root).includes("Choose how to unlock"));
    const items = [...root.querySelectorAll("[aria-label='Unlock methods'] [role='listitem']")];
    expect(items.map((i) => i.getAttribute("aria-label"))).toEqual(["Touch ID", "Mac password"]);
    expect(items[0].getAttribute("aria-disabled")).toBe("true");
    expect(items[1].getAttribute("aria-disabled")).toBeNull();
    expect(items[0].textContent).toContain("No Touch ID on this Mac");
    expect(items[0].querySelector(".um-rec")).toBeNull();
    expect(button(root, "Use Touch ID").disabled).toBe(true);
    expect(text(root)).not.toContain("Nothing is saved until a method is set up");
    // The warning shows before the choice is made, with Cancel.
    button(root, "Use Mac password").click();
    await waitFor(() => !!items[1].querySelector(".um-confirm"));
    expect(items[1].querySelector(".um-confirm").textContent).toContain("can then unlock every vault");
    expect(calls.map((c) => c[0])).not.toContain("setup.finish");
    button(items[1], "Use Mac password").click();
    await waitFor(() => text(root).includes("You're set up"));
    expect(calls.find((c) => c[0] === "setup.finish")[1]).toEqual({ method: "macpassword" });
  });

  it("sets up with a security key, and shows a passkey this build cannot use with its reason", async () => {
    const { bridge, calls } = fresh({ touchID: "not-available", securityKey: "available", passkey: "vaults: passkey: no relying party domain is configured in this build" });
    const { root } = await mount("#/DVaults", bridge);
    await waitFor(() => !!button(root, "Get started"));
    expect(button(root, "Get started").disabled).toBe(false);
    button(root, "Get started").click();
    await waitFor(() => text(root).includes("Choose how to unlock"));
    const item = (n) => [...root.querySelectorAll("[aria-label='Unlock methods'] [role='listitem']")].find((i) => i.getAttribute("aria-label") === n);
    expect(item("Security key").getAttribute("aria-disabled")).toBeNull();
    expect(item("Security key").textContent).toContain("confirm with it");
    expect(item("iPhone passkey").getAttribute("aria-disabled")).toBe("true");
    expect(item("iPhone passkey").textContent).not.toContain("vaults:");
    expect(button(item("iPhone passkey"), "Coming soon").disabled).toBe(true);
    item("iPhone passkey").querySelector("button.info-btn").dispatchEvent(new Event("focus"));
    await waitFor(() => item("iPhone passkey").textContent.includes("no relying party domain"));
    button(item("Security key"), "Use security key").click();
    // A key is a step view: the steps first (no approval step in setup), then Start.
    await waitFor(() => text(root).includes("Set up your first security key"));
    expect(root.querySelectorAll(".um-step").length).toBe(4);
    expect(root.querySelector(".um-step").textContent).toContain("Plug in your security key");
    expect(calls.find((c) => c[0] === "setup.finish")).toBeUndefined();
    button(root, "Start").click();
    // The first key is in: one backup is offered, then setup finishes.
    await waitFor(() => !!button(root, "Add a backup key"));
    expect(text(root)).toContain("With only one key, losing it means using another method");
    button(root, "Not now").click();
    await waitFor(() => text(root).includes("You're set up"));
    expect(calls.some((c) => c[0] === "setup.commit")).toBe(true);
    expect(calls.find((c) => c[0] === "setup.finish")[1]).toEqual({ method: "fido2", paced: true, deferred: true });
    expect(calls.some((c) => c[0] === "unlock.add")).toBe(false);
  });

  it("keeps the setup screen when the installation appears (a window regaining focus), so the backup offer is seen", async () => {
    const { bridge } = fresh({ touchID: "not-available", securityKey: "available" });
    const call = bridge.call.bind(bridge);
    bridge.call = (cmd, args) => (cmd === "setup.finish" ? call(cmd, args).then((r) => ((bridge.state.setup = true), r)) : call(cmd, args));
    const { root } = await mount("#/DVaults", bridge);
    await waitFor(() => !!button(root, "Get started"));
    button(root, "Get started").click();
    await waitFor(() => !!button(root, "Use security key"));
    button(root, "Use security key").click();
    await waitFor(() => !!button(root, "Start"));
    button(root, "Start").click();
    await waitFor(() => !!button(root, "Add a backup key"));
    // The installation exists now, and the window regains focus.
    window.dispatchEvent(new Event("focus"));
    await new Promise((r) => setTimeout(r, 150));
    expect(text(root)).toContain("Do you want to set up a backup security key now?");
    expect(button(root, "Not now")).toBeTruthy();
    button(root, "Not now").click();
    await waitFor(() => text(root).includes("You're set up"));
  });

  it("a cancelled touch keeps the step with a Try again, never restarts setup; Back goes to the method choice with the same code", async () => {
    for (const failAt of ["register", "seal"]) {
      document.body.innerHTML = "";
      const { bridge, calls } = fresh({ touchID: "not-available", securityKey: "available" });
      let first = true;
      let finishes = 0;
      const call = bridge.call.bind(bridge);
      bridge.call = (cmd, args) => {
        if (cmd === "setup.finish") finishes++;
        if (cmd === "setup.finish" && first) {
          first = false;
          if (failAt === "seal") bridge.emit("unlock.step", { step: "register", state: "done" });
          bridge.emit("unlock.step", { step: failAt, state: "failed", error: "sealer: touch was cancelled" });
          return Promise.reject(new Error("cancelled"));
        }
        return call(cmd, args);
      };
      const { root } = await mount("#/DVaults", bridge);
      await waitFor(() => !!button(root, "Get started"));
      button(root, "Get started").click();
      await waitFor(() => !!button(root, "Use security key"));
      button(root, "Use security key").click();
      await waitFor(() => !!button(root, "Start"));
      button(root, "Start").click();
      await waitFor(() => !!root.querySelector(".lg-row.failed"));
      expect(root.querySelector(".lg-row.failed").textContent).toContain("You cancelled it.");
      // Try again lives in the failed row only; the bottom bar keeps Back and Cancel.
      expect([...root.querySelectorAll("button")].filter((b) => b.textContent.includes("Try again")).length).toBe(1);
      expect(root.querySelector(".lg-row.failed .lg-end").textContent).toContain("Try again");
      // The window regains focus (the native prompt closed): still on the step.
      window.dispatchEvent(new Event("focus"));
      await new Promise((r) => setTimeout(r, 120));
      expect(text(root)).not.toContain("Keep your CLI logins sealed");
      expect(root.querySelector(".lg-row.failed")).toBeTruthy();
      // Try again retries it.
      button(root.querySelector(".lg-row.failed"), "Try again").click();
      await waitFor(() => !!button(root, "Finish") || !!button(root, "Not now"));
      expect(finishes).toBe(2);
      // Back goes to the method choice, never to the start; the code is not asked again.
      document.body.innerHTML = "";
      const again = fresh({ touchID: "not-available", securityKey: "available" });
      const m = await mount("#/DVaults", again.bridge);
      await waitFor(() => !!button(m.root, "Get started"));
      button(m.root, "Get started").click();
      await waitFor(() => !!button(m.root, "Use security key"));
      button(m.root, "Use security key").click();
      await waitFor(() => !!button(m.root, "Back"));
      button(m.root, "Back").click();
      await waitFor(() => text(m.root).includes("Choose how to unlock"));
      expect(text(m.root)).not.toContain("Keep your CLI logins sealed");
      expect(again.calls.filter((c) => c[0] === "setup.recovery").length).toBe(1);
    }
  }, 20000);

  it("has Start over on the wizard steps: it asks, then throws away what is held and begins again", async () => {
    const { bridge, calls } = fresh({ touchID: "not-available", securityKey: "available" });
    const { root } = await mount("#/DVaults", bridge);
    await waitFor(() => !!button(root, "Get started"));
    button(root, "Get started").click();
    await waitFor(() => text(root).includes("Choose how to unlock"));
    button(root, "Start over").click();
    await waitFor(() => text(root).includes("This erases what you've set up so far."));
    expect(calls.map((c) => c[0])).not.toContain("setup.abort");
    button(root, "Keep going").click();
    await waitFor(() => !text(root).includes("This erases"));
    button(root, "Start over").click();
    await waitFor(() => !!button(root, "Start over") && text(root).includes("This erases"));
    [...root.querySelectorAll("button")].filter((b) => b.textContent === "Start over").pop().click();
    await waitFor(() => !!button(root, "Get started"));
    expect(calls.map((c) => c[0])).toContain("setup.abort");
  });

  // Setup with setup.finish held open, as while the core waits for a key.
  // Exactly "Start": every wizard step also has "Start over".
  const startButton = (root) => [...root.querySelectorAll("button")].find((b) => b.textContent.trim() === "Start");
  async function waitingForKey() {
    const { bridge, calls } = fresh({ securityKey: "available" });
    const call = bridge.call.bind(bridge);
    const held = [];
    bridge.call = (cmd, args) => {
      if (cmd === "setup.finish") {
        calls.push([cmd, args]);
        return new Promise((resolve, reject) => held.push({ resolve: () => resolve(call(cmd, args)), reject }));
      }
      if (cmd === "unlock.cancel") {
        calls.push([cmd, args]);
        held.at(-1).reject(new Error("context canceled"));
        return Promise.resolve({ ok: true });
      }
      return call(cmd, args);
    };
    const { root } = await mount("#/DVaults", bridge);
    await waitFor(() => !!button(root, "Get started"));
    button(root, "Get started").click();
    await waitFor(() => !!button(root, "Use security key"));
    expect(button(root, "Use security key").disabled).toBe(false);
    button(root, "Use security key").click();
    await waitFor(() => !!startButton(root));
    const start = async () => {
      const n = held.length;
      startButton(root).click();
      await waitFor(() => held.length > n);
      bridge.emit("unlock.step", { step: "swap", state: "wait" });
      await waitFor(() => !!root.querySelector(".um-step.active"));
    };
    await start();
    return { bridge, calls, held, root, start };
  }

  it("waits for the first key to be plugged in, then goes on by itself", async () => {
    const { bridge, held, root } = await waitingForKey();
    expect(root.querySelector(".um-step.active").textContent).toContain("Plug in your security key");
    expect(root.querySelector(".um-step.active").textContent).toContain("Waiting for your key");
    bridge.emit("unlock.step", { step: "swap", state: "done" });
    bridge.emit("unlock.step", { step: "register", state: "active" });
    await waitFor(() => root.querySelector(".um-step.active").textContent.includes("register it"));
    expect(root.querySelector(".um-step").classList.contains("done")).toBe(true);
    held[0].resolve();
    await waitFor(() => !!button(root, "Add a backup key"));
  });

  it("Cancel and Back work while waiting for the key, and nothing is stored", async () => {
    const { bridge, calls, root, start } = await waitingForKey();
    button(root, "Cancel").click();
    await waitFor(() => !!startButton(root));
    expect(root.querySelector(".lg-row.failed")).toBeFalsy();
    await start();
    button(root, "Back").click();
    await waitFor(() => !!button(root, "Use security key"));
    expect(calls.filter((c) => c[0] === "unlock.cancel").length).toBe(2);
    expect(calls.some((c) => c[0] === "setup.commit")).toBe(false);
    expect(bridge.state.setup).toBe(false);
  });

  it("says plainly that a key without FIDO2 or hmac-secret isn't supported", async () => {
    const { bridge, held, root } = await waitingForKey();
    bridge.emit("unlock.step", { step: "swap", state: "done" });
    bridge.emit("unlock.step", { step: "register", state: "failed", error: "fido2: this key does not support hmac-secret" });
    held[0].reject(new Error("vaults: setup: fido2: this key does not support hmac-secret"));
    await waitFor(() => !!root.querySelector(".lg-row.failed"));
    expect(root.querySelector(".lg-row.failed").textContent).toContain("This security key isn't supported.");
  });

  it("offers one backup key in setup, as an add that meets the first key, and no more", async () => {
    const { bridge, calls } = fresh({ touchID: "not-available", securityKey: "available" });
    const call = bridge.call.bind(bridge);
    bridge.call = (cmd, args) => (cmd === "unlock.add" ? (calls.push([cmd, args]), Promise.resolve({})) : call(cmd, args));
    const { root } = await mount("#/DVaults", bridge);
    await waitFor(() => !!button(root, "Get started"));
    button(root, "Get started").click();
    await waitFor(() => !!button(root, "Use security key"));
    button(root, "Use security key").click();
    await waitFor(() => !!button(root, "Start"));
    button(root, "Start").click();
    await waitFor(() => !!button(root, "Add a backup key"));
    button(root, "Add a backup key").click();
    // The wizard's backup does not ask the first key again: no approve step.
    await waitFor(() => root.querySelectorAll(".um-step").length === 4);
    expect(text(root)).not.toContain("Confirm it's you");
    expect(text(root)).toContain("Plug in the new security key");
    expect(text(root)).toContain("Enter the PIN of your new backup key");
    expect(text(root)).toContain("Add a backup security key");
    expect(text(root)).toContain("Use a different key from your first one.");
    button(root, "Start").click();
    await waitFor(() => !!button(root, "Finish"));
    expect(button(root, "Add a backup key")).toBeFalsy();
    expect(calls.find((c) => c[0] === "unlock.add")[1]).toEqual({ kind: "fido2", label: "", paced: true, afterSetup: true });
    button(root, "Finish").click();
    await waitFor(() => text(root).includes("You're set up"));
  });

  it("offers both when both work, Touch ID first", async () => {
    const { bridge, calls } = fresh({ macPassword: "available" });
    const { root } = await mount("#/DVaults", bridge);
    await waitFor(() => !!button(root, "Get started"));
    button(root, "Get started").click();
    await waitFor(() => text(root).includes("Choose how to unlock"));
    expect(button(root, "Use Touch ID").disabled).toBe(false);
    expect(button(root, "Use Mac password").disabled).toBe(false);
    expect(button(root, "Use Touch ID").className).toContain(" p");
    button(root, "Use Touch ID").click();
    await waitFor(() => text(root).includes("You're set up"));
    expect(calls.find((c) => c[0] === "setup.finish")[1]).toEqual({ method: "touchid" });
  });

  it("negative control: no Touch ID and no login password still cannot start", async () => {
    const { bridge, calls } = fresh({ touchID: "not-available", macPassword: "not-available" });
    const { root } = await mount("#/DVaults", bridge);
    await waitFor(() => !!root.querySelector("[role='note']"));
    expect(root.querySelector("[role='note']").textContent).toContain("no login password");
    expect(button(root, "Get started").disabled).toBe(true);
    expect(calls.map((c) => c[0])).not.toContain("setup.recovery");
  });

  it("on a Mac with no usable method, says so and shows no code", async () => {
    const { bridge, calls } = fresh({ touchID: "not-available" });
    const { root } = await mount("#/DVaults", bridge);
    await waitFor(() => !!root.querySelector("[role='note']"));
    expect(root.querySelector("[role='note']").textContent).toContain("won't show a recovery code it couldn't use");
    expect(button(root, "Get started").disabled).toBe(true);
    expect(calls.map((c) => c[0])).not.toContain("setup.recovery");
    // Recovery of an earlier installation stays offered.
    expect(button(root, "Recover vaults").disabled).toBe(false);
  });

  it("keeps the code waiting when Touch ID goes away at the method step", async () => {
    const { bridge } = fresh();
    const { root } = await mount("#/DVaults", bridge);
    await waitFor(() => !!button(root, "Get started"));
    button(root, "Get started").click();
    await waitFor(() => text(root).includes("Choose how to unlock"));
    bridge.state.touchID = "not-available";
    button(root, "Use Touch ID").click();
    await waitFor(() => text(root).includes("Touch ID isn't available on this Mac"));
    expect(text(root)).toContain("Choose how to unlock");
    expect(text(root)).not.toContain("fingerprints changed");
    await waitFor(() => button(root, "Use Touch ID").disabled === true);
    expect(text(root)).toContain("Nothing is saved until a method is set up");
    expect(bridge.state.setup).toBe(false);
    bridge.state.touchID = "available";
    button(root, "Check again").click();
    await waitFor(() => button(root, "Use Touch ID").disabled === false);
    button(root, "Use Touch ID").click();
    await waitFor(() => text(root).includes("You're set up"));
  });

  it("resumes at the method step when a checked code is waiting", async () => {
    const { bridge } = fresh({ setupPending: true });
    const { root } = await mount("#/DVaults", bridge);
    await waitFor(() => text(root).includes("Choose how to unlock"));
  });

  it("shows the sensor state on the Unlock methods page, apart from the key", async () => {
    const bridge = createFakeBridge();
    bridge.state.unlock = { ...bridge.state.unlock, touchID: "not-available" };
    const { root } = await mount("#/DUnlock", bridge);
    // The row says it short; its (i) tells the sensor apart from the key.
    await waitFor(() => text(root).includes("Touch ID unavailable right now"));
    root.querySelector("button.info-btn[aria-label='About Touch ID']").dispatchEvent(new Event("focus"));
    await waitFor(() => text(root).includes("Its key is intact on this Mac"));
    expect(text(root)).toContain("Touch ID isn't available on this Mac right now");
    expect(text(root)).toContain("Its key is intact on this Mac");
  });
});
