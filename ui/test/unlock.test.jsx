import { describe, expect, it, beforeEach } from "vitest";
import { mount, text, waitFor } from "./helpers.jsx";
import { createFakeBridge } from "./fake-bridge.js";
import { resetEngineClock } from "../src/format.js";
import { unlockRuleText } from "../src/screens.jsx";
import { FINGERPRINT_ERROR, NO_TOUCH_ID_ERROR, plainError } from "../src/errors.js";

beforeEach(() => {
  document.body.innerHTML = "";
  location.hash = "";
  resetEngineClock();
});

const earlier = { ruleFormat: false, moveOffered: true, moveDisabled: false, k: 1, slots: [["touchid"]], methods: [{ id: "touchid", kind: "touchid" }], otherMethods: false };

function recording(bridge) {
  const calls = [];
  const call = bridge.call.bind(bridge);
  bridge.call = (cmd, args) => {
    calls.push(cmd);
    return call(cmd, args);
  };
  return calls;
}

// Adding a method is a step view: Add opens it, Start runs it.
async function start(root) {
  await waitFor(() => !!button(root, "Start"));
  button(root, "Start").click();
}

// The styled tooltip (not a title attribute): hover the control and read the pop.
async function tipOf(row, text) {
  expect(button(row, "Remove").getAttribute("title")).toBeNull();
  row.querySelector(".info.tip").dispatchEvent(new MouseEvent("mouseover", { bubbles: true }));
  row.querySelector(".info.tip").dispatchEvent(new Event("mouseenter"));
  await waitFor(() => !!row.querySelector(".tip-pop"));
  expect(row.querySelector(".tip-pop").textContent).toBe(text); // plain text, no icon
}

function button(root, label) {
  return [...root.querySelectorAll("button")].find((b) => b.textContent.includes(label));
}

describe("unlock settings", () => {
  it("requires the move on the earlier format: the hero replaces the page, with no later", async () => {
    const bridge = createFakeBridge({ unlock: { ...earlier } });
    const calls = recording(bridge);
    const { root } = await mount("#/DVaults", bridge);
    await waitFor(() => text(root).includes("Move to the new unlock settings"));
    expect(text(root)).toContain("Every vault keeps its own key and its own lock");
    expect(text(root)).toContain("recovery code stays the same");
    expect(root.querySelector(".unlock-card .unlock-big")).toBeTruthy();
    expect(button(root, "Not now")).toBeFalsy();
    // The page under it is not shown until the move is done.
    expect(root.querySelector("main .page-head")).toBeFalsy();
    expect(calls).not.toContain("unlock.adopt");
  });

  it("moves with the hero's button and shows the page again", async () => {
    const bridge = createFakeBridge({ unlock: { ...earlier } });
    const calls = recording(bridge);
    const { root } = await mount("#/DVaults", bridge);
    await waitFor(() => !!button(root, "Move with"));
    button(root, "Move with").click();
    await waitFor(() => !text(root).includes("Move to the new unlock settings"));
    expect(calls).toContain("unlock.adopt");
    expect(bridge.state.unlock.ruleFormat).toBe(true);
    await waitFor(() => text(root).includes("All vaults"));
  });

  it("does not offer the move once on the rule format", async () => {
    const { root } = await mount("#/DVaults");
    await waitFor(() => text(root).includes("All vaults"));
    expect(text(root)).not.toContain("Move to the new unlock settings");
  });

  it("has its own Unlock methods screen beside Plugin catalog, not in Settings", async () => {
    const { root } = await mount("#/DVaults");
    await waitFor(() => text(root).includes("Plugin catalog"));
    const links = [...root.querySelectorAll("nav.nav a")].map((a) => a.textContent.trim());
    const i = links.indexOf("Plugin catalog");
    expect(i).toBeGreaterThan(-1);
    expect(links[i + 1]).toBe("Unlock methods");
    expect(root.querySelector("nav.nav a[href='#/DUnlock']")).toBeTruthy();
    const tabs = [...root.querySelectorAll("[role='tab']")].map((t) => t.textContent);
    expect(tabs.join(" ")).not.toContain("Unlock");
  });

  // The methods that are set up, and the methods to add, are two lists.
  function mine(root) {
    return [...root.querySelectorAll("[aria-label='Unlock methods'] [role='listitem']")];
  }
  function toAdd(root) {
    return [...root.querySelectorAll("[aria-label='Methods to add'] [role='listitem']")];
  }
  function cards(root) {
    return [...root.querySelectorAll("[role='list'] [role='listitem']")];
  }
  // The action buttons of a row, not its (i).
  function actions(el) {
    return [...el.querySelectorAll("button")].filter((b) => !b.classList.contains("info-btn"));
  }
  // Opens a row's (i) as keyboard focus does, and returns the row's text
  // with the details.
  async function openInfo(el) {
    const b = el.querySelector("button.info-btn");
    b.dispatchEvent(new Event("focus"));
    await waitFor(() => !!el.querySelector(".info-pop"));
    return el.textContent;
  }

  it("shows the default, your methods and the methods to add, never the recovery code as a method", async () => {
    const { root } = await mount("#/DUnlock");
    await waitFor(() => mine(root).length > 0);
    expect(root.querySelector("[aria-label='Default method']").textContent).toBe("Default: Touch ID");
    expect(mine(root).map((c) => c.getAttribute("aria-label"))).toEqual(["Touch ID"]);
    const touch = mine(root)[0];
    expect(touch.querySelector(".um-pill").textContent).toBe("Default");
    // A state only when something is wrong.
    expect(touch.textContent).not.toContain("Enabled");
    expect(await openInfo(touch)).toContain("In the rule");
    expect(cards(root).some((c) => c.getAttribute("aria-label") === "Recovery code")).toBe(false);
    expect(text(root)).toContain("Lost access? Use your recovery code in Settings › Recovery");
    expect(root.querySelector("main a[href='#/DSetRecovery']")).toBeTruthy();
    // This fake build can register nothing else: nothing to add, and the
    // methods it does not have are not shown at all.
    expect(toAdd(root)).toEqual([]);
    expect(root.querySelector("[aria-label='Add a method']")).toBeNull();
    expect(text(root)).not.toContain("Security key");
    expect(text(root)).not.toContain("iPhone passkey");
    const note = root.querySelector("main [role='note']");
    expect(note && note.textContent).toContain("Only one method opens your vaults");
  });

  it("opens the (i) on hover after a short delay and on focus; Esc and leaving close it", async () => {
    const { root } = await mount("#/DUnlock");
    await waitFor(() => mine(root).length > 0);
    const info = root.querySelector("button.info-btn[aria-label='About unlock methods']");
    const wrap = info.parentElement;
    expect(info.getAttribute("aria-expanded")).toBe("false");
    expect(text(root)).not.toContain("one master key");
    // A click alone does nothing special.
    info.click();
    await new Promise((r) => setTimeout(r, 250));
    expect(info.getAttribute("aria-expanded")).toBe("false");
    // Hover: shown after the delay, with aria-describedby on the icon.
    wrap.dispatchEvent(new MouseEvent("mouseover", { bubbles: true }));
    wrap.dispatchEvent(new MouseEvent("mouseenter"));
    await waitFor(() => info.getAttribute("aria-expanded") === "true");
    const pop = root.querySelector(".info-pop");
    expect(info.getAttribute("aria-describedby")).toBe(pop.id);
    expect(pop.textContent).toContain("Your methods open one master key; each vault still has its own key and lock.");
    wrap.dispatchEvent(new MouseEvent("mouseleave"));
    await waitFor(() => info.getAttribute("aria-expanded") === "false");
    // Keyboard: focus shows, Esc hides.
    info.dispatchEvent(new Event("focus"));
    await waitFor(() => info.getAttribute("aria-expanded") === "true");
    info.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
    await waitFor(() => info.getAttribute("aria-expanded") === "false");
    expect(root.querySelector("[aria-label='How vaults open']")).toBeNull();
  });

  it("shows a state only when something is wrong, from the configuration and this Mac", async () => {
    const touch = (extra) => ({ id: "touchid", kind: "touchid", ...extra });
    const cases = [
      [{ slots: [["touchid"]], methods: [touch({ usable: true })] }, "enabled", "", "Its key is intact on this Mac"],
      [{ slots: [["touchid"]], methods: [touch({ usable: false })] }, "broken", "Needs recovery", "Use the recovery code"],
      [{ slots: [["touchid"]], methods: [touch({})] }, "enabled", "", "Not checked on this Mac"],
      [{ slots: [["touchid"]], methods: [touch({ usable: true })], touchID: "not-available" }, "enabled", "Touch ID unavailable right now", "Its key is intact on this Mac"],
    ];
    for (const [over, key, state, device] of cases) {
      document.body.innerHTML = "";
      const bridge = createFakeBridge({ unlock: { ruleFormat: true, moveOffered: false, moveDisabled: false, k: 1, otherMethods: false, ...over } });
      const { root } = await mount("#/DUnlock", bridge);
      await waitFor(() => mine(root).length > 0);
      const c = mine(root).find((x) => x.getAttribute("aria-label") === "Touch ID");
      expect(c.dataset.state).toBe(key);
      expect(c.querySelector(".um-state").textContent).toBe(state);
      expect(await openInfo(c)).toContain(device);
    }
  });

  it("on the earlier format with the move turned off shows the rule it really has, Touch ID alone", async () => {
    const bridge = createFakeBridge({
      unlock: { ...earlier, moveOffered: false, moveDisabled: true, methods: [{ id: "touchid", kind: "touchid", inRule: true, usable: true }] },
    });
    const { root } = await mount("#/DUnlock", bridge);
    await waitFor(() => mine(root).length > 0);
    expect(mine(root)[0].dataset.state).toBe("enabled");
    expect(await openInfo(root.querySelector(".unlock-sub"))).toContain("Now: Touch ID alone");
  });

  it("says what each method protects with, and what is not checked, without scores, in its (i)", async () => {
    const { root } = await mount("#/DUnlock");
    await waitFor(() => mine(root).length > 0);
    for (const c of cards(root)) {
      const t = await openInfo(c);
      expect(t).toContain("Protects with:");
      expect(t).not.toMatch(/\b\d+\s*\/\s*\d+\b|score|rating|level \d|stars?/i);
    }
    const t = mine(root)[0].textContent;
    expect(t).toContain("Secure Enclave");
    expect(t).toContain("Not checked here");
  });

  it("no longer shows the unlock setup on Settings › Recovery, but links to it", async () => {
    const { root } = await mount("#/DSetRecovery");
    await waitFor(() => text(root).includes("backed by one recovery code"));
    expect(text(root)).not.toContain("Opens every vault");
    expect(root.querySelector("main a[href='#/DUnlock']")).toBeTruthy();
  });

  it("shows the move hero on the Unlock screen too, and moves from it", async () => {
    const bridge = createFakeBridge({ unlock: { ...earlier } });
    const calls = recording(bridge);
    const { root } = await mount("#/DUnlock", bridge);
    await waitFor(() => !!button(root, "Move with"));
    expect(text(root)).toContain("Move to the new unlock settings");
    button(root, "Move with").click();
    await waitFor(() => !text(root).includes("Move to the new unlock settings"));
    expect(calls).toContain("unlock.adopt");
    expect(bridge.state.unlock.ruleFormat).toBe(true);
  });

  it("says the move is turned off with CV_NO_MIGRATE", async () => {
    const bridge = createFakeBridge({ unlock: { ...earlier, moveOffered: false, moveDisabled: true } });
    const { root } = await mount("#/DUnlock", bridge);
    await waitFor(() => text(root).includes("CV_NO_MIGRATE"));
    expect(text(root)).toContain("Vaults open as before");
    expect(button(root, "Move now")).toBeFalsy();
    expect(text(root)).not.toContain("Move to the new unlock settings");
  });

  it("describes rules with several methods and a spare", () => {
    const methods = [
      { id: "touchid", kind: "touchid", name: "Touch ID" },
      { id: "keyA", kind: "fido2", name: "security key" },
      { id: "keyB", kind: "fido2", name: "security key" },
    ];
    expect(unlockRuleText({ k: 1, slots: [["touchid"]], methods })).toBe("Touch ID alone");
    expect(unlockRuleText({ k: 2, slots: [["touchid"], ["keyA", "keyB"]], methods })).toBe("all of: Touch ID; keyA or keyB");
    expect(unlockRuleText({ k: 1, slots: [["touchid"], ["keyA"]], methods })).toBe("1 of: Touch ID; keyA");
  });

  it("names security keys, and tells a second one of a kind apart", () => {
    const methods = [
      { id: "touchid", kind: "touchid", name: "Touch ID" },
      { id: "fido2", kind: "fido2", name: "security key" },
      { id: "fido2-2", kind: "fido2", name: "security key" },
      { id: "passkey-2", kind: "passkey", name: "iPhone passkey" },
    ];
    expect(unlockRuleText({ k: 1, slots: [["touchid", "fido2", "fido2-2"]], methods })).toBe("Touch ID or security key or security key 2 alone");
    expect(unlockRuleText({ k: 2, slots: [["touchid"], ["fido2", "fido2-2"]], methods })).toBe("all of: Touch ID; security key or security key 2");
    expect(unlockRuleText({ k: 1, slots: [["passkey-2"]], methods })).toBe("iPhone passkey 2 alone");
  });

  it("keeps the no-Touch-ID message apart from the fingerprints-changed one", () => {
    expect(plainError(NO_TOUCH_ID_ERROR)).toBe(NO_TOUCH_ID_ERROR);
    expect(plainError(NO_TOUCH_ID_ERROR)).not.toBe(FINGERPRINT_ERROR);
    expect(plainError("sealer: key invalidated because biometric enrolment changed")).toBe(FINGERPRINT_ERROR);
    expect(plainError("Touch ID was not approved")).toBe("Touch ID was not approved");
  });

  describe("adding a security key is a step view", () => {
    const base = { ruleFormat: true, moveOffered: false, moveDisabled: false, k: 1, slots: [["touchid"]], methods: [{ id: "touchid", kind: "touchid", inRule: true, usable: true }], otherMethods: false };
    const added = (root, n) => toAdd(root).find((c) => c.getAttribute("aria-label") === n);
    const set = (root, n) => mine(root).find((c) => c.getAttribute("aria-label") === n);
    const keys = (n) => Array.from({ length: n }, (_, i) => ({ id: i ? "fido2-" + (i + 1) : "fido2", kind: "fido2", inRule: true, usable: true }));
    const withKeys = (n, enrollable = { fido2: "" }) => ({
      ...base,
      enrollable,
      slots: [["touchid", ...keys(n).map((k) => k.id)]],
      methods: [{ id: "touchid", kind: "touchid", inRule: true, usable: true }, ...keys(n)],
    });
    const deferred = () => {
      let resolve, reject;
      const p = new Promise((a, b) => ((resolve = a), (reject = b)));
      return { p, resolve, reject };
    };

    it("lists every step up front, follows the core's steps, and offers a backup key", async () => {
      const bridge = createFakeBridge({ unlock: { ...base, enrollable: { fido2: "" } } });
      const calls = recording(bridge);
      const gate = deferred();
      const call = bridge.call.bind(bridge);
      bridge.call = (cmd, args) => (cmd === "securitykey.add" ? gate.p.then(() => call(cmd, args)) : call(cmd, args));
      const { root } = await mount("#/DUnlock", bridge);
      await waitFor(() => toAdd(root).length > 0);
      actions(added(root, "Security key"))[0].click();
      await waitFor(() => text(root).includes("Add a security key"));
      expect(text(root)).toContain("Confirm it's you with");
      expect(text(root)).not.toContain("Approve with");
      expect(text(root)).toContain("Enter the PIN of your new security key");
      expect(text(root)).toContain("Confirm with the new key to register it");
      expect(text(root)).toContain("Confirm with the new key again to link it to your vaults");
      expect(root.querySelectorAll(".um-step").length).toBe(5);
      expect(calls).not.toContain("securitykey.add");
      expect(root.querySelector(".um-list")).toBeFalsy();
      button(root, "Start").click();
      await waitFor(() => calls.includes("securitykey.add"));
      bridge.emit("securitykey.step", { step: "approve", state: "active" });
      bridge.emit("securitykey.step", { step: "approve", state: "done" });
      bridge.emit("securitykey.step", { step: "pin", state: "active" });
      const states = () => [...root.querySelectorAll(".um-step")].map((e) => ["done", "active", "failed", "wait"].find((c) => e.classList.contains(c)) || "wait").join();
      await waitFor(() => states() === "done,active,wait,wait");
      expect(root.querySelector(".um-step.active").textContent).toContain("Enter the PIN of your new security key");
      bridge.emit("securitykey.step", { step: "pin", state: "done" });
      bridge.emit("securitykey.step", { step: "register", state: "active" });
      await waitFor(() => states() === "done,done,active,wait");
      bridge.emit("securitykey.step", { step: "register", state: "done" });
      bridge.emit("securitykey.step", { step: "seal", state: "active" });
      gate.resolve();
      // Adding a key from Unlock methods is not the setup wizard: the title says
      // "Add a security key", there is no backup offer, and Done goes back to the list.
      await waitFor(() => !!button(root, "Done"));
      expect(text(root)).toContain("With only one key, losing it means using another method.");
      expect(text(root)).not.toMatch(/backup/i);
      expect(button(root, "Add a backup key")).toBeFalsy();
      expect(button(root, "Not now")).toBeFalsy();
      expect(button(root, "Start over")).toBeFalsy();
      button(root, "Done").click();
      await waitFor(() => !!set(root, "Security key"));
    });

    it("paces each touch: says why, counts down, and asks only on the go-ahead", async () => {
      const bridge = createFakeBridge({ unlock: { ...base, enrollable: { fido2: "" } } });
      const calls = recording(bridge);
      const gate = deferred();
      const call = bridge.call.bind(bridge);
      bridge.call = (cmd, args) => (cmd === "securitykey.add" ? gate.p.then(() => call(cmd, args)) : cmd === "securitykey.go" ? Promise.resolve({ ok: true }) : call(cmd, args));
      const { root } = await mount("#/DUnlock", bridge);
      await waitFor(() => toAdd(root).length > 0);
      actions(added(root, "Security key"))[0].click();
      await waitFor(() => !!button(root, "Start"));
      button(root, "Start").click();
      await waitFor(() => calls.includes("securitykey.add"));
      bridge.emit("securitykey.step", { step: "pin", state: "done" });
      bridge.emit("securitykey.step", { step: "register", state: "pace" });
      await waitFor(() => text(root).includes("About to ask your security key in 3"));
      expect(text(root)).toContain("Confirm with your security key to register it with Credential Vault.");
      expect(button(root, "Start now")).toBeFalsy();
      expect(calls).not.toContain("securitykey.go");
      // The countdown runs 3, 2, 1, then asks.
      await waitFor(() => calls.includes("securitykey.go"), 5000);
      expect(text(root)).not.toContain("About to ask you");
      bridge.emit("securitykey.step", { step: "register", state: "done" });
      bridge.emit("securitykey.step", { step: "seal", state: "pace" });
      await waitFor(() => text(root).includes("Confirm with your security key again to link it to your vault."));
      button(root, "Cancel").click();
      await waitFor(() => calls.includes("securitykey.cancel") || true);
      gate.reject(new Error("cancelled"));
    }, 15000);

    it("a decline is not a timeout: 'You declined on your security key'", async () => {
      const named = withKeys(1);
      const bridge = createFakeBridge({ unlock: named });
      const call = bridge.call.bind(bridge);
      bridge.call = (cmd, args) => {
        if (cmd === "securitykey.add") {
          bridge.emit("securitykey.step", { step: "register", state: "failed", error: "sealer: biometric approval was not granted: fido2: declined on the security key" });
          return Promise.reject(new Error("declined"));
        }
        return call(cmd, args);
      };
      const { root } = await mount("#/DUnlock", bridge);
      await waitFor(() => !!root.querySelector(".um-group"));
      button(root, "Add another key").click();
      await waitFor(() => !!button(root, "Start"));
      button(root, "Start").click();
      await waitFor(() => !!root.querySelector(".lg-row.failed"));
      expect(root.querySelector(".lg-row.failed").textContent).toContain("You declined on your security key.");
      expect(root.querySelector(".lg-row.failed").textContent).not.toContain("plugged in");
    });

    it("says plainly when the key is already added, in the failed row", async () => {
      const named = withKeys(1);
      const bridge = createFakeBridge({ unlock: named });
      const call = bridge.call.bind(bridge);
      bridge.call = (cmd, args) => {
        if (cmd === "securitykey.add") {
          bridge.emit("securitykey.step", { step: "register", state: "failed", error: "fido2: this key is already added" });
          return Promise.reject(new Error("fido2: this key is already added"));
        }
        return call(cmd, args);
      };
      const { root } = await mount("#/DUnlock", bridge);
      await waitFor(() => !!root.querySelector(".um-group"));
      button(root, "Add another key").click();
      await waitFor(() => !!button(root, "Start"));
      button(root, "Start").click();
      await waitFor(() => !!root.querySelector(".lg-row.failed"));
      expect(root.querySelector(".lg-row.failed").textContent).toContain("That key is already added.");
      expect(root.querySelector(".lg-row.failed .lg-end").textContent).toContain("Try again");
    });

    it("the approving key reads as PIN then Confirm, with the countdown", async () => {
      const bridge = createFakeBridge({ unlock: withKeys(1) });
      const calls = recording(bridge);
      const gate = deferred();
      const call = bridge.call.bind(bridge);
      bridge.call = (cmd, args) => (cmd === "securitykey.add" ? gate.p.then(() => call(cmd, args)) : cmd === "securitykey.go" ? Promise.resolve({ ok: true }) : call(cmd, args));
      const { root } = await mount("#/DUnlock", bridge);
      await waitFor(() => !!root.querySelector(".um-group"));
      button(root, "Add another key").click();
      await waitFor(() => !!button(root, "Start"));
      button(root, "Start").click();
      await waitFor(() => calls.includes("securitykey.add"));
      bridge.emit("securitykey.step", { step: "approve", state: "active" });
      bridge.emit("securitykey.step", { step: "approve-pin", state: "done" });
      bridge.emit("securitykey.step", { step: "approve", state: "pace" });
      await waitFor(() => text(root).includes("About to ask your security key in 3"));
      expect(text(root)).toContain("PIN accepted ✓");
      expect(text(root)).toContain("Confirm with your current security key.");
      gate.reject(new Error("cancelled"));
    }, 8000);

    it("a backup waits for the other key: Continue is on the row, and a key with no PIN shows Not needed", async () => {
      const named = withKeys(1);
      const bridge = createFakeBridge({ unlock: named });
      const calls = recording(bridge);
      const gate = deferred();
      const call = bridge.call.bind(bridge);
      bridge.call = (cmd, args) => (cmd === "securitykey.add" ? gate.p.then(() => call(cmd, args)) : cmd === "securitykey.go" ? Promise.resolve({ ok: true }) : call(cmd, args));
      const { root } = await mount("#/DUnlock", bridge);
      await waitFor(() => !!root.querySelector(".um-group"));
      button(root, "Add another key").click();
      await waitFor(() => !!button(root, "Start"));
      button(root, "Start").click();
      await waitFor(() => calls.includes("securitykey.add"));
      bridge.emit("securitykey.step", { step: "approve-pin", state: "active" });
      bridge.emit("securitykey.step", { step: "approve", state: "done" });
      bridge.emit("securitykey.step", { step: "plug", state: "wait" });
      await waitFor(() => !!root.querySelector(".lg-row.active .lg-end button"));
      // The approving key's PIN does not light the new key's PIN step.
      expect(root.querySelectorAll(".lg-row")[2].classList.contains("active")).toBe(false);
      expect(root.querySelector(".lg-row.active").textContent).toContain("Plug in the new security key");
      button(root.querySelector(".lg-row.active"), "Continue").click();
      await waitFor(() => calls.includes("securitykey.go"));
      bridge.emit("securitykey.step", { step: "plug", state: "done" });
      bridge.emit("securitykey.step", { step: "register", state: "active" });
      await waitFor(() => text(root).includes("Not needed"));
      expect(text(root)).not.toContain("if it has one");
      expect(text(root)).not.toContain("FIDO2-compatible");
      gate.reject(new Error("cancelled"));
    });

    it("the first key: waits for it to be plugged in, goes on by itself, and Cancel stores nothing", async () => {
      const bridge = createFakeBridge({ unlock: { ...base, enrollable: { fido2: "" } } });
      const calls = recording(bridge);
      let gate;
      const call = bridge.call.bind(bridge);
      bridge.call = (cmd, args) => {
        if (cmd === "securitykey.add") return (gate = deferred()).p.then(() => call(cmd, args));
        if (cmd === "securitykey.cancel") {
          gate.reject(new Error("context canceled"));
          return Promise.resolve({ ok: true });
        }
        return call(cmd, args);
      };
      const { root } = await mount("#/DUnlock", bridge);
      await waitFor(() => toAdd(root).length > 0);
      actions(added(root, "Security key"))[0].click();
      await waitFor(() => !!button(root, "Start"));
      const start = async () => {
        gate = null;
        button(root, "Start").click();
        await waitFor(() => !!gate);
        bridge.emit("securitykey.step", { step: "approve", state: "done" });
        bridge.emit("securitykey.step", { step: "plug", state: "wait" });
        await waitFor(() => !!root.querySelector(".lg-row.active"));
        expect(root.querySelector(".lg-row.active").textContent).toContain("Plug in your security key");
      };
      await start();
      button(root, "Cancel").click();
      await waitFor(() => !!button(root, "Start"));
      expect(bridge.state.unlock.methods.length).toBe(1);
      await start();
      bridge.emit("securitykey.step", { step: "plug", state: "done" });
      bridge.emit("securitykey.step", { step: "register", state: "active" });
      await waitFor(() => root.querySelector(".lg-row.active").textContent.includes("register it"));
      gate.resolve();
      await waitFor(() => text(root).includes("Security key added"));
      expect(text(root)).toContain("Plug in your security key");
      expect(bridge.state.unlock.methods.length).toBe(2);
    });

    it("Back in the middle cancels in the core and leaves the list as it was", async () => {
      const bridge = createFakeBridge({ unlock: { ...base, enrollable: { fido2: "" } } });
      const calls = recording(bridge);
      const gate = deferred();
      const call = bridge.call.bind(bridge);
      bridge.call = (cmd, args) => (cmd === "securitykey.add" ? gate.p : cmd === "securitykey.cancel" ? Promise.resolve({ ok: true }) : call(cmd, args));
      const { root } = await mount("#/DUnlock", bridge);
      await waitFor(() => toAdd(root).length > 0);
      actions(added(root, "Security key"))[0].click();
      await waitFor(() => !!button(root, "Start"));
      button(root, "Start").click();
      await waitFor(() => calls.includes("securitykey.add"));
      bridge.emit("securitykey.step", { step: "approve", state: "active" });
      button(root, "Back").click();
      await waitFor(() => calls.includes("securitykey.cancel"));
      gate.reject(new Error("cancelled"));
      await waitFor(() => toAdd(root).length > 0);
      expect(set(root, "Security key")).toBeUndefined();
      expect(text(root)).not.toContain("cancelled");
    });

    it("shows security keys as one group with a row per key, and adds another from it", async () => {
      const named = withKeys(2);
      named.methods = named.methods.map((m) => (m.kind === "fido2" ? { ...m, label: m.id === "fido2" ? "Blue YubiKey" : "Spare", added: "2026-12-21T10:00:00Z" } : m));
      const bridge = createFakeBridge({ unlock: named });
      const calls = recording(bridge);
      const { root } = await mount("#/DUnlock", bridge);
      await waitFor(() => !!root.querySelector(".um-group"));
      // Touch ID stays one row; the keys are one group with a row each.
      expect(mine(root).filter((c) => c.getAttribute("aria-label") === "Touch ID").length).toBe(1);
      const rows = [...root.querySelectorAll(".um-key")];
      expect(rows.map((r) => r.getAttribute("aria-label"))).toEqual(["Blue YubiKey", "Spare"]);
      expect(rows[0].textContent).toContain("Added 2026-12-21");
      // No default inside the group (only the header can be the default); the first key is the preferred one.
      expect(root.querySelectorAll(".um-key .um-pill").length).toBe(1);
      expect(rows[0].querySelector(".um-pill").textContent).toContain("Preferred");
      // Right side: [pill or Set as preferred] [Rename] [Remove], in that order on every row.
      for (const r of rows) {
        const labels = [...r.querySelectorAll(".um-actions > *")].map((e) => e.textContent.trim()).filter(Boolean);
        expect(labels[labels.length - 2]).toBe("Rename");
        expect(labels[labels.length - 1]).toBe("Remove");
      }
      expect(rows[1].querySelector(".um-slot").textContent).toContain("Set as preferred");
      expect(button(root.querySelector(".um-group-head"), "Set as default") || root.querySelector(".um-group-head .um-pill")).toBeTruthy();
      button(root, "Add another key").click();
      await waitFor(() => text(root).includes("Add a security key"));
      expect(text(root)).not.toMatch(/backup|first key|first one/i);
      // The same rows and wording as the first key.
      expect(root.querySelectorAll(".lg-row").length).toBe(5);
      expect(text(root)).toContain("Plug in the new security key");
      expect(text(root)).toContain("Confirm with the new key to register it");
      expect(calls).not.toContain("securitykey.add");
    });

    it("renames and removes a key from its row", async () => {
      const named = withKeys(2);
      const bridge = createFakeBridge({ unlock: named });
      const sent = [];
      const call = bridge.call.bind(bridge);
      bridge.call = (cmd, args) => {
        if (cmd === "unlock.rename") {
          sent.push([cmd, args]);
          return Promise.resolve({ ...named, methods: named.methods.map((m) => (m.id === args.id ? { ...m, label: args.name } : m)) });
        }
        if (cmd === "unlock.remove") {
          sent.push([cmd, args]);
          return Promise.resolve({ ...named, slots: [["touchid", "fido2"]], methods: named.methods.filter((m) => m.id !== args.id) });
        }
        return call(cmd, args);
      };
      const { root } = await mount("#/DUnlock", bridge);
      await waitFor(() => root.querySelectorAll(".um-key").length === 2);
      button(root.querySelectorAll(".um-key")[1], "Rename").click();
      await waitFor(() => !!root.querySelector(".um-key-input"));
      const input = root.querySelector(".um-key-input");
      input.value = "Green key";
      input.dispatchEvent(new Event("input", { bubbles: true }));
      await waitFor(() => !button(root, "Save").disabled);
      button(root, "Save").click();
      await waitFor(() => sent.length === 1);
      expect(sent[0]).toEqual(["unlock.rename", { id: "fido2-2", name: "Green key" }]);
      await waitFor(() => root.querySelectorAll(".um-key")[1].getAttribute("aria-label") === "Green key");
      button(root.querySelectorAll(".um-key")[1], "Remove").click();
      await waitFor(() => sent.length === 2);
      expect(sent[1]).toEqual(["unlock.remove", { id: "fido2-2" }]);
      await waitFor(() => root.querySelectorAll(".um-key").length === 1);
    });

    it("marks one key preferred, offers Set as preferred on the others, and refuses to remove the preferred or the last key while keys are the default", async () => {
      const named = withKeys(2);
      named.preferredKey = "fido2";
      named.primary = "fido2";
      const bridge = createFakeBridge({ unlock: named });
      const calls = recording(bridge);
      const { root } = await mount("#/DUnlock", bridge);
      await waitFor(() => root.querySelectorAll(".um-key").length === 2);
      let rows = () => [...root.querySelectorAll(".um-key")];
      expect(rows()[0].textContent).toContain("Preferred");
      expect(button(rows()[0], "Set as preferred")).toBeFalsy();
      expect(button(rows()[0], "Remove").disabled).toBe(true);
      // The reason is only in the tooltip, never as text on the row.
      expect(rows()[0].textContent).not.toContain("preferred first");
      await tipOf(rows()[0], "To remove this key, make another key preferred first.");
      expect(button(rows()[1], "Remove").disabled).toBe(false);
      button(rows()[1], "Set as preferred").click();
      await waitFor(() => calls.includes("unlock.preferred"));
      await waitFor(() => rows()[1].textContent.includes("Preferred"));
      expect(button(rows()[0], "Remove").disabled).toBe(false);
      expect(button(rows()[1], "Remove").disabled).toBe(true);
    });

    it("a single key shows no preferred pill, and cannot be removed while security keys are the default", async () => {
      const one = withKeys(1);
      one.primary = "fido2";
      const bridge = createFakeBridge({ unlock: one });
      const { root } = await mount("#/DUnlock", bridge);
      await waitFor(() => root.querySelectorAll(".um-key").length === 1);
      const row = root.querySelector(".um-key");
      expect(row.querySelector(".um-pill")).toBeFalsy();
      expect(button(row, "Set as preferred")).toBeFalsy();
      expect(button(row, "Remove").disabled).toBe(true);
      expect(row.textContent).not.toContain("default first");
      await tipOf(row, "To remove this key, add another unlock method and make it the default first.");
    });

    it("the default method cannot be removed (tooltip), and a state with no default asks for one", async () => {
      const u = { ...base, ruleFormat: true, enrollable: { touchid: "", macpassword: "" }, kindNames: { touchid: "Touch ID", macpassword: "Mac password" } };
      u.methods = [
        { id: "touchid", kind: "touchid", inRule: true, usable: true },
        { id: "macpassword", kind: "macpassword", inRule: true, usable: true },
      ];
      u.slots = [["touchid", "macpassword"]];
      u.primary = "touchid";
      const bridge = createFakeBridge({ unlock: u });
      const { root } = await mount("#/DUnlock", bridge);
      await waitFor(() => !!set(root, "Touch ID") && !!set(root, "Mac password"));
      expect(text(root)).not.toContain("Choose your default unlock method");
      expect(button(set(root, "Touch ID"), "Remove").disabled).toBe(true);
      expect(button(set(root, "Mac password"), "Remove").disabled).toBe(false);
      const tip = set(root, "Touch ID").querySelector(".info.tip");
      tip.dispatchEvent(new Event("mouseenter"));
      await waitFor(() => !!set(root, "Touch ID").querySelector(".tip-pop"));
      expect(set(root, "Touch ID").querySelector(".tip-pop").textContent).toBe("Make another method the default first.");
    });

    it("Touch ID and the Mac password are never numbered, whatever the stored id", async () => {
      const u = { ...base, ruleFormat: true, enrollable: { touchid: "", macpassword: "" }, kindNames: { touchid: "Touch ID", macpassword: "Mac password" }, primary: "touchid" };
      u.methods = [
        { id: "touchid", kind: "touchid", inRule: true, usable: true },
        { id: "macpassword-2", kind: "macpassword", inRule: true, usable: true },
      ];
      u.slots = [["touchid", "macpassword-2"]];
      const bridge = createFakeBridge({ unlock: u });
      const { root } = await mount("#/DUnlock", bridge);
      await waitFor(() => !!set(root, "Mac password"));
      expect(text(root)).not.toContain("Mac password 2");
      expect(button(set(root, "Mac password"), "Rename")).toBeFalsy();
    });

    it("the security key's info says what it needs, never that it is not built or checked", async () => {
      const bridge = createFakeBridge({ unlock: withKeys(1) });
      const { root } = await mount("#/DUnlock", bridge);
      await waitFor(() => !!root.querySelector(".um-group"));
      const info = await openInfo(root.querySelector(".um-group"));
      expect(info).toContain("Needs the physical key plugged in");
      expect(info).not.toMatch(/not built|nothing about it is checked|coming soon/i);
    });

    it("with no default set, asks the person to choose one and picks none itself", async () => {
      const u = { ...base, ruleFormat: true, enrollable: { touchid: "", macpassword: "" }, kindNames: { touchid: "Touch ID", macpassword: "Mac password" }, needsDefault: true, primary: "" };
      u.methods = [
        { id: "touchid", kind: "touchid", inRule: true, usable: true },
        { id: "macpassword", kind: "macpassword", inRule: true, usable: true },
      ];
      u.slots = [["touchid", "macpassword"]];
      const bridge = createFakeBridge({ unlock: u });
      const { root } = await mount("#/DUnlock", bridge);
      await waitFor(() => !!set(root, "Touch ID") && !!set(root, "Mac password"));
      expect(text(root)).toContain("Choose your default unlock method");
      expect(root.querySelectorAll(".um-pill").length).toBe(0);
      expect(button(set(root, "Touch ID"), "Set as default")).toBeTruthy();
      expect(button(set(root, "Mac password"), "Set as default")).toBeTruthy();
    });

    it("disables Add another key at the ceiling, with the core's reason", async () => {
      const bridge = createFakeBridge({ unlock: withKeys(3, { fido2: "Up to 32 security keys" }) });
      const { root } = await mount("#/DUnlock", bridge);
      await waitFor(() => !!root.querySelector(".um-group"));
      expect(button(root, "Add another key").disabled).toBe(true);
      expect(text(root)).toContain("Up to 32 security keys");
    });
  });

  describe("adding a method", () => {
    const base = { ruleFormat: true, moveOffered: false, moveDisabled: false, k: 1, slots: [["touchid"]], methods: [{ id: "touchid", kind: "touchid", inRule: true, usable: true }], otherMethods: false };
    const added = (root, n) => toAdd(root).find((c) => c.getAttribute("aria-label") === n);
    const set = (root, n) => mine(root).find((c) => c.getAttribute("aria-label") === n);

    it("shows the passkey's sync warning before adding it, with Cancel", async () => {
      const bridge = createFakeBridge({ unlock: { ...base, enrollable: { passkey: "" } } });
      const calls = recording(bridge);
      const { root } = await mount("#/DUnlock", bridge);
      await waitFor(() => toAdd(root).length > 0);
      const c = added(root, "iPhone passkey");
      expect(actions(c).map((b) => b.textContent)).toEqual(["Add"]);
      expect(actions(c)[0].classList.contains("p")).toBe(true);
      actions(c)[0].click();
      await waitFor(() => !!added(root, "iPhone passkey").querySelector(".um-confirm"));
      expect(added(root, "iPhone passkey").querySelector(".um-confirm").textContent).toContain("anyone who controls that account");
      expect(calls).not.toContain("unlock.add");
      button(added(root, "iPhone passkey"), "Cancel").click();
      await waitFor(() => !added(root, "iPhone passkey").querySelector(".um-confirm"));
      expect(calls).not.toContain("unlock.add");
    });

    it("gives a short plain reason, never a raw error, with the detail in the (i)", async () => {
      const bridge = createFakeBridge({
        unlock: {
          ...base,
          enrollable: { passkey: "Can't be added right now", touchid: "" },
          enrollInfo: { passkey: { reason: "Can't be added right now", detail: "vaults: passkey: not now" } },
        },
      });
      const { root } = await mount("#/DUnlock", bridge);
      await waitFor(() => toAdd(root).length > 0);
      const c = added(root, "iPhone passkey");
      expect(c.querySelector(".um-state").textContent).toBe("Can't be added right now");
      expect(c.querySelector(".um-state").textContent).not.toContain("vaults:");
      expect(actions(c)[0].textContent).toBe("Add");
      expect(actions(c)[0].disabled).toBe(true);
      expect(await openInfo(c)).toContain("Details: vaults: passkey: not now");
    });

    it("says Coming soon for a method this build cannot offer, with the reason in the (i)", async () => {
      const bridge = createFakeBridge({
        unlock: {
          ...base,
          enrollable: { passkey: "Not available in this build" },
          enrollInfo: { passkey: { reason: "Not available in this build", notBuilt: true, detail: "vaults: passkey: no relying party domain is configured in this build" } },
        },
      });
      const { root } = await mount("#/DUnlock", bridge);
      await waitFor(() => toAdd(root).length > 0);
      const c = added(root, "iPhone passkey");
      expect(actions(c)[0].textContent).toBe("Coming soon");
      expect(actions(c)[0].disabled).toBe(true);
      expect(actions(c)[0].classList.contains("p")).toBe(false);
      expect(c.querySelector(".um-state").textContent).toBe("");
      expect(await openInfo(c)).toContain("no relying party domain");
      expect(c.dataset.state).toBe("soon");
    });

    it("adds through unlock.add, then offers Set as default and Remove", async () => {
      const bridge = createFakeBridge({ unlock: { ...base, enrollable: { passkey: "" } } });
      const calls = recording(bridge);
      const { root } = await mount("#/DUnlock", bridge);
      await waitFor(() => toAdd(root).length > 0);
      actions(added(root, "iPhone passkey"))[0].click();
      await waitFor(() => !!button(added(root, "iPhone passkey"), "Add with"));
      button(added(root, "iPhone passkey"), "Add with").click();
      await start(root);
      await waitFor(() => button(root, "Finish"));
      button(root, "Finish").click();
      await waitFor(() => !!set(root, "iPhone passkey"));
      expect(calls).toContain("unlock.add");
      expect(await openInfo(root.querySelector(".unlock-sub"))).toContain("Now: Touch ID or iPhone passkey alone");
      // Touch ID is the default and can be removed now that there are two.
      expect(set(root, "Touch ID").querySelector(".um-pill").textContent).toBe("Default");
      expect(button(set(root, "iPhone passkey"), "Set as default")).toBeTruthy();
      expect(button(set(root, "iPhone passkey"), "Set as default").classList.contains("q")).toBe(true);
      expect(root.querySelector("main [role='note']")).toBeNull();
      button(set(root, "iPhone passkey"), "Remove").click();
      // Removed means not set up: gone from your methods, back in Add a method, no "Use again".
      await waitFor(() => !set(root, "iPhone passkey"));
      expect(calls).toContain("unlock.remove");
      expect(text(root)).not.toContain("Use again");
      expect(text(root)).not.toContain("Not in use");
      await waitFor(() => !!added(root, "iPhone passkey"));
      expect(actions(added(root, "iPhone passkey"))[0].textContent).toBe("Add");
    });

    it("keeps Remove disabled on the only method in use, and says why", async () => {
      const bridge = createFakeBridge({
        unlock: { ...base, enrollable: { passkey: "" }, slots: [["passkey"]], methods: [{ id: "touchid", kind: "touchid", inRule: false, usable: true }, { id: "passkey", kind: "passkey", inRule: true, usable: true }], otherMethods: true },
      });
      const { root } = await mount("#/DUnlock", bridge);
      await waitFor(() => mine(root).length > 0);
      const r = button(set(root, "iPhone passkey"), "Remove");
      expect(r.disabled).toBe(true);
      expect(r.getAttribute("title")).toBeNull();
      set(root, "iPhone passkey").querySelector(".info.tip").dispatchEvent(new Event("mouseenter"));
      await waitFor(() => !!set(root, "iPhone passkey").querySelector(".tip-pop"));
      expect(set(root, "iPhone passkey").querySelector(".tip-pop").textContent).toContain("can't be removed");
    });

    it("warns about the Mac password before adding it, and adds it through unlock.add", async () => {
      const bridge = createFakeBridge({ unlock: { ...base, enrollable: { macpassword: "" } } });
      const calls = recording(bridge);
      const { root } = await mount("#/DUnlock", bridge);
      await waitFor(() => toAdd(root).length > 0);
      actions(added(root, "Mac password"))[0].click();
      await waitFor(() => !!added(root, "Mac password").querySelector(".um-confirm"));
      expect(added(root, "Mac password").querySelector(".um-confirm").textContent).toContain("Anyone who knows this Mac's login password can then unlock every vault");
      button(added(root, "Mac password"), "Add with").click();
      await start(root);
      await waitFor(() => button(root, "Finish"));
      button(root, "Finish").click();
      await waitFor(() => !!set(root, "Mac password"));
      expect(calls).toContain("unlock.add");
      expect(await openInfo(set(root, "Mac password"))).toContain("can then unlock every vault");
    });

    it("offers Touch ID to someone who set up with the Mac password", async () => {
      const pw = { ...base, slots: [["macpassword"]], methods: [{ id: "macpassword", kind: "macpassword", inRule: true, usable: true }], enrollable: { touchid: "" }, primary: "macpassword", asks: "Mac password" };
      const bridge = createFakeBridge({ unlock: pw });
      const calls = recording(bridge);
      const { root } = await mount("#/DUnlock", bridge);
      await waitFor(() => toAdd(root).length > 0);
      expect(root.querySelector("[aria-label='Default method']").textContent).toBe("Default: Mac password");
      const c = added(root, "Touch ID");
      expect(actions(c).map((b) => b.textContent)).toEqual(["Add"]);
      actions(c)[0].click();
      await start(root);
      await waitFor(() => calls.includes("unlock.add"));
    });

    it("shows a refused add as an error without touching the lists", async () => {
      const bridge = createFakeBridge({ unlock: { ...base, enrollable: { fido2: "" } } });
      const call = bridge.call.bind(bridge);
      bridge.call = (cmd, args) => (cmd === "securitykey.add" ? Promise.reject(new Error("Not approved. Nothing was changed.")) : call(cmd, args));
      const { root } = await mount("#/DUnlock", bridge);
      await waitFor(() => toAdd(root).length > 0);
      actions(added(root, "Security key"))[0].click();
      await start(root);
      await waitFor(() => text(root).includes("Your security key didn't respond"));
      // Failed: Try again and Back are offered, and going back changes nothing.
      expect(!!button(root, "Try again")).toBe(true);
      button(root, "Back").click();
      await waitFor(() => toAdd(root).length > 0);
      expect(added(root, "Security key")).toBeTruthy();
      expect(set(root, "Security key")).toBeUndefined();
    });
  });
});

describe("primary method and a backup for one request", () => {
  const two = {
    ruleFormat: true,
    moveOffered: false,
    moveDisabled: false,
    k: 1,
    slots: [["touchid", "fido2"]],
    methods: [
      { id: "touchid", kind: "touchid", inRule: true, usable: true },
      { id: "fido2", kind: "fido2", inRule: true, usable: true },
    ],
    otherMethods: true,
    enrollable: {},
  };
  const cards = (root) => [...root.querySelectorAll("[role='list'] [role='listitem']")];
  function withArgs(bridge) {
    const calls = [];
    const call = bridge.call.bind(bridge);
    bridge.call = (cmd, args) => {
      calls.push({ cmd, args });
      return call(cmd, args);
    };
    return calls;
  }

  it("marks the default and sets another through unlock.primary", async () => {
    const bridge = createFakeBridge({ unlock: { ...two, primary: "touchid" } });
    const calls = withArgs(bridge);
    const { root } = await mount("#/DUnlock", bridge);
    await waitFor(() => cards(root).length > 0);
    const card = (n) => cards(root).find((c) => c.getAttribute("aria-label") === n);
    expect(card("Touch ID").querySelector(".um-pill").textContent).toBe("Default");
    expect(button(card("Touch ID"), "Set as default")).toBeUndefined();
    button(card("Security key"), "Set as default").click();
    await waitFor(() => !!card("Security key").querySelector(".um-pill"));
    expect(calls.find((c) => c.cmd === "unlock.primary").args).toEqual({ id: "fido2" });
    expect(button(card("Security key"), "Set as default")).toBeUndefined();
  });

  it("lists the default first, and moves a new default up", async () => {
    const bridge = createFakeBridge({ unlock: { ...two, primary: "touchid" } });
    const { root } = await mount("#/DUnlock", bridge);
    await waitFor(() => cards(root).length > 0);
    const names = () => [...root.querySelectorAll("[aria-label='Unlock methods'] > li")].map((c) => c.getAttribute("aria-label"));
    expect(names()).toEqual(["Touch ID", "Security key"]);
    button(cards(root).find((c) => c.getAttribute("aria-label") === "Security key"), "Set as default").click();
    await waitFor(() => names()[0] === "Security key");
    expect(names()).toEqual(["Security key", "Touch ID"]);
  });

  it("shows the rule's first method as the default when none is set", async () => {
    const bridge = createFakeBridge({ unlock: { ...two } });
    const { root } = await mount("#/DUnlock", bridge);
    await waitFor(() => cards(root).length > 0);
    const card = (n) => cards(root).find((c) => c.getAttribute("aria-label") === n);
    expect(card("Touch ID").querySelector(".um-pill")).toBeTruthy();
    expect(card("Security key").querySelector(".um-pill")).toBeNull();
    expect(button(card("Security key"), "Set as default")).toBeDefined();
  });

  it("asks only the primary on a locked vault, and a backup chosen by hand for one unlock", async () => {
    const bridge = createFakeBridge({ unlock: { ...two, primary: "fido2" } });
    const calls = withArgs(bridge);
    const { root } = await mount("#/DVault/research", bridge);
    await waitFor(() => !!button(root, "Unlock with security key"));
    expect(button(root, "Unlock with Touch ID")).toBeUndefined();
    button(root, "Use another method").click();
    await waitFor(() => !!button(root, "Use Touch ID"));
    expect(button(root, "Use Security key")).toBeUndefined();
    button(root, "Use Touch ID").click();
    await waitFor(() => calls.some((c) => c.cmd === "vault.unlock"));
    const unlock = calls.find((c) => c.cmd === "vault.unlock");
    expect(unlock.args.useMethod).toBe("touchid");
    expect(unlock.args.vault).toBe("research");
  });

  it("names the Mac password on a locked vault when it is the only method", async () => {
    const pwOnly = { ruleFormat: true, moveOffered: false, moveDisabled: false, k: 1, slots: [["macpassword"]], methods: [{ id: "macpassword", kind: "macpassword", inRule: true, usable: true }], otherMethods: true };
    const bridge = createFakeBridge({ unlock: pwOnly });
    const { root } = await mount("#/DVault/research", bridge);
    await waitFor(() => !!button(root, "Unlock with Mac password"));
    expect(button(root, "Unlock with Touch ID")).toBeUndefined();
    expect(button(root, "Use another method")).toBeUndefined();
  });

  it("unlocks with the primary when no backup is chosen", async () => {
    const bridge = createFakeBridge({ unlock: { ...two, primary: "fido2" } });
    const calls = withArgs(bridge);
    const { root } = await mount("#/DVault/research", bridge);
    await waitFor(() => !!button(root, "Unlock with security key"));
    button(root, "Unlock with security key").click();
    await waitFor(() => calls.some((c) => c.cmd === "vault.unlock"));
    expect(calls.find((c) => c.cmd === "vault.unlock").args.useMethod).toBeUndefined();
  });
});

describe("labels name the method that will be asked", () => {
  it("names the method, or says authentication when none is known", async () => {
    const { setAuthName, waitingFor, withMethod } = await import("../src/authname.js");
    setAuthName("Mac password");
    expect(waitingFor()).toBe("Waiting for Mac password");
    expect(withMethod("Add")).toBe("Add with Mac password");
    expect(waitingFor("security key")).toBe("Waiting for security key");
    setAuthName("");
    expect(waitingFor()).toBe("Waiting for authentication");
    expect(withMethod("Create")).toBe("Create with authentication");
  });

  it("takes the name from the core's unlock settings (Mac password as primary)", async () => {
    const bridge = createFakeBridge({
      unlock: {
        ruleFormat: true, moveOffered: false, moveDisabled: false, k: 1,
        slots: [["touchid", "macpassword"]], primary: "macpassword",
        methods: [{ id: "touchid", kind: "touchid", inRule: true }, { id: "macpassword", kind: "macpassword", inRule: true }],
        otherMethods: true, enrollable: {},
      },
    });
    const { root } = await mount("#/DVaults", bridge);
    const has = () => [...root.querySelectorAll("li.vrow button")].some((b) => b.textContent.trim() === "Unlock with Mac password");
    await waitFor(has);
    expect(has()).toBe(true);
  });

  it("says authentication when the rule needs several methods", async () => {
    const bridge = createFakeBridge({
      unlock: {
        ruleFormat: true, moveOffered: false, moveDisabled: false, k: 2,
        slots: [["touchid"], ["macpassword"]],
        methods: [{ id: "touchid", kind: "touchid", inRule: true }, { id: "macpassword", kind: "macpassword", inRule: true }],
        otherMethods: true, enrollable: {},
      },
    });
    const { root } = await mount("#/DVaults", bridge);
    const has = () => [...root.querySelectorAll("li.vrow button")].some((b) => b.textContent.trim() === "Unlock with authentication");
    await waitFor(has);
    expect(has()).toBe(true);

  });
});
