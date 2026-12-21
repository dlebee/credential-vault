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

function button(root, label) {
  return [...root.querySelectorAll("button")].find((b) => b.textContent.includes(label));
}

describe("unlock settings", () => {
  it("offers the move on the earlier format, and Not now hides it without moving", async () => {
    const bridge = createFakeBridge({ unlock: { ...earlier } });
    const calls = recording(bridge);
    const { root } = await mount("#/DVaults", bridge);
    await waitFor(() => text(root).includes("Move to the new unlock settings"));
    expect(text(root)).toContain("Every vault keeps its own key and its own lock");
    expect(text(root)).toContain("recovery code stays the same");
    button(root, "Not now").click();
    await waitFor(() => !text(root).includes("Move to the new unlock settings"));
    expect(text(root)).not.toContain("Move to the new unlock settings");
    expect(calls).not.toContain("unlock.adopt");
  });

  it("moves with Move now and stops offering", async () => {
    const bridge = createFakeBridge({ unlock: { ...earlier } });
    const calls = recording(bridge);
    const { root } = await mount("#/DVaults", bridge);
    await waitFor(() => !!button(root, "Move now"));
    button(root, "Move now").click();
    await waitFor(() => !text(root).includes("Move to the new unlock settings"));
    expect(calls).toContain("unlock.adopt");
    expect(bridge.state.unlock.ruleFormat).toBe(true);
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

  it("lists methods compactly: Touch ID enabled and primary, no recovery row, the rest in one muted line", async () => {
    const { root } = await mount("#/DUnlock");
    await waitFor(() => !!root.querySelector("[aria-label='Unlock methods'][role='list']"));
    const items = [...root.querySelectorAll("[role='list'] [role='listitem']")];
    const by = (n) => items.find((c) => c.getAttribute("aria-label") === n);
    expect(by("Touch ID").textContent).toContain("Enabled");
    expect(by("Touch ID").textContent).toContain("Primary");
    expect(await openInfo(by("Touch ID"))).toContain("In the rule");
    // The recovery code is not a method: no row, one line to Settings › Recovery.
    expect(by("Recovery code")).toBeUndefined();
    expect(text(root)).toContain("Lost access? Use your recovery code in Settings › Recovery");
    expect(root.querySelector("main a[href='#/DSetRecovery']")).toBeTruthy();
    for (const n of ["Mac password", "Security key", "iPhone passkey"]) {
      expect(by(n)).toBeUndefined();
    }
    const later = root.querySelector("[aria-label='Not available yet']");
    expect(later.textContent).toContain("Mac password, Security key, iPhone passkey");
    // Nothing on the page enables or enrols a method.
    const labels = actions(root.querySelector("main")).map((b) => b.textContent);
    expect(labels.filter((l) => /enable|set up|add|enrol/i.test(l))).toEqual([]);
    const note = root.querySelector("main p[role='note']");
    expect(note && note.textContent).toContain("Only one method opens your vaults");
  });

  it("keeps details behind an (i) that the keyboard reaches, closed by default", async () => {
    const { root } = await mount("#/DUnlock");
    await waitFor(() => cards(root).length > 0);
    const info = root.querySelector("button.info-btn[aria-label='About unlock methods']");
    expect(info).toBeTruthy();
    expect(info.getAttribute("aria-expanded")).toBe("false");
    expect(text(root)).not.toContain("one master key");
    info.click();
    await waitFor(() => info.getAttribute("aria-expanded") === "true");
    expect(text(root)).toContain("Your methods open one master key; each vault still has its own key and lock.");
    // No diagram of vaults on the page.
    expect(root.querySelector("[aria-label='How vaults open']")).toBeNull();
    expect(text(root)).not.toContain("Own key · own lock");
  });

  function cards(root) {
    return [...root.querySelectorAll("[role='list'] [role='listitem']")];
  }
  // The action buttons of a row, not its (i).
  function actions(el) {
    return [...el.querySelectorAll("button")].filter((b) => !b.classList.contains("info-btn"));
  }
  // Opens a row's (i) and returns the row's text with the details.
  async function openInfo(el) {
    const b = el.querySelector("button.info-btn");
    if (b.getAttribute("aria-expanded") !== "true") b.click();
    await waitFor(() => !!el.querySelector(".info-body"));
    return el.textContent;
  }

  it("takes each method's state from the configuration and this Mac, not from its kind", async () => {
    const touch = (extra) => ({ id: "touchid", kind: "touchid", ...extra });
    const cases = [
      // In the rule and working.
      [{ slots: [["touchid"]], methods: [touch({ usable: true })] }, "enabled", "Enabled", "Its key is intact on this Mac"],
      // In the rule, but its key no longer works (fingerprints changed).
      [{ slots: [["touchid"]], methods: [touch({ usable: false })] }, "broken", "Needs recovery", "Use the recovery code"],
      // In the rule, device not reported: no claim either way.
      [{ slots: [["touchid"]], methods: [touch({})] }, "enabled", "Enabled", "Not checked on this Mac"],
      // Registered, but the rule does not use it.
      [{ k: 1, slots: [["keyA"]], methods: [touch({ usable: true }), { id: "keyA", kind: "fido2", usable: true }], otherMethods: true }, "registered", "Not in the rule", "Its key is intact on this Mac"],
    ];
    for (const [over, key, badge, device] of cases) {
      document.body.innerHTML = "";
      const bridge = createFakeBridge({ unlock: { ruleFormat: true, moveOffered: false, moveDisabled: false, k: 1, otherMethods: false, ...over } });
      const { root } = await mount("#/DUnlock", bridge);
      await waitFor(() => cards(root).length > 0);
      const c = cards(root).find((x) => x.getAttribute("aria-label") === "Touch ID");
      expect(c.dataset.state).toBe(key);
      expect(c.textContent).toContain(badge);
      expect(await openInfo(c)).toContain(device);
    }
  });

  it("never offers the recovery code as a method", async () => {
    const bridge = createFakeBridge({
      unlock: { ruleFormat: true, k: 1, slots: [["touchid"]], methods: [{ id: "touchid", kind: "touchid", usable: false }], otherMethods: false },
    });
    const { root } = await mount("#/DUnlock", bridge);
    await waitFor(() => cards(root).length > 0);
    expect(cards(root).map((c) => c.getAttribute("aria-label"))).toEqual(["Touch ID"]);
    expect(cards(root)[0].textContent).toContain("Needs recovery");
    expect(actions(root.querySelector("main")).some((b) => /recovery/i.test(b.textContent))).toBe(false);
  });

  it("on the earlier format shows the rule it really has, Touch ID alone", async () => {
    const bridge = createFakeBridge({ unlock: { ...earlier, methods: [{ id: "touchid", kind: "touchid", inRule: true, usable: true }] } });
    const { root } = await mount("#/DUnlock", bridge);
    await waitFor(() => cards(root).length > 0);
    expect(cards(root)[0].dataset.state).toBe("enabled");
    expect(root.querySelector("[aria-label='Unlock rule']").textContent).toContain("Touch ID alone");
  });

  it("says what each method protects with, and what is not checked, without scores, in its (i)", async () => {
    const { root } = await mount("#/DUnlock");
    await waitFor(() => cards(root).length > 0);
    for (const c of cards(root)) {
      const t = await openInfo(c);
      expect(t).toContain("Protects with:");
      expect(t).not.toMatch(/\b\d+\s*\/\s*\d+\b|score|rating|level \d|stars?/i);
    }
    const t = cards(root).find((c) => c.getAttribute("aria-label") === "Touch ID").textContent;
    expect(t).toContain("Secure Enclave");
    expect(t).toContain("Not checked here");
  });

  it("no longer shows the unlock setup on Settings › Recovery, but links to it", async () => {
    const { root } = await mount("#/DSetRecovery");
    await waitFor(() => text(root).includes("backed by one recovery code"));
    expect(text(root)).not.toContain("Opens every vault");
    expect(root.querySelector("main a[href='#/DUnlock']")).toBeTruthy();
  });

  it("moves from the Unlock screen, and the banner goes too", async () => {
    const bridge = createFakeBridge({ unlock: { ...earlier } });
    const calls = recording(bridge);
    const { root } = await mount("#/DUnlock", bridge);
    await waitFor(() => !!button(root, "Move now…"));
    expect(text(root)).toContain("Move to the new unlock settings");
    button(root, "Move now…").click();
    await waitFor(() => !button(root, "Move now…"));
    expect(calls).toContain("unlock.adopt");
    await waitFor(() => !text(root).includes("Move to the new unlock settings"));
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

  describe("adding a method that can register itself", () => {
    const base = { ruleFormat: true, moveOffered: false, moveDisabled: false, k: 1, slots: [["touchid"]], methods: [{ id: "touchid", kind: "touchid", inRule: true, usable: true }], otherMethods: false };
    const by = (root, n) => cards(root).find((c) => c.getAttribute("aria-label") === n);

    it("offers Add for a kind that is ready, with the sync warning visible first", async () => {
      const bridge = createFakeBridge({ unlock: { ...base, enrollable: { passkey: "" } } });
      const { root } = await mount("#/DUnlock", bridge);
      await waitFor(() => cards(root).length > 0);
      const c = by(root, "iPhone passkey");
      expect(c.getAttribute("aria-disabled")).toBeNull();
      expect(c.textContent).toContain("anyone who controls that account");
      expect(c.textContent).toContain("Your recovery code stays");
      expect(actions(c).map((b) => b.textContent)).toEqual(["Add…"]);
    });

    it("says why a kind cannot be added in this build, with no button", async () => {
      const bridge = createFakeBridge({ unlock: { ...base, enrollable: { passkey: "this build is not signed for passkeys" } } });
      const { root } = await mount("#/DUnlock", bridge);
      await waitFor(() => cards(root).length > 0);
      const c = by(root, "iPhone passkey");
      expect(c.textContent).toContain("Not set up here");
      expect(c.textContent).toContain("this build is not signed for passkeys");
      expect(actions(c).length).toBe(0);
      expect(c.dataset.state).toBe("unavailable");
    });

    it("adds through the shared unlock.add command, then offers to stop using it", async () => {
      const bridge = createFakeBridge({ unlock: { ...base, enrollable: { passkey: "" } } });
      const calls = recording(bridge);
      const { root } = await mount("#/DUnlock", bridge);
      await waitFor(() => cards(root).length > 0);
      button(by(root, "iPhone passkey"), "Add").click();
      await waitFor(() => by(root, "iPhone passkey").textContent.includes("Enabled"));
      expect(calls).toContain("unlock.add");
      expect(root.querySelector("[aria-label='Unlock rule']").textContent).toContain("Touch ID or iPhone passkey alone");
      // Touch ID has no Stop button, the passkey does.
      expect(actions(by(root, "Touch ID")).length).toBe(0);
      button(by(root, "iPhone passkey"), "Stop using").click();
      await waitFor(() => by(root, "iPhone passkey").textContent.includes("Not in the rule"));
      expect(calls).toContain("unlock.stop");
      button(by(root, "iPhone passkey"), "Use again").click();
      await waitFor(() => by(root, "iPhone passkey").textContent.includes("Enabled"));
      expect(calls).toContain("unlock.use");
    });

    it("does not offer to stop the only method in the rule", async () => {
      const bridge = createFakeBridge({
        unlock: { ...base, enrollable: { passkey: "" }, slots: [["passkey"]], methods: [{ id: "touchid", kind: "touchid", inRule: false, usable: true }, { id: "passkey", kind: "passkey", inRule: true, usable: true }], otherMethods: true },
      });
      const { root } = await mount("#/DUnlock", bridge);
      await waitFor(() => cards(root).length > 0);
      expect(actions(by(root, "iPhone passkey")).length).toBe(0);
    });

    it("offers the Mac password with its every-vault warning, and adds it through unlock.add", async () => {
      const bridge = createFakeBridge({ unlock: { ...base, enrollable: { macpassword: "" } } });
      const calls = recording(bridge);
      const { root } = await mount("#/DUnlock", bridge);
      await waitFor(() => cards(root).length > 0);
      const c = by(root, "Mac password");
      expect(c.textContent).toContain("Not added");
      expect(c.textContent).toContain("Anyone who knows this Mac's login password can then unlock every vault");
      expect(c.textContent).not.toContain("One Touch ID for the current rule");
      button(c, "Add").click();
      await waitFor(() => by(root, "Mac password").textContent.includes("Enabled"));
      expect(calls).toContain("unlock.add");
      // Enabled, it keeps the warning (in its (i)) and can be stopped and used again.
      expect(await openInfo(by(root, "Mac password"))).toContain("can then unlock every vault");
      expect(root.querySelector("[aria-label='Unlock rule']").textContent).toContain("Touch ID or Mac password alone");
      button(by(root, "Mac password"), "Stop using").click();
      await waitFor(() => by(root, "Mac password").textContent.includes("Not in the rule"));
      button(by(root, "Mac password"), "Use again").click();
      await waitFor(() => by(root, "Mac password").textContent.includes("Enabled"));
      expect(calls).toContain("unlock.stop");
      expect(calls).toContain("unlock.use");
    });

    it("negative control: without the Mac password in this build it is not offered", async () => {
      const bridge = createFakeBridge({ unlock: { ...base, enrollable: { passkey: "" } } });
      const { root } = await mount("#/DUnlock", bridge);
      await waitFor(() => cards(root).length > 0);
      expect(by(root, "Mac password")).toBeUndefined();
      expect(root.querySelector("[aria-label='Not available yet']").textContent).toContain("Mac password");
    });

    it("says why the Mac password cannot be added on this Mac, with no button", async () => {
      const bridge = createFakeBridge({ unlock: { ...base, enrollable: { macpassword: "vaults: Mac password: sealer: this Mac has no login password" } } });
      const { root } = await mount("#/DUnlock", bridge);
      await waitFor(() => cards(root).length > 0);
      const c = by(root, "Mac password");
      expect(c.textContent).toContain("no login password");
      expect(actions(c).length).toBe(0);
    });

    it("shows a refused add as an error without touching the list", async () => {
      const bridge = createFakeBridge({ unlock: { ...base, enrollable: { passkey: "" } } });
      const call = bridge.call.bind(bridge);
      bridge.call = (cmd, args) => (cmd === "unlock.add" ? Promise.reject(new Error("Not approved. Nothing was changed.")) : call(cmd, args));
      const { root } = await mount("#/DUnlock", bridge);
      await waitFor(() => cards(root).length > 0);
      button(by(root, "iPhone passkey"), "Add").click();
      await waitFor(() => text(root).includes("Not approved. Nothing was changed."));
      expect(by(root, "iPhone passkey").textContent).toContain("Not added");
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

  it("marks the primary and makes another primary through unlock.primary", async () => {
    const bridge = createFakeBridge({ unlock: { ...two, primary: "touchid" } });
    const calls = withArgs(bridge);
    const { root } = await mount("#/DUnlock", bridge);
    await waitFor(() => cards(root).length > 0);
    const card = (n) => cards(root).find((c) => c.getAttribute("aria-label") === n);
    expect(card("Touch ID").textContent).toContain("Primary");
    expect(button(card("Touch ID"), "Make primary")).toBeUndefined();
    button(card("Security key"), "Make primary").click();
    await waitFor(() => card("Security key").textContent.includes("Primary"));
    expect(calls.find((c) => c.cmd === "unlock.primary").args).toEqual({ id: "fido2" });
    expect(button(card("Security key"), "Make primary")).toBeUndefined();
  });

  it("shows the rule's first method as primary when none is set", async () => {
    const bridge = createFakeBridge({ unlock: { ...two } });
    const { root } = await mount("#/DUnlock", bridge);
    await waitFor(() => cards(root).length > 0);
    const card = (n) => cards(root).find((c) => c.getAttribute("aria-label") === n);
    expect(card("Touch ID").textContent).toContain("Primary");
    expect(card("Security key").textContent).not.toContain("Primary");
    expect(button(card("Security key"), "Make primary")).toBeDefined();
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
