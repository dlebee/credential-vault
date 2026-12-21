import { describe, expect, it, beforeEach } from "vitest";
import { mount, text, waitFor } from "./helpers.jsx";
import { createFakeBridge } from "./fake-bridge.js";
import { resetEngineClock } from "../src/format.js";
import { unlockRuleText } from "../src/screens.jsx";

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

  it("shows the global rule and says plainly what recovery cannot do yet", async () => {
    const { root } = await mount("#/DSetRecovery");
    await waitFor(() => text(root).includes("Touch ID alone"));
    expect(text(root)).toContain("Opens every vault");
    expect(text(root)).toContain("each vault still has its own key and its own lock");
    expect(text(root)).toContain("The recovery code always opens every vault on its own");
    const note = root.querySelector("[role='note']");
    expect(note && note.textContent).toContain("there is no other method to switch to yet");
  });

  it("says the move is turned off with CV_NO_MIGRATE", async () => {
    const bridge = createFakeBridge({ unlock: { ...earlier, moveOffered: false, moveDisabled: true } });
    const { root } = await mount("#/DSetRecovery", bridge);
    await waitFor(() => text(root).includes("CV_NO_MIGRATE"));
    expect(text(root)).toContain("Vaults open with Touch ID as before");
    expect(button(root, "Move now")).toBeFalsy();
    expect(text(root)).not.toContain("Move to the new unlock settings");
  });

  it("describes rules with several methods and a spare", () => {
    const methods = [
      { id: "touchid", kind: "touchid" },
      { id: "keyA", kind: "fido2" },
      { id: "keyB", kind: "fido2" },
    ];
    expect(unlockRuleText({ k: 1, slots: [["touchid"]], methods })).toBe("Touch ID alone");
    expect(unlockRuleText({ k: 2, slots: [["touchid"], ["keyA", "keyB"]], methods })).toBe("all of: Touch ID; keyA or keyB");
    expect(unlockRuleText({ k: 1, slots: [["touchid"], ["keyA"]], methods })).toBe("1 of: Touch ID; keyA");
  });
});
