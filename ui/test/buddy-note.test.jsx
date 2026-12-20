import { describe, expect, it } from "vitest";
import { mount, tick, waitFor } from "./helpers.jsx";
import { createFakeBridge } from "./fake-bridge.js";

// The app's gh.changed note shows in the buddy's bubble (when no vault is
// about to lock) and can be waved off.
describe("buddy gh note", () => {
  it("shows gh.changed and dismisses it", async () => {
    const bridge = createFakeBridge();
    const { root } = await mount("#/buddy", bridge);
    // A vault about to lock takes the bubble first; wave that off.
    const reminder = root.querySelector(".bud-bubble .bub-x");
    if (reminder) reminder.click();
    await tick();
    bridge.emit("gh.changed", { text: "gh in Terminal now uses dev's GitHub sign-in." });
    await waitFor(() => (root.textContent || "").includes("now uses dev's GitHub sign-in"));
    const note = root.querySelector(".bud-note");
    expect(note).not.toBeNull();
    expect(note.getAttribute("role")).toBe("status");
    note.querySelector(".bub-x").click();
    await tick();
    expect(root.querySelector(".bud-note")).toBeNull();
  });
});
