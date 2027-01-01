import { describe, expect, it } from "vitest";
import { mount, waitFor } from "./helpers.jsx";
import { createFakeBridge } from "./fake-bridge.js";

const OPEN_FOR = 10 * 60 * 1000;

async function buddy(names, open) {
  const bridge = createFakeBridge();
  const base = bridge.state.vaults[0];
  const until = new Date(Date.now() + OPEN_FOR).toISOString();
  bridge.state.vaults = names.map((name) => ({ ...base, name, label: "", state: open.includes(name) ? "open" : "locked", openUntil: open.includes(name) ? until : "" }));
  const { root } = await mount("#/buddy", bridge);
  await waitFor(() => root.querySelector(".bud-more") || root.querySelectorAll(".dial").length === names.length);
  return { bridge, root, dials: () => [...root.querySelectorAll(".dial-name")].map((d) => d.textContent.trim().toLowerCase()), more: () => root.querySelector(".bud-more") };
}

describe("buddy with many vaults", () => {
  it("shows every vault up to three, with no count", async () => {
    const b = await buddy(["one", "two", "three"], ["one"]);
    expect(b.dials()).toEqual(["one", "two", "three"]);
    expect(b.more()).toBeNull();
  });

  it("shows the open ones and a count, and the count opens the grid", async () => {
    const names = ["one", "two", "three", "four", "five"];
    const b = await buddy(names, ["two"]);
    expect(b.dials()).toEqual(["two"]);
    expect(b.more().textContent).toBe("+4locked");
    b.more().click();
    await waitFor(() => b.root.querySelector(".buddy.wide"));
    expect(b.dials()).toEqual(names);
    expect(b.more()).toBeNull();
    b.root.querySelector(".bud-fold").click();
    await waitFor(() => b.more());
    expect(b.dials()).toEqual(["two"]);
  });

  it("folds when a vault opens, and stays when one locks", async () => {
    const b = await buddy(["one", "two", "three", "four"], ["one", "two"]);
    b.more().click();
    await waitFor(() => b.root.querySelector(".buddy.wide"));
    b.root.querySelector('button[title="Lock one"]').click();
    await waitFor(() => b.root.querySelector('button[title="Unlock one"]:not([disabled])'));
    expect(b.root.querySelector(".buddy.wide")).not.toBeNull();
    b.root.querySelector('button[title="Unlock three"]').click();
    await waitFor(() => b.more());
    expect(b.dials()).toEqual(["two", "three"]);
  });

  it("shows a locked vault in the pill while an app asks for it", async () => {
    const b = await buddy(["one", "two", "three", "four"], []);
    expect(b.dials()).toEqual([]);
    b.bridge.emit("approval.pending", { vault: "three", app: "Claude Code", reason: "unlock" });
    await waitFor(() => b.dials().length === 1);
    expect(b.dials()).toEqual(["three"]);
  });

  it("still opens the grid when all of them are open", async () => {
    const names = ["one", "two", "three", "four"];
    const b = await buddy(names, names);
    expect(b.more().textContent).toBe("4all");
    b.more().click();
    await waitFor(() => b.root.querySelector(".buddy.wide"));
  });
});
