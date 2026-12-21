import { describe, expect, it } from "vitest";
import { text } from "./helpers.jsx";

async function setup() {
  const { render, h } = await import("preact");
  const { DeviceCode } = await import("../src/components/components.jsx");
  const root = document.createElement("div");
  document.body.appendChild(root);
  const show = (box) => render(h(DeviceCode, { url: "https://github.com/login/device", code: "AB12-CD34", box }), root);
  const button = () => [...root.querySelectorAll("button")].find((b) => /throwaway/.test(b.textContent));
  return { root, show, button };
}

const settle = () => new Promise((r) => setTimeout(r, 0));

describe("throwaway login box button", () => {
  it("never rests on 'not installed': the first click gets the image, then opens", async () => {
    const { root, show, button } = await setup();
    show(undefined);
    expect(button()).toBeUndefined();
    const calls = [];
    let state = { available: false, open: false, canGet: true };
    const box = () => ({
      ...state,
      get: async () => {
        calls.push(["get"]);
        state = { ...state, getting: true, done: 0, total: 1_100_000_000 };
      },
      openFor: async (url, code) => calls.push(["open", url, code]),
      close: async () => calls.push(["close"]),
    });
    show(box());
    expect(text(root)).not.toContain("not installed");
    expect(button().disabled).toBe(false);
    expect(button().textContent).toBe("Open in a throwaway browser");
    button().click();
    await settle();
    expect(calls).toEqual([["get"]]);
    // Progress in the button.
    state = { ...state, getting: true, done: 340_000_000, total: 1_100_000_000 };
    show(box());
    expect(button().textContent).toBe("Getting the throwaway browser… 340 MB of 1.1 GB");
    expect(button().disabled).toBe(true);
    // Done: it opens the box that was asked for.
    state = { available: true, open: false, canGet: true, done: 1_100_000_000, total: 1_100_000_000 };
    show(box());
    await settle();
    await settle();
    expect(calls[1]).toEqual(["open", "https://github.com/login/device", "AB12-CD34"]);
    // The usual routes stay: the link and Copy.
    expect(root.querySelector("a").getAttribute("href")).toBe("https://github.com/login/device");
    expect(text(root)).toContain("Copy");
  });

  it("offers a retry when getting the image failed", async () => {
    const { root, show, button } = await setup();
    const calls = [];
    show({ available: false, open: false, canGet: true, getError: "The download stopped before it finished. Check your connection and try again.", get: async () => calls.push("get") });
    expect(button().textContent).toBe("Try again: get the throwaway browser");
    expect(root.querySelector("[role=alert]").textContent).toContain("try again");
    button().click();
    await settle();
    expect(calls).toEqual(["get"]);
  });

  it("in a dev build without a local image, says how to build it", async () => {
    const { root, show, button } = await setup();
    show({ available: false, open: false, canGet: false });
    expect(button().disabled).toBe(true);
    expect(text(root)).toContain("locally built throwaway browser");
  });

  it("opens the box with the page and the code, and closes it", async () => {
    const { show, button } = await setup();
    const calls = [];
    const box = {
      available: true,
      open: false,
      openFor: async (url, code) => calls.push(["open", url, code]),
      close: async () => calls.push(["close"]),
    };
    show(box);
    expect(button().textContent).toBe("Open in a throwaway browser");
    button().click();
    await settle();
    expect(calls).toEqual([["open", "https://github.com/login/device", "AB12-CD34"]]);
    show({ ...box, open: true });
    expect(button().textContent).toBe("Close the throwaway browser");
    button().click();
    await settle();
    expect(calls[1]).toEqual(["close"]);
  });

  it("shows why the box did not open", async () => {
    const { root, show, button } = await setup();
    show({ available: true, open: false, openFor: async () => Promise.reject(new Error("the throwaway browser is not installed")) });
    button().click();
    await settle();
    await settle();
    expect(root.querySelector("[role=alert]").textContent).toContain("not installed");
  });
});

describe("loginBoxFor", () => {
  it("is open only for the box's vault and plugin, and opens with a title", async () => {
    const { loginBoxFor } = await import("../src/containers/vault.jsx");
    const calls = [];
    const bridge = { call: async (cmd, args) => (calls.push([cmd, args]), { available: true, open: true, vault: "work", plugin: "github-cli" }) };
    let state = null;
    const plugins = [{ id: "github-cli", name: "GitHub CLI" }];
    const box = { available: true, open: true, vault: "work", plugin: "github-cli" };
    expect(loginBoxFor(bridge, box, (s) => (state = s), { name: "work" }, plugins, "github-cli").open).toBe(true);
    expect(loginBoxFor(bridge, box, () => {}, { name: "work" }, plugins, "azure-cli").open).toBe(false);
    expect(loginBoxFor(bridge, box, () => {}, { name: "home" }, plugins, "github-cli").open).toBe(false);
    const lb = loginBoxFor(bridge, { available: true, open: false }, (s) => (state = s), { name: "work" }, plugins, "github-cli");
    await lb.openFor("https://github.com/login/device", "AB12-CD34");
    expect(calls[0]).toEqual([
      "loginbox.open",
      { vault: "work", plugin: "github-cli", url: "https://github.com/login/device", code: "AB12-CD34", title: "GitHub CLI sign-in" },
    ]);
    expect(state.open).toBe(true);
    await lb.close();
    expect(calls[1]).toEqual(["loginbox.close", {}]);
  });
});
