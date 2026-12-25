import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { text } from "./helpers.jsx";

async function setup() {
  const { render, h } = await import("preact");
  const { DeviceCode } = await import("../src/components/components.jsx");
  const root = document.createElement("div");
  document.body.appendChild(root);
  const show = (box, code = "AB12-CD34") => render(h(DeviceCode, { url: "https://github.com/login/device", code, box }), root);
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
    show({ available: false, open: false, canGet: true, getting: true });
    show({ available: false, open: false, canGet: true, getError: "The download stopped before it finished. Check your connection and try again.", get: async () => calls.push("get") });
    expect(button().textContent).toBe("Try again: get the throwaway browser");
    expect(root.querySelector("[role=alert]").textContent).toContain("try again");
    button().click();
    await settle();
    expect(calls).toEqual(["get"]);
  });

  it("puts the failure on its own line, and never shrinks the code", async () => {
    const { root, show, button } = await setup();
    const why = "GitHub is limiting requests from your network. Try again after 8:02 PM.";
    show({ available: false, open: false, canGet: true, getting: true });
    show({ available: false, open: false, canGet: true, getError: why, get: async () => {} });
    const row = root.querySelector(".cv-device > .code-row");
    const alert = row.querySelector("[role=alert]");
    expect(alert.textContent).toBe(why);
    expect([...row.children].map((n) => n.className)).toEqual(["code-large", "btn q s", "btn q s", "cv-text error"]);
    expect(button().disabled).toBe(false);
    // happy-dom has no layout engine, so check the rules that place them.
    const css = readFileSync(process.cwd() + "/src/styles.css", "utf8");
    expect(css).toMatch(/\.cv-device \.code-row \{[^}]*flex-wrap: wrap;/);
    expect(css).toMatch(/\.cv-device \.code-row > \.code-large \{[^}]*flex: none;/);
    expect(css).toMatch(/\.cv-device \.code-row > \.btn \{[^}]*flex: none;/);
    expect(css).toMatch(/\.cv-device \.code-row > \.cv-text \{[^}]*flex: 0 0 100%;/);
  });

  it("starts a new code with a clean button, without the old error", async () => {
    const { root, show, button } = await setup();
    const alert = () => root.querySelector("[role=alert]");
    const failed = { available: false, open: false, canGet: true, getError: "it failed", get: async () => {} };
    // A failure from an earlier sign-in, already there or loaded a moment later.
    show({ available: false, open: false, canGet: true, getError: "" });
    show(failed);
    expect(alert()).toBeNull();
    expect(button().textContent).toBe("Open in a throwaway browser");
    // It fails under this code: shown, and kept while the code stays.
    show({ ...failed, getError: "", getting: true });
    show(failed);
    show(failed);
    expect(alert().textContent).toBe("it failed");
    // A new code: clean again. A retry that fails the same way is shown.
    show(failed, "EF56-GH78");
    expect(alert()).toBeNull();
    expect(button().textContent).toBe("Open in a throwaway browser");
    button().click();
    await settle();
    show(failed, "EF56-GH78");
    expect(alert().textContent).toBe("it failed");
    // The same for a box that did not open.
    const broken = { available: true, open: false, openFor: async () => Promise.reject(new Error("no box")) };
    show(broken, "EF56-GH78");
    button().click();
    await settle();
    await settle();
    expect(alert().textContent).toBe("no box");
    show(broken, "JK90-LM12");
    expect(alert()).toBeNull();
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

describe("throwaway browser download over a token sign-in", () => {
  it("shows progress, then an error only for a download seen there", async () => {
    const { render, h } = await import("preact");
    const { BoxGetting } = await import("../src/components/components.jsx");
    const root = document.createElement("div");
    const token = { stack: [{ button: { id: "x", label: "Create one in a throwaway browser" } }] };
    const show = (box, view = token) => render(h(BoxGetting, { box, view }), root);
    show({ available: false, getError: "An old error." });
    expect(text(root)).toBe("");
    show({ available: false, getting: true, done: 34_000_000, total: 340_000_000 });
    expect(text(root)).toBe("Getting the throwaway browser (34 MB of 340 MB). It opens when it is ready.");
    show({ available: false, getting: true }, { deviceCode: { code: "AB12" } });
    expect(text(root)).toBe("");
    show({ available: false, getError: "The download stopped." });
    expect(text(root)).toBe("The download stopped.");
    show({ available: true, getError: "" });
    expect(text(root)).toBe("");
  });
});
