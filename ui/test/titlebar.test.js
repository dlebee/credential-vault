import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { titlebarMouseDown } from "../src/ui.jsx";
import { body } from "./shell.js";

function press(target, opts = {}) {
  let prevented = false;
  titlebarMouseDown({
    button: opts.button ?? 0,
    detail: opts.detail ?? 1,
    target,
    preventDefault() {
      prevented = true;
    },
  });
  return prevented;
}

describe("titlebarMouseDown", () => {
  let sent;
  let bar;

  beforeEach(() => {
    sent = [];
    window.webkit = { messageHandlers: { external: { postMessage: (m) => sent.push(body(m)) } } };
    document.body.innerHTML = '<header class="topbar"><a href="#/x"><span>Settings</span></a><button>b</button><div class="gap"></div></header>';
    bar = document.querySelector(".topbar");
  });

  afterEach(() => {
    delete window.webkit;
  });

  it("drags the window from an empty part of the bar", () => {
    expect(press(bar)).toBe(true);
    expect(press(bar.querySelector(".gap"))).toBe(true);
    expect(sent).toEqual(["wails:drag", "wails:drag"]);
  });

  it("zooms on a double-click", () => {
    press(bar, { detail: 2 });
    expect(sent).toEqual(["wails:drag:doubleclick"]);
  });

  it("leaves links, buttons and other mouse buttons alone", () => {
    expect(press(bar.querySelector("a span"))).toBe(false);
    expect(press(bar.querySelector("button"))).toBe(false);
    expect(press(bar, { button: 2 })).toBe(false);
    expect(sent).toEqual([]);
  });

  it("does nothing outside the app", () => {
    delete window.webkit;
    expect(press(bar)).toBe(false);
  });
});

import { applyAppearance } from "../src/errors.js";

describe("applyAppearance tells the Mac window its theme", () => {
  function fakeWin(prefersLight, withHandler = true) {
    const sent = [];
    const win = {
      document: { documentElement: { dataset: {} } },
      matchMedia: () => ({ matches: prefersLight }),
    };
    if (withHandler) win.webkit = { messageHandlers: { external: { postMessage: (m) => sent.push(body(m)) } } };
    return { win, sent };
  }

  it("posts the theme the user picked", () => {
    const a = fakeWin(true);
    expect(applyAppearance("light", a.win)).toBe("light");
    expect(applyAppearance("dark", a.win)).toBe("dark");
    expect(a.sent).toEqual(["theme:light", "theme:dark"]);
  });

  it("marks Match the Mac, with how it resolved", () => {
    const light = fakeWin(true);
    expect(applyAppearance("system", light.win)).toBe("light");
    const dark = fakeWin(false);
    expect(applyAppearance("system", dark.win)).toBe("dark");
    expect(light.sent).toEqual(["theme:system:light"]);
    expect(dark.sent).toEqual(["theme:system:dark"]);
    expect(light.win.document.documentElement.dataset.theme).toBe("light");
  });

  it("only ever posts one of the four allowed strings", () => {
    const a = fakeWin(false);
    applyAppearance("purple", a.win);
    applyAppearance(undefined, a.win);
    expect(a.sent).toEqual(["theme:dark", "theme:dark"]);
  });

  it("works without the Mac app", () => {
    const a = fakeWin(true, false);
    expect(applyAppearance("light", a.win)).toBe("light");
    expect(a.sent).toEqual([]);
  });
});
