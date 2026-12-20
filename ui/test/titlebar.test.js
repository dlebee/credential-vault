import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { titlebarMouseDown } from "../src/ui.jsx";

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
    window.webkit = { messageHandlers: { cvwin: { postMessage: (m) => sent.push(m) } } };
    document.body.innerHTML = '<header class="topbar"><a href="#/x"><span>Settings</span></a><button>b</button><div class="gap"></div></header>';
    bar = document.querySelector(".topbar");
  });

  afterEach(() => {
    delete window.webkit;
  });

  it("drags the window from an empty part of the bar", () => {
    expect(press(bar)).toBe(true);
    expect(press(bar.querySelector(".gap"))).toBe(true);
    expect(sent).toEqual(["dragMain", "dragMain"]);
  });

  it("zooms on a double-click", () => {
    press(bar, { detail: 2 });
    expect(sent).toEqual(["titlebarDoubleClick"]);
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
