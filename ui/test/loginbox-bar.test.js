// The bar the throwaway browser pins on top of every page.
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, describe, expect, it } from "vitest";

const bar = readFileSync(resolve(__dirname, "../../apps/macos/images/loginbox/guest/cvbanner/banner.js"), "utf8");

// Runs the bar's script as on a page of hostname and returns its root.
function show(hostname, cfg) {
  let root;
  const attach = Element.prototype.attachShadow;
  Element.prototype.attachShadow = function (init) {
    return (root = attach.call(this, init));
  };
  try {
    window.__cvLogin = cfg;
    new Function("location", "chrome", bar)({ hostname }, { runtime: { sendMessage() {} } });
  } finally {
    Element.prototype.attachShadow = attach;
  }
  return root;
}

afterEach(() => {
  document.getElementById("cv-login-banner")?.remove();
  delete window.__cvLogin;
});

describe("the throwaway browser's bar", () => {
  it.each([
    ["token", { mode: "token", label: "Linode" }],
    ["device", { mode: "device", code: "ABCD-1234" }],
  ])("shows the host of the page it is on in %s mode", (_mode, cfg) => {
    expect(show("evil.example", cfg).querySelector(".site").textContent).toBe("evil.example");
  });

  it("keeps the end of a long host", () => {
    const got = show("github.com." + "a".repeat(60) + ".evil.example", { mode: "token" }).querySelector(".site").textContent;
    expect(got.startsWith("…")).toBe(true);
    expect(got.endsWith(".evil.example")).toBe(true);
    expect(got).toHaveLength(41);
  });
});
