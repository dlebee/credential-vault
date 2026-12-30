import { describe, expect, it } from "vitest";
import { inOrder } from "../src/shells.js";

const enc = new TextEncoder();
const dec = new TextDecoder();
const settle = () => new Promise((r) => setTimeout(r, 0));

describe("typing in a vault's shell", () => {
  it("has one call under way, and sends what was typed meanwhile next", async () => {
    const calls = [];
    const type = inOrder((bytes) => new Promise((done) => calls.push({ text: dec.decode(bytes), done })));
    for (const c of "echo") type(enc.encode(c));
    await settle();
    expect(calls.map((c) => c.text)).toEqual(["e"]);
    calls[0].done();
    await settle();
    expect(calls.map((c) => c.text)).toEqual(["e", "cho"]);
    calls[1].done();
    await settle();
    type(enc.encode("!"));
    await settle();
    expect(calls.map((c) => c.text)).toEqual(["e", "cho", "!"]);
  });

  it("goes on after a call that failed", async () => {
    const got = [];
    const type = inOrder(async (bytes) => {
      got.push(dec.decode(bytes));
      if (got.length === 1) throw new Error("no");
    });
    type(enc.encode("a"));
    type(enc.encode("b"));
    await settle();
    expect(got).toEqual(["a", "b"]);
  });

  it("splits a long paste and keeps all of it", async () => {
    const sizes = [];
    let all = "";
    const text = "0123456789".repeat(20000);
    inOrder(async (bytes) => {
      sizes.push(bytes.length);
      all += dec.decode(bytes);
    })(enc.encode(text));
    await settle();
    await settle();
    expect(Math.max(...sizes)).toBeLessThanOrEqual(64 << 10);
    expect(all).toBe(text);
  });
});
