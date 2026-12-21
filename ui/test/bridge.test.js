import { describe, expect, it, vi } from "vitest";
import { chooseTransport, createBridge } from "../src/bridge.js";

describe("bridge client", () => {
  it("chooses webkit when the message handler exists", () => {
    const win = {
      webkit: { messageHandlers: { cv: { postMessage() {} } } },
      location: { protocol: "cv:", hostname: "app" },
    };
    expect(chooseTransport(win)).toBe("webkit");
  });

  it("chooses websocket on http 127.0.0.1", () => {
    const win = { location: { protocol: "http:", hostname: "127.0.0.1", host: "127.0.0.1:9" } };
    expect(chooseTransport(win)).toBe("websocket");
  });

  it("calls through a fake webkit handler and receives cvReceive", async () => {
    const sent = [];
    const win = {
      webkit: {
        messageHandlers: {
          cv: {
            postMessage(obj) {
              sent.push(obj);
              queueMicrotask(() => win.cvReceive(JSON.stringify({ id: obj.id, ok: true, result: { vaults: [] } })));
            },
          },
        },
      },
      location: { protocol: "cv:", hostname: "app" },
    };
    const bridge = createBridge({ window: win, transport: "webkit", timeoutMs: 500 });
    const result = await bridge.call("vault.list", {});
    expect(sent[0].cmd).toBe("vault.list");
    expect(result).toEqual({ vaults: [] });
    let seen = null;
    bridge.on("vault.changed", (d) => {
      seen = d;
    });
    win.cvReceive({ event: "vault.changed", data: { vault: "prod", state: "open" } });
    expect(seen.vault).toBe("prod");
  });

  it("calls through a fake WebSocket", async () => {
    class FakeWS {
      constructor(url) {
        this.url = url;
        this.readyState = 1;
        this.listeners = {};
        FakeWS.last = this;
      }
      addEventListener(name, fn) {
        this.listeners[name] = this.listeners[name] || [];
        this.listeners[name].push(fn);
      }
      send(data) {
        const msg = JSON.parse(data);
        queueMicrotask(() => {
          for (const fn of this.listeners.message || []) {
            fn({ data: JSON.stringify({ id: msg.id, ok: true, result: { plugins: [] } }) });
          }
        });
      }
      close() {
        this.readyState = 3;
      }
    }
    const win = {
      location: { protocol: "http:", hostname: "127.0.0.1", host: "127.0.0.1:4173" },
      WebSocket: FakeWS,
    };
    const bridge = createBridge({ window: win, transport: "websocket", WebSocket: FakeWS, timeoutMs: 500 });
    expect(FakeWS.last.url).toBe("ws://127.0.0.1:4173/bridge");
    const result = await bridge.call("plugin.catalog", {});
    expect(result).toEqual({ plugins: [] });
  });

  it("times out and reports a gone bridge", async () => {
    const win = {
      webkit: { messageHandlers: { cv: { postMessage() {} } } },
      location: { protocol: "cv:", hostname: "app" },
    };
    const bridge = createBridge({ window: win, transport: "webkit", timeoutMs: 30 });
    await expect(bridge.call("vault.list", {})).rejects.toThrow(/timed out/);
    bridge.close();
    await expect(bridge.call("vault.list", {})).rejects.toThrow(/gone/);
  });

  it("stops a command's timeout once the app says it is asking the person", async () => {
    vi.useFakeTimers();
    try {
      const sent = [];
      const win = {
        webkit: { messageHandlers: { cv: { postMessage(obj) { sent.push(obj.id); } } } },
        location: { protocol: "cv:", hostname: "app" },
      };
      const bridge = createBridge({ window: win, transport: "webkit" });
      // plugin.event has the 30 s limit; this one prompts (kubelogin, add clusters).
      let result = null;
      const asked = bridge.call("plugin.event", {}).then((r) => (result = r));
      // Another command that never prompts still times out.
      const plain = bridge.call("plugin.catalog", {});
      const plainFailed = expect(plain).rejects.toThrow(/timed out/);
      win.cvReceive({ event: "request.waiting", data: { id: sent[0] } });
      await vi.advanceTimersByTimeAsync(40 * 1000);
      await plainFailed;
      expect(result).toBe(null);
      win.cvReceive({ id: sent[0], ok: true, result: { done: true } });
      await asked;
      expect(result).toEqual({ done: true });
    } finally {
      vi.useRealTimers();
    }
  });

  it("never times out a command that waits for the person", async () => {
    vi.useFakeTimers();
    try {
      let sentId = null;
      const win = {
        webkit: { messageHandlers: { cv: { postMessage(obj) { sentId = obj.id; } } } },
        location: { protocol: "cv:", hostname: "app" },
      };
      const bridge = createBridge({ window: win, transport: "webkit" });
      let settled = false;
      const p = bridge.call("setup.start", {}).then(() => { settled = true; });
      await vi.advanceTimersByTimeAsync(10 * 60 * 1000);
      expect(settled).toBe(false);
      win.cvReceive({ id: sentId, ok: true, result: { done: true } });
      await p;
      expect(settled).toBe(true);
    } finally {
      vi.useRealTimers();
    }
  });
});
