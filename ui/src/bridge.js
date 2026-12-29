/** UI bridge client for protocol cv.ui.v1. */

import { page, shellPost } from "./shell.js";

const DEFAULT_TIMEOUT_MS = 30000;
// Commands that wait for the person (Touch ID, a native sheet) have no
// timeout here: writing down a recovery code can take minutes, and the
// app always answers them, with a result or a cancel.
const TOUCH_CMDS = new Set([
  "setup.start",
  "vault.create",
  "vault.unlock",
  "unlock.primary",
  "vault.keepOpen",
  "vault.destroy",
  "vault.destroyAll",
  "vault.recover",
  "vault.newRecoveryCode",
  "plugin.install",
  "plugin.remove",
  "plugin.update",
  "plugin.updateAll",
  "rules.unblock",
  "rules.add",
  "settings.catalog",
  "state.trust",
  "vault.configure",
  "vault.setShells",
  "mcp.setEnabled",
  "mcp.pair",
  "system.setFileLimit",
]);

export class BridgeError extends Error {
  constructor(message) {
    super(message);
    this.name = "BridgeError";
  }
}

function parseMessage(raw) {
  if (raw == null) throw new BridgeError("empty bridge message");
  if (typeof raw === "object") return raw;
  try {
    return JSON.parse(String(raw));
  } catch {
    throw new BridgeError("invalid bridge message");
  }
}

function timeoutFor(cmd) {
  return TOUCH_CMDS.has(cmd) ? null : DEFAULT_TIMEOUT_MS;
}

export function chooseTransport(win = window) {
  if (shellPost(win)) return "webkit";
  const loc = win.location || {};
  const host = String(loc.hostname || "");
  const proto = String(loc.protocol || "");
  if (proto === "http:" && (host === "127.0.0.1" || host === "localhost")) return "websocket";
  return "none";
}

export function createBridge(options = {}) {
  const win = options.window || window;
  const timeoutMs = options.timeoutMs;
  const listeners = new Map();
  const pending = new Map();
  let nextId = 1;
  let gone = false;
  let goneReason = "";
  let transport = null;
  let socket = null;

  function emitGone(reason) {
    if (gone) return;
    gone = true;
    goneReason = reason || "The bridge is gone";
    for (const [, p] of pending) {
      clearTimeout(p.timer);
      p.reject(new BridgeError(goneReason));
    }
    pending.clear();
    const fns = listeners.get("bridge.gone") || [];
    for (const fn of fns) fn({ reason: goneReason });
  }

  function dispatch(msg) {
    if (!msg || typeof msg !== "object") return;
    if (msg.id != null && pending.has(String(msg.id))) {
      const p = pending.get(String(msg.id));
      pending.delete(String(msg.id));
      clearTimeout(p.timer);
      if (msg.ok) p.resolve(msg.result);
      else p.reject(new BridgeError(msg.error || "command failed"));
      return;
    }
    // The app is asking the person for this request: no timeout from now
    // on, however long they take. The app always answers it.
    if (msg.event === "request.waiting" && msg.data && msg.data.id != null && pending.has(String(msg.data.id))) {
      const p = pending.get(String(msg.data.id));
      clearTimeout(p.timer);
      p.timer = null;
    }
    if (msg.event) {
      const fns = listeners.get(msg.event) || [];
      for (const fn of fns) fn(msg.data);
    }
  }

  function receive(raw) {
    try {
      dispatch(parseMessage(raw));
    } catch {
      // Bad frames are ignored; a later timeout still surfaces a gone bridge.
    }
  }

  function attachWebkit() {
    win.cvReceive = (json) => receive(json);
    const post = shellPost(win);
    transport = {
      send(obj) {
        post(JSON.stringify(obj));
      },
      close() {},
    };
    // Wails holds back messages for the page until the page says this.
    post("wails:runtime:ready");
  }

  function attachSocket() {
    const WS = options.WebSocket || win.WebSocket;
    const host = win.location.host;
    const url = "ws://" + host + "/bridge";
    socket = new WS(url);
    transport = {
      send(obj) {
        if (!socket || socket.readyState !== 1) {
          throw new BridgeError("The bridge is gone");
        }
        socket.send(JSON.stringify(obj));
      },
      close() {
        if (socket) socket.close();
      },
    };
    socket.addEventListener("message", (ev) => receive(ev.data));
    socket.addEventListener("close", () => emitGone("The bridge is gone"));
    socket.addEventListener("error", () => emitGone("The bridge is gone"));
  }

  const kind = options.transport || chooseTransport(win);
  if (kind === "webkit") attachWebkit();
  else if (kind === "websocket") attachSocket();
  else emitGone("The bridge is gone");

  function call(cmd, args) {
    if (gone || !transport) {
      return Promise.reject(new BridgeError(goneReason || "The bridge is gone"));
    }
    // The app sends every answer to both windows, so a number alone would
    // let one window take the other's answer for its own.
    const id = (options.page || page) + "-" + nextId++;
    const payload = { id, cmd, args: args && typeof args === "object" ? args : {} };
    return new Promise((resolve, reject) => {
      const wait = timeoutMs != null ? timeoutMs : timeoutFor(cmd);
      const timer =
        wait == null
          ? null
          : setTimeout(() => {
              pending.delete(id);
              reject(new BridgeError("The bridge timed out"));
            }, wait);
      pending.set(id, { resolve, reject, timer });
      try {
        transport.send(payload);
      } catch (err) {
        pending.delete(id);
        clearTimeout(timer);
        emitGone("The bridge is gone");
        reject(err instanceof BridgeError ? err : new BridgeError("The bridge is gone"));
      }
    });
  }

  function on(event, fn) {
    if (!listeners.has(event)) listeners.set(event, []);
    listeners.get(event).push(fn);
    return () => {
      const list = listeners.get(event) || [];
      listeners.set(
        event,
        list.filter((x) => x !== fn)
      );
    };
  }

  function close() {
    emitGone("The bridge is gone");
    if (transport) transport.close();
  }

  function ready() {
    if (kind !== "websocket" || !socket) return Promise.resolve();
    if (socket.readyState === 1) return Promise.resolve();
    return new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new BridgeError("The bridge timed out")), timeoutMs || DEFAULT_TIMEOUT_MS);
      socket.addEventListener("open", () => {
        clearTimeout(t);
        resolve();
      });
      socket.addEventListener("error", () => {
        clearTimeout(t);
        reject(new BridgeError("The bridge is gone"));
      });
    });
  }

  return {
    call,
    on,
    close,
    ready,
    receive,
    get gone() {
      return gone;
    },
    get goneReason() {
      return goneReason;
    },
    get transport() {
      return kind;
    },
  };
}
