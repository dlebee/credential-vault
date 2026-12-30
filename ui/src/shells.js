/** Vault shells: one xterm.js terminal per open shell, kept alive across
 * tab switches. The page only attaches and detaches each terminal's
 * element; the shell itself runs in the vault. */
import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import { WebglAddon } from "@xterm/addon-webgl";

const shells = new Map(); // key vault/id -> entry
const listeners = new Set();
let wired = null;

function key(vault, id) {
  return vault + "/" + id;
}

function notify() {
  for (const fn of listeners) fn();
}

/** bytesToBase64 encodes a Uint8Array. */
export function bytesToBase64(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  }
  return btoa(s);
}

/** base64ToBytes decodes to a Uint8Array. */
export function base64ToBytes(b64) {
  const s = atob(String(b64 || ""));
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

// The most typed bytes that go to the app in one call. It takes 256 KB.
const maxInput = 64 << 10;

/** inOrder returns a function that hands typed bytes to send, one call at a
 * time. The app works on several commands at once, so two calls under way
 * together could swap letters. What is typed meanwhile goes in the next call. */
export function inOrder(send) {
  const waiting = [];
  let busy = false;
  return async (bytes) => {
    for (let i = 0; i < bytes.length; i += maxInput) waiting.push(bytes.subarray(i, i + maxInput));
    if (busy) return;
    busy = true;
    while (waiting.length) {
      const next = new Uint8Array(maxInput);
      let size = 0;
      while (waiting.length && size + waiting[0].length <= maxInput) {
        next.set(waiting[0], size);
        size += waiting.shift().length;
      }
      try {
        await send(next.subarray(0, size));
      } catch {
        /* the shell ended */
      }
    }
    busy = false;
  };
}

function theme() {
  const css = getComputedStyle(document.documentElement);
  const v = (name, fallback) => (css.getPropertyValue(name) || "").trim() || fallback;
  return {
    background: v("--terminal-bg", v("--bg", "#0f1115")),
    foreground: v("--terminal-ink", v("--ink", "#e6e8eb")),
    cursor: v("--accent", "#7ed6a0"),
    selectionBackground: "rgba(126, 214, 160, 0.3)",
  };
}

/** wire subscribes once to the bridge's shell events. */
export function wire(bridge) {
  if (wired === bridge) return;
  wired = bridge;
  bridge.on("shell.output", (d) => {
    const e = d && shells.get(key(d.vault, d.id));
    if (e) e.term.write(base64ToBytes(d.data));
  });
  bridge.on("shell.exit", (d) => {
    const e = d && shells.get(key(d.vault, d.id));
    if (!e || e.ended) return;
    e.ended = true;
    e.term.write("\r\n\x1b[2m[shell ended]\x1b[0m\r\n");
    notify();
  });
  bridge.on("vault.changed", (d) => {
    // A locked or destroyed vault has no shells left.
    if (!d || !d.state || d.state === "open" || d.state === "listed" || d.state === "configured") return;
    for (const e of list(d.vault)) remove(d.vault, e.id);
  });
}

/** open starts a shell in the vault and returns its entry. */
export async function open(bridge, vault) {
  wire(bridge);
  const term = new Terminal({
    cursorBlink: true,
    fontFamily: 'ui-monospace, "SF Mono", Menlo, monospace',
    fontSize: 11.5,
    lineHeight: 1.05,
    scrollback: 5000,
    theme: theme(),
    allowProposedApi: false,
    // An accessible copy of the screen for screen readers.
    screenReaderMode: true,
  });
  const fit = new FitAddon();
  term.loadAddon(fit);
  const el = document.createElement("div");
  el.className = "shell-term";
  const res = await bridge.call("shell.open", { vault, cols: term.cols, rows: term.rows });
  const id = res.id;
  const entry = { vault, id, term, fit, el, ended: false, opened: false, n: 0 };
  entry.n = ++counter;
  shells.set(key(vault, id), entry);
  const enc = new TextEncoder();
  const type = inOrder((bytes) => {
    if (!entry.ended) return bridge.call("shell.input", { vault, id, data: bytesToBase64(bytes) });
  });
  term.onData((data) => type(enc.encode(data)));
  term.onResize(({ cols, rows }) => {
    if (entry.ended) return;
    bridge.call("shell.resize", { vault, id, cols, rows }).catch(() => {});
  });
  notify();
  return entry;
}

let counter = 0;

/** attach puts a shell's terminal into host and sizes it. */
export function attach(entry, host) {
  if (!entry || !host) return;
  host.replaceChildren(entry.el);
  if (!entry.opened) {
    entry.opened = true;
    entry.term.open(entry.el);
    try {
      // Drawn on a canvas: the page's style rules forbid the injected
      // styles the default renderer needs.
      entry.term.loadAddon(new WebglAddon());
    } catch {
      /* the default renderer stays */
    }
  }
  try {
    entry.fit.fit();
  } catch {
    /* not laid out yet */
  }
  entry.term.focus();
}

/** refit resizes the visible terminal to its host. */
export function refit(entry) {
  if (!entry || !entry.opened) return;
  try {
    entry.fit.fit();
  } catch {
    /* ignore */
  }
}

/** close ends a shell and forgets its terminal. */
export function close(bridge, vault, id) {
  const e = shells.get(key(vault, id));
  if (e && !e.ended) bridge.call("shell.close", { vault, id }).catch(() => {});
  remove(vault, id);
}

function remove(vault, id) {
  const e = shells.get(key(vault, id));
  if (!e) return;
  shells.delete(key(vault, id));
  try {
    e.term.dispose();
  } catch {
    /* ignore */
  }
  e.el.remove();
  notify();
}

/** list returns the vault's shells, oldest first. */
export function list(vault) {
  return [...shells.values()].filter((e) => e.vault === vault).sort((a, b) => a.n - b.n);
}

/** subscribe calls fn whenever the set of shells changes. */
export function subscribe(fn) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}
