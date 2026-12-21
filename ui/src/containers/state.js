import { useState } from "preact/hooks";
import { plainError } from "../errors.js";

/** Per-screen error, busy label and loading flag. Unmounting the screen drops them. */
export function useScreenState() {
  const [error, setError] = useState("");
  const [busy, setBusy] = useState("");
  const [loading, setLoading] = useState(false);

  function fail(err) {
    const text = plainError((err && err.message) || err || "failed");
    setError(text);
    return text;
  }

  async function run(label, fn, opts = {}) {
    setBusy(label || "busy");
    setError("");
    if (opts.touchId && opts.onTouchId) opts.onTouchId(true);
    try {
      return await fn();
    } catch (err) {
      fail(err);
      if (opts.rethrow) throw err;
      return undefined;
    } finally {
      setBusy("");
      if (opts.touchId && opts.onTouchId) opts.onTouchId(false);
    }
  }

  return {
    error,
    setError,
    busy,
    setBusy,
    loading,
    setLoading,
    fail,
    run,
    dismiss: () => setError(""),
  };
}

// Unlock errors handed from one screen to another. The All vaults list goes
// to the vault page as soon as Touch ID approves; an unlock that fails after
// that (a refused file, a VM that does not start) would otherwise be shown on
// a screen that is gone. The vault page takes it from here.
const handed = new Map();
const handedListeners = new Set();

/** handVaultError leaves an error for the vault page of name. */
export function handVaultError(name, text) {
  handed.set(name, text);
  for (const fn of handedListeners) fn(name);
}

/** takeVaultError returns and clears the error left for name, if any. */
export function takeVaultError(name) {
  const text = handed.get(name) || "";
  handed.delete(name);
  return text;
}

/** onVaultErrorHanded calls fn(name) whenever an error is handed; returns the
 * function that stops it. */
export function onVaultErrorHanded(fn) {
  handedListeners.add(fn);
  return () => handedListeners.delete(fn);
}
