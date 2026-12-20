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
