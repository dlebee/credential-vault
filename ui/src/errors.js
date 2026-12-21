/** Map engine/bridge errors to the sentences the UI shows. */

export const FINGERPRINT_ERROR =
  "Your fingerprints changed, so Touch ID can no longer open your vaults. Use Recover vaults with your recovery code (Settings, Recovery).";

export const WRONG_CODE_ERROR = "That recovery code does not match this Mac.";

/** The bridge's NoTouchIDMessage (core/bridge/decode.go): no sensor, none
 * paired or no fingerprint enrolled. It mentions fingerprints, so it is
 * matched first and never turned into FINGERPRINT_ERROR. */
// prettier-ignore
export const NO_TOUCH_ID_ERROR = "Touch ID isn't available on this Mac: there is no sensor, none is paired, or no fingerprint is set up. Nothing was changed. Touch ID is the only unlock method for now, so this can't finish on this Mac until Touch ID works. Your recovery code stays valid.";

export function plainError(message) {
  const s = String(message || "");
  if (!s) return "failed";
  if (s === FINGERPRINT_ERROR || s === WRONG_CODE_ERROR || s === NO_TOUCH_ID_ERROR) return s;
  if (/touch id (isn't|is not) available/i.test(s)) return s;
  if (/fingerprint|key invalidated|enrolment changed|enrollment changed|ErrKeyInvalidated/i.test(s)) {
    return FINGERPRINT_ERROR;
  }
  if (
    /recovery code is not the one for this Mac/i.test(s) ||
    /wrong recovery code/i.test(s) ||
    /ErrWrongCode/i.test(s) ||
    (/recovery code/i.test(s) && /does not match|not the one/i.test(s))
  ) {
    return WRONG_CODE_ERROR;
  }
  if (/invalid vault name/i.test(s)) {
    return "Use lowercase letters, numbers and hyphens for the vault name, starting with a letter.";
  }
  if (/setup: .*already exists/i.test(s)) {
    return "Setup is already done on this Mac.";
  }
  if (/vault already exists/i.test(s)) {
    return "A vault with that name already exists.";
  }
  return s;
}

export function isFingerprintError(message) {
  return plainError(message) === FINGERPRINT_ERROR;
}

/** Turn a Go duration string ("15m0s", "1h0m0s") into the short UI value ("15m", "1h"). */
export function normalizeDuration(raw, fallback = "15m") {
  const s = String(raw || "").trim();
  if (!s) return fallback;
  const go = s.match(/^(?:(\d+)h)?(?:(\d+)m)?(?:(\d+(?:\.\d+)?)s)?$/);
  if (go && (go[1] || go[2] || go[3])) {
    const hours = Number(go[1] || 0);
    const mins = Number(go[2] || 0);
    const secs = Number(go[3] || 0);
    if (secs === 0 && hours && !mins) return hours + "h";
    if (secs === 0 && !hours && mins) return mins + "m";
    if (secs === 0 && hours && mins) return hours * 60 + mins + "m";
  }
  return s;
}

export function withStoredOption(options, value, label) {
  const list = Array.isArray(options) ? options.slice() : [];
  const v = String(value);
  if (!v || list.some((opt) => String(opt.value) === v)) return list;
  list.push({ value: v, label: label || v });
  return list;
}

export function keepOpenAdds(settings) {
  const b = (settings && settings.buddy) || {};
  return normalizeDuration(b.keepOpenAdds || "15m", "15m");
}

/** keepOpenLabel is the Keep open button text. Keep open restarts the
 * vault's own unlock window, so the label names no duration. */
export function keepOpenLabel() {
  return "Keep open";
}

export function keepOpenLabelFor(duration) {
  const d = normalizeDuration(duration || "15m", "15m");
  if (d === "1h" || d === "60m") return "Keep open 1 hour";
  if (d === "5m") return "Keep open 5 min";
  if (d === "15m") return "Keep open 15 min";
  const m = d.match(/^(\d+)m$/);
  if (m) return "Keep open " + m[1] + " min";
  const h = d.match(/^(\d+)h$/);
  if (h) return "Keep open " + h[1] + (h[1] === "1" ? " hour" : " hours");
  return "Keep open";
}

export function applyAppearance(appearance, win = typeof window !== "undefined" ? window : null) {
  if (!win || !win.document) return "dark";
  const pref = appearance || "dark";
  let theme = pref;
  if (pref === "system") {
    const light = win.matchMedia && win.matchMedia("(prefers-color-scheme: light)").matches;
    theme = light ? "light" : "dark";
  }
  if (theme !== "light" && theme !== "dark") theme = "dark";
  win.document.documentElement.dataset.theme = theme;
  // The Mac app matches its window (title bar area, resize background) to
  // the theme. "Match the Mac" says so, so the window keeps following the
  // system and prefers-color-scheme keeps seeing the real appearance.
  const h = win.webkit && win.webkit.messageHandlers && win.webkit.messageHandlers.cvwin;
  if (h) h.postMessage("theme:" + (pref === "system" ? "system:" : "") + theme);
  return theme;
}
