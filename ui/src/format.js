/** Read a field from a bridge object that may use Go or JSON names. */
export function pick(obj, ...keys) {
  if (!obj || typeof obj !== "object") return undefined;
  for (const key of keys) {
    if (Object.prototype.hasOwnProperty.call(obj, key) && obj[key] !== undefined) {
      return obj[key];
    }
  }
  return undefined;
}

export function asArray(v) {
  return Array.isArray(v) ? v : [];
}

export function vaultName(v) {
  return String(pick(v, "name", "Name") || "");
}

/** vaultLabel is what the app shows for a vault: its display name, or its
 * key when it has none. Routes, files and commands always use vaultName. */
export function vaultLabel(v) {
  return String(pick(v, "label", "Label") || "") || vaultName(v);
}

/** vaultSlug turns typed text into a vault name: lowercase letters,
 * digits and hyphens, at most 32 characters. */
export function vaultSlug(text) {
  return String(text || "")
    .toLowerCase()
    .replace(/[\s_]+/g, "-")
    .replace(/[^a-z0-9-]/g, "")
    .replace(/-{2,}/g, "-")
    .slice(0, 32);
}

/** vaultKey turns a display name into a vault key: lowercase letters,
 * digits and hyphens, starting with a letter, at most 32 characters. */
export function vaultKey(text) {
  const s = String(text || "")
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^[^a-z]+/, "")
    .replace(/-+$/, "")
    .slice(0, 32)
    .replace(/-+$/, "");
  return s;
}

export function vaultState(v) {
  return String(pick(v, "state", "State") || "locked");
}

export function pluginId(p) {
  return String(pick(p, "id", "ID") || "");
}

export function pluginName(p) {
  return String(pick(p, "name", "Name") || pluginId(p));
}

export function formatBytes(n) {
  const v = Number(n) || 0;
  if (v < 1024) return v + " B";
  if (v < 1024 * 1024) return (v / 1024).toFixed(v < 10 * 1024 ? 1 : 0) + " KB";
  return (v / (1024 * 1024)).toFixed(1) + " MB";
}

export function formatMemory(mb) {
  const n = Number(mb) || 0;
  if (n >= 1024 && n % 1024 === 0) return n / 1024 + " GB";
  if (n >= 1024) return (n / 1024).toFixed(1) + " GB";
  return n + " MB";
}

let engineOffsetMs = 0;

/** Record engine time from a bridge push so remaining time follows the engine clock. */
export function noteEngineTime(iso) {
  if (!iso) return false;
  const t = Date.parse(iso);
  if (!Number.isFinite(t)) return false;
  engineOffsetMs = t - Date.now();
  return true;
}

/** Wall clock plus the latest engine-time offset. */
export function engineNow() {
  return Date.now() + engineOffsetMs;
}

/** Clear the engine offset. Tests call this between cases. */
export function resetEngineClock() {
  engineOffsetMs = 0;
}

export function remainingMs(until, now = engineNow()) {
  if (!until) return 0;
  const t = Date.parse(until);
  if (!Number.isFinite(t)) return 0;
  return Math.max(0, t - now);
}

export function formatMSS(ms) {
  const total = Math.max(0, Math.floor(ms / 1000));
  const m = Math.floor(total / 60);
  const s = total % 60;
  return m + ":" + String(s).padStart(2, "0");
}

/** durationMs reads a Go duration ("5m0s", "1h30m0s", "15m") as
 * milliseconds; anything else is 0. */
export function durationMs(text) {
  const m = String(text || "").trim().match(/^(?:(\d+)h)?(?:(\d+)m)?(?:(\d+(?:\.\d+)?)s)?$/);
  if (!m || !(m[1] || m[2] || m[3])) return 0;
  return ((Number(m[1] || 0) * 60 + Number(m[2] || 0)) * 60 + Number(m[3] || 0)) * 1000;
}

/** ringFraction is how full a vault's ring is: time left over the vault's
 * own unlock window, so a fresh unlock is a full ring whatever the window.
 * A window longer than the setting (an app asked for more) counts as full. */
export function ringFraction(vault, now = engineNow()) {
  if (vaultState(vault) !== "open") return 0;
  const left = remainingMs(pick(vault, "openUntil", "OpenUntil", "until"), now);
  const window = durationMs(pick(vault, "unlockFor", "UnlockFor")) || 15 * 60 * 1000;
  return Math.max(0, Math.min(1, left / window));
}

/** lockingSoon is a fixed 2-minute check for callers that only know the
 * time left. Prefer vaultLockingSoon, which follows the vault's window. */
export function lockingSoon(ms) {
  return ms > 0 && ms <= 2 * 60 * 1000;
}

/** soonLeadMs is when "locking soon" starts: 20% of the unlock window or
 * 30 seconds, whichever is longer (the last minute of 5, the last 30
 * seconds of 1). The engine's reminder uses the same rule. */
export function soonLeadMs(windowMs) {
  return Math.max(windowMs / 5, 30 * 1000);
}

/** vaultLockingSoon: amber, "locks in", Keep open and the reminder. */
export function vaultLockingSoon(vault, now = engineNow()) {
  if (vaultState(vault) !== "open") return false;
  const left = remainingMs(pick(vault, "openUntil", "OpenUntil", "until"), now);
  const window = durationMs(pick(vault, "unlockFor", "UnlockFor")) || 15 * 60 * 1000;
  return left > 0 && left <= soonLeadMs(window);
}

export function vaultStatusText(vault, now = engineNow()) {
  const state = vaultState(vault);
  if (state !== "open") return "locked";
  const left = remainingMs(pick(vault, "openUntil", "OpenUntil", "until"), now);
  if (vaultLockingSoon(vault, now)) return "locks in " + formatMSS(left);
  return "open · " + formatMSS(left) + " left";
}

export function sidebarStatusText(vault, now = engineNow()) {
  const state = vaultState(vault);
  if (state !== "open") return "locked";
  const left = remainingMs(pick(vault, "openUntil", "OpenUntil", "until"), now);
  if (vaultLockingSoon(vault, now)) return "locks in " + formatMSS(left);
  return formatMSS(left) + " left";
}

export function formatClock(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return d.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
}

export function kindLabel(kind, blocked) {
  if (blocked) return "blocked";
  if (kind === "variable" || kind === "your value") return "your value";
  if (kind === "asked" || kind === "dynamic") return "asked";
  if (kind === "manual") return "yours";
  return "fixed";
}

/** ruleHost is what the person typed as host:port: a pasted https address
 * becomes its host, and a missing port is 443. "" when it is not a host
 * name or *.domain. The app checks it again. */
export function ruleHost(text) {
  const s = String(text || "").trim().toLowerCase().replace(/^https:\/\//, "").replace(/\/.*$/, "");
  const m = /^((?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*)(?::(\d{1,5}))?$/.exec(s);
  if (!m || (m[2] && (Number(m[2]) < 1 || Number(m[2]) > 65535))) return "";
  return m[1] + ":" + Number(m[2] || 443);
}

/** endsIn is a temporary rule's time left, such as "ends in 28 min". */
export function endsIn(iso, now) {
  const min = Math.ceil((new Date(iso).getTime() - now) / 60000);
  if (min <= 1) return "ends in 1 min";
  if (min < 60) return "ends in " + min + " min";
  const h = Math.floor(min / 60);
  return "ends in " + h + " h" + (min % 60 ? " " + (min % 60) + " min" : "");
}

export function repoParts(repository, path) {
  const repo = String(repository || "").replace(/^github\.com\//, "");
  const [owner, name] = repo.split("/");
  return { owner: owner || "", repo: name || "", path: path || "" };
}

// byError puts plugins that failed for the same reason together, so that a
// reason they share, such as GitHub's limit, is said once.
export function byError(failed) {
  const out = new Map();
  for (const f of failed) out.set(f.error, [...(out.get(f.error) || []), f.name || f.plugin]);
  return [...out].map(([error, names]) => ({ error, names }));
}
