import { ErrorBox } from "./ui.jsx";

const fmt = (n) => Number(n || 0).toLocaleString("en-US");

/** FileLimitSection is the Settings → General section that raises macOS's
 * open-file limit (launchd's maxfiles), which Apple's VM process uses. */
export function FileLimitSection({ state, busy, error, onDismissError, onSet }) {
  if (!state) return null;
  const soft = Number(state.soft || 0);
  const rec = Number(state.recommended || 10240);
  const def = Number(state.default || 256);
  const raised = soft > def;
  const low = soft < rec;
  let status;
  if (!raised) {
    status = "macOS lets each new program open " + fmt(soft) + " files (its default).";
  } else if (state.always) {
    status = "Raised to " + fmt(soft) + ", at every restart.";
  } else {
    status = "Raised to " + fmt(soft) + " until the Mac restarts.";
  }
  return (
    <section class="file-limit">
      <h2 class="h" style={{ fontSize: "16px" }}>
        Connections
      </h2>
      {error ? <ErrorBox text={error} onDismiss={onDismissError} /> : null}
      <div class="setting-row">
        <div class="copy">
          <div class="body-strong">Open-file limit for vaults</div>
          <p class="mut small" style={{ margin: "4px 0 0" }}>
            {status} Each vault's machine counts against it. Vaults share a few connections for everything, so this is extra headroom
            {low ? <> — recommended at {fmt(rec)} if a program such as a cluster watcher holds hundreds of connections through a vault</> : null}. macOS asks for an administrator password once; Credential Vault never sees it. Applies to vaults unlocked afterwards.
          </p>
        </div>
        <div class="ctrl" style={{ display: "flex", flexWrap: "wrap", gap: "8px", justifyContent: "flex-end" }}>
          {low || !state.always ? (
            <button type="button" class="btn s p" disabled={!!busy} onClick={() => onSet({ mode: "always", value: Math.max(rec, soft) })}>
              {busy === "always" ? "Waiting for macOS…" : "Raise to " + fmt(Math.max(rec, soft)) + " always"}
            </button>
          ) : null}
          {low ? (
            <button type="button" class="btn s" disabled={!!busy} onClick={() => onSet({ mode: "session", value: rec })}>
              {busy === "session" ? "Waiting for macOS…" : "Until restart"}
            </button>
          ) : null}
          {raised ? (
            <button type="button" class="btn s q" disabled={!!busy} onClick={() => onSet({ mode: "off" })}>
              {busy === "off" ? "Waiting for macOS…" : "Put back"}
            </button>
          ) : null}
        </div>
      </div>
    </section>
  );
}
