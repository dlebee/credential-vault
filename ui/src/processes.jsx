import { useState } from "preact/hooks";
import { asArray, pick, vaultName } from "./format.js";
import { href } from "./routes.js";
import { Empty, ErrorBox, ServiceBanner, TabPanel, VaultHeader, VaultTabs, vaultTabId } from "./ui.jsx";

export { ServiceBanner };

const KIND_LABEL = { service: "Vault service", wasm: "Plugin (Mac)", daemon: "Daemon (vault)" };
const STATE_LABEL = { running: "Running", starting: "Starting", restarting: "Restarting", stopped: "Stopped", failed: "Failed" };

/** formatUptime is how long since iso, as "5s", "12m", "3h 4m" or "2d 1h". */
export function formatUptime(iso, now = Date.now()) {
  const t = Date.parse(iso || "");
  if (!iso || Number.isNaN(t) || t <= 0) return "";
  let s = Math.max(0, Math.floor((now - t) / 1000));
  if (s < 60) return s + "s";
  const m = Math.floor(s / 60);
  if (m < 60) return m + "m";
  const h = Math.floor(m / 60);
  if (h < 24) return h + "h " + (m % 60) + "m";
  return Math.floor(h / 24) + "d " + (h % 24) + "h";
}

const POP_WIDTH = 360;
const POP_MAX_HEIGHT = 270;

/** popPlace puts the popover under the badge, or above it when there is
 * no room below, and keeps it inside the window. */
export function popPlace(rect, winW, winH) {
  const width = Math.min(POP_WIDTH, winW - 16);
  const left = Math.max(8, Math.min(rect.right - width, winW - width - 8));
  const below = winH - rect.bottom - 8;
  if (below >= POP_MAX_HEIGHT || below >= rect.top - 8) {
    return { left, top: rect.bottom + 4, width, maxHeight: Math.max(80, Math.min(POP_MAX_HEIGHT, below - 4)) };
  }
  const maxHeight = Math.max(80, Math.min(POP_MAX_HEIGHT, rect.top - 12));
  return { left, bottom: winH - rect.top + 4, width, maxHeight };
}

/** DetailsBadge is the Details column: a badge with how many things
 * there are to read about the row. Hovering or focusing it shows them in
 * a popover that floats over the page: the problem, the details, the last
 * exit and the daemon's recent output. */
export function DetailsBadge({ problem, items, lines }) {
  const [place, setPlace] = useState(null);
  const count = (problem ? 1 : 0) + items.length + lines.length;
  if (!count) return null;
  const show = (e) => setPlace(popPlace(e.currentTarget.getBoundingClientRect(), window.innerWidth, window.innerHeight));
  const hide = () => setPlace(null);
  const px = (v) => (v == null ? undefined : v + "px");
  return (
    <span class="proc-out" tabIndex={0} aria-label={count + (count === 1 ? " detail" : " details")} onMouseEnter={show} onMouseLeave={hide} onFocus={show} onBlur={hide}>
      <span class={"badge proc-out-badge" + (problem ? " problem" : "")}>{count}</span>
      {place ? (
        <span class="proc-out-pop" role="tooltip" style={{ left: px(place.left), top: px(place.top), bottom: px(place.bottom), width: px(place.width), maxHeight: px(place.maxHeight) }}>
          {problem ? <span class="proc-pop-problem">{problem}</span> : null}
          {items.map((it) => (
            <span class="proc-pop-item" key={it}>
              {it}
            </span>
          ))}
          {lines.length ? (
            <>
              <span class="proc-out-title">Recent output</span>
              <pre class="mono">{lines.join("\n")}</pre>
            </>
          ) : null}
        </span>
      ) : null}
    </span>
  );
}

/** ProcessesScreen is the vault's task manager. */
export function ProcessesScreen({ vault, list, error, onDismissError, now, onKeep, onLock, pending }) {
  const name = vaultName(vault);
  const rows = asArray(pick(list, "processes", "Processes"));
  const open = !!pick(list, "open", "Open");
  const clock = Date.now();
  return (
    <main class="page">
      <VaultHeader vault={vault} now={now} onKeep={onKeep} onLock={onLock} pending={pending} />
      <VaultTabs vault={name} screen="DProcesses" />
      <TabPanel labelledBy={vaultTabId(name, "DProcesses")}>
        <p class="mut" style={{ margin: 0, fontSize: "14px" }}>
          Everything that runs for {name}: its own services, each plugin's part on this Mac, and each plugin's daemon inside the vault. The vault restarts a daemon that exits. Refreshes every few seconds.
        </p>
        {error ? <ErrorBox text={error} onDismiss={onDismissError} /> : null}
        {list && !open ? <Empty text={name + " is locked: nothing runs until you unlock it."} /> : null}
        {open ? (
          <table class="tb compact procs">
            <colgroup>
              <col />
              <col class="c-kind" />
              <col class="c-state" />
              <col class="c-pid" />
              <col class="c-up" />
              <col class="c-restarts" />
              <col class="c-details" />
            </colgroup>
            <thead>
              <tr>
                <th>Name</th>
                <th>Kind</th>
                <th>State</th>
                <th class="num">PID</th>
                <th class="num">Up</th>
                <th class="num">Restarts</th>
                <th class="num">Details</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((p) => {
                const kind = pick(p, "kind", "Kind");
                const state = pick(p, "state", "State");
                const problem = pick(p, "problem", "Problem");
                const plugin = pick(p, "plugin", "Plugin");
                const pname = pick(p, "name", "Name");
                const logs = asArray(pick(p, "logs", "Logs"));
                const lastExit = pick(p, "lastExit", "LastExit");
                const items = [pick(p, "detail", "Detail"), lastExit ? "Last exit: " + lastExit : ""].filter(Boolean);
                const key = kind + "/" + plugin + "/" + pname;
                // The Kind column says what a plugin's Mac part is.
                const label = kind === "wasm" && plugin ? plugin : pname;
                return (
                  <>
                    <tr key={key} class={problem ? "proc-problem" : ""}>
                      <td>
                        {kind === "daemon" && plugin ? <span class="mut">{plugin} / </span> : null}
                        <span class="mono">{label}</span>
                      </td>
                      <td class="mut">{KIND_LABEL[kind] || kind}</td>
                      <td>
                        <span class={"proc-state " + state}>{STATE_LABEL[state] || state}</span>
                      </td>
                      <td class="num mono">{pick(p, "pid", "PID") || ""}</td>
                      <td class="num mono">{state === "running" ? formatUptime(pick(p, "since", "Since"), clock) : ""}</td>
                      <td class="num">{pick(p, "restarts", "Restarts") || 0}</td>
                      <td class="num">
                        <DetailsBadge problem={problem} items={items} lines={logs.map((l) => pick(l, "text", "Text"))} />
                      </td>
                    </tr>
                  </>
                );
              })}
            </tbody>
          </table>
        ) : null}
      </TabPanel>
    </main>
  );
}
