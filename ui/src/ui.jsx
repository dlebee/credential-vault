import { waitingFor } from "./authname.js";
import { createContext } from "preact";
import { useContext, useState } from "preact/hooks";
import { VERSION_LABEL } from "./version.js";
import { href } from "./routes.js";
import {
  formatMemory,
  lockingSoon,
  pick,
  remainingMs,
  sidebarStatusText,
  vaultLabel,
  vaultName,
  vaultState,
  vaultStatusText, ringFraction, vaultLockingSoon } from "./format.js";

export function Ring({ vault, size = 22, now }) {
  const state = vaultState(vault);
  const left = remainingMs(pick(vault, "openUntil", "OpenUntil"), now);
  const soon = vaultLockingSoon(vault, now);
  const color = state !== "open" ? "var(--line-strong)" : soon ? "var(--warning)" : "var(--accent)";
  const r = size / 2 - 2;
  const c = 2 * Math.PI * r;
  const frac = ringFraction(vault, now);
  return (
    <svg class="ring" width={size} height={size} viewBox={"0 0 " + size + " " + size} aria-hidden="true">
      <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="var(--line)" stroke-width="2.5" />
      {state === "open" ? (
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          fill="none"
          stroke={color}
          stroke-width="2.5"
          stroke-linecap="round"
          stroke-dasharray={frac * c + " " + c}
          transform={"rotate(-90 " + size / 2 + " " + size / 2 + ")"}
        />
      ) : null}
    </svg>
  );
}

export function StatusDot({ level }) {
  const cls = level === "warning" ? "w" : level === "error" ? "e" : "r";
  return <span class={"g " + cls} aria-hidden="true" />;
}

export function CopyButton({ value, label = "Copy" }) {
  return (
    <button
      type="button"
      class="btn q s"
      onClick={async () => {
        try {
          if (navigator.clipboard && navigator.clipboard.writeText) await navigator.clipboard.writeText(value);
        } catch {
          /* clipboard may be missing */
        }
      }}
    >
      {label}
    </button>
  );
}

export function SettingSelect({ id, label, hint, value, options, onChange }) {
  return (
    <div class="setting-row">
      <div class="copy">
        <div class="body-strong">{label}</div>
        {hint ? <div class="mut small">{hint}</div> : null}
      </div>
      <div class="ctrl">
        <select id={id} class="inp" aria-label={label} value={value} onChange={(e) => onChange(e.currentTarget.value)}>
          {options.map((opt) => (
            <option key={opt.value} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </select>
      </div>
    </div>
  );
}

const NAV_ICON = { width: 18, height: 18, viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", "stroke-width": "1.8", "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true" };

function VaultsIcon() {
  return (
    <svg {...NAV_ICON}>
      <rect x="3" y="4" width="18" height="16" rx="3" />
      <circle cx="12" cy="12" r="3.5" />
      <path d="M12 8.5V7" />
    </svg>
  );
}

function NewVaultIcon() {
  return (
    <svg {...NAV_ICON}>
      <path d="M12 5v14M5 12h14" />
    </svg>
  );
}

function CatalogIcon() {
  return (
    <svg {...NAV_ICON}>
      <rect x="3" y="3" width="7" height="7" rx="1.5" />
      <rect x="14" y="3" width="7" height="7" rx="1.5" />
      <rect x="3" y="14" width="7" height="7" rx="1.5" />
      <path d="M17.5 14v7M14 17.5h7" />
    </svg>
  );
}

function UnlockIcon() {
  return (
    <svg {...NAV_ICON}>
      <circle cx="7.5" cy="15.5" r="4" />
      <path d="M10.5 12.5 20 3M16 7l3 3M14 9l2 2" />
    </svg>
  );
}

/**
 * titlebarMouseDown makes the top bar act as the macOS title bar: a press on
 * an empty part drags the window, a double-click zooms or minimizes. Links,
 * buttons and fields keep their own clicks. Outside the app (no cvwin
 * handler) it does nothing.
 */
export function titlebarMouseDown(e) {
  const h = window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.cvwin;
  if (!h || e.button !== 0) return;
  if (e.target && e.target.closest && e.target.closest("a, button, input, select, textarea, [role=button]")) return;
  e.preventDefault();
  h.postMessage(e.detail === 2 ? "titlebarDoubleClick" : "dragMain");
}

export function Shell({ route, vaults, now, children, buddy, onNewVault, touchIdWaiting }) {
  const openCount = vaults.filter((v) => vaultState(v) === "open").length;
  if (buddy) {
    return <div class="app-shell buddy-shell">{children}</div>;
  }
  return (
    <div class="app-shell">
      <header class="topbar" onMouseDown={titlebarMouseDown}>
        <a class="brand" href={href("DVaults")}>
          <img src="assets/app-icon.png" alt="" width="24" height="24" />
          <span>Credential Vault</span>
        </a>
        <a
          class={"top-settings" + (route.screen && route.screen.startsWith("DSet") ? " on" : "")}
          href={href("DSettings")}
        >
          <svg {...NAV_ICON}>
            <circle cx="12" cy="12" r="3" />
            <path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z" />
          </svg>
          <span>Settings</span>
        </a>
      </header>
      <div class="body">
        <nav class="nav" aria-label="Vaults">
          <a href={href("DVaults")} class={route.screen === "DVaults" ? "on" : ""}>
            <VaultsIcon />
            <span>All vaults</span>
            <span class="n">{vaults.length}</span>
          </a>
          <span class="lbl" style={{ padding: "12px 10px 4px" }}>
            Vaults
          </span>
          <div class="nav-list">
          {vaults.length === 0 ? <p class="empty small">No vaults yet</p> : null}
          {vaults.map((v) => {
            const name = vaultName(v);
            const on = route.vault === name;
            const text = sidebarStatusText(v, now);
            const color =
              vaultState(v) !== "open" ? "var(--ink-muted)" : vaultLockingSoon(v, now) ? "var(--warning)" : "var(--accent)";
            return (
              <a key={name} href={href("DVault", name)} class={on ? "on" : ""}>
                <Ring vault={v} now={now} />
                <span class="vault-meta">
                  <span>{vaultLabel(v)}</span>
                  <small style={{ color }}>{text}</small>
                </span>
              </a>
            );
          })}
          </div>
          {onNewVault ? (
            <button type="button" class="linkish nav-new" onClick={onNewVault} aria-label="New vault">
              <NewVaultIcon />
              <span>New vault</span>
            </button>
          ) : null}
          <div class="rule" />
          <a href={href("DCatalog")} class={route.screen === "DCatalog" ? "on" : ""}>
            <CatalogIcon />
            <span>Plugin catalog</span>
          </a>
          <a href={href("DUnlock")} class={route.screen === "DUnlock" ? "on" : ""}>
            <UnlockIcon />
            <span>Unlock methods</span>
          </a>
        </nav>
        {children}
      </div>
      <footer class="app-foot">
        <span>
          <span class="g r" /> {openCount} of {vaults.length} vaults open
        </span>
        {touchIdWaiting ? (
          <span class="touch-wait" role="status">
            <span class="g w" /> {waitingFor()}…
          </span>
        ) : (
          <span>Ready</span>
        )}
        <span class="grow mono"> </span>
        <span>Buddy on</span>
        <a href={href("DSetAbout")} class="ver-block mono" aria-label={"Version " + VERSION_LABEL + ", about this app"}>
          {VERSION_LABEL}
        </a>
      </footer>
    </div>
  );
}

/** VaultProblem carries the vault's task-manager problem (a service that
 * stopped or keeps restarting) to VaultHeader, which every vault screen
 * renders, so the banner sits at the top of the page. */
export const VaultProblem = createContext("");

/** ServiceBanner says an internal service of the vault needs attention,
 * with a link to the Processes tab. */
export function ServiceBanner({ vault, problem }) {
  if (!problem) return null;
  return (
    <div class="banner error svc-banner" role="alert">
      An internal service of {vault} needs attention: {problem}.{" "}
      <a href={href("DProcesses", vault)}>See processes</a>
    </div>
  );
}

export function VaultHeader({ vault, now, onKeep, onLock, pending }) {
  const name = vaultName(vault);
  const problem = useContext(VaultProblem);
  return (
    <>
    <ServiceBanner vault={name} problem={problem} />
    <div class="page-head">
      <div style={{ display: "flex", alignItems: "center", gap: "12px" }}>
        <Ring vault={vault} size={30} now={now} />
        <div>
          <h1 class="h">
            {vaultLabel(vault)}
            {vaultLabel(vault) !== name ? <span class="vault-key mono" title="The vault's key: its files, exports and commands use it. It never changes.">{name}</span> : null}
          </h1>
          <span class="mono" style={{ fontSize: "13px", color: vaultState(vault) === "open" ? "var(--accent)" : "var(--ink-muted)" }}>
            {vaultStatusText(vault, now)}
          </span>
        </div>
      </div>
      <div class="row-actions">
        {vaultState(vault) === "open" ? (
          <>
            <button type="button" class="btn s" onClick={onKeep} disabled={pending}>
              Keep open longer
            </button>
            <button type="button" class="btn s" onClick={onLock}>
              Lock
            </button>
          </>
        ) : null}
      </div>
    </div>
    </>
  );
}

export function vaultTabCurrent(screen) {
  if (screen === "DAudit") return "DActivity";
  if (screen === "DP_azure" || (screen && screen.startsWith("DP_")) || screen === "DK8sAdd" || screen === "DSecret") return "DVault";
  return screen;
}

export function vaultTabId(vault, screen) {
  return "vault-tab-" + vault + "-" + vaultTabCurrent(screen);
}

export function settingsTabId(screen) {
  return "settings-tab-" + screen;
}

export function TabPanel({ labelledBy, children }) {
  return (
    <div role="tabpanel" aria-labelledby={labelledBy} class="tabpanel">
      {children}
    </div>
  );
}

const shellVaults = new Set();

/** setShellVaults records which vaults allow shells, so every screen's
 * tab row shows the Shells tab for them. The app sets it on each list. */
export function setShellVaults(names) {
  shellVaults.clear();
  for (const n of names) shellVaults.add(n);
}

export function VaultTabs({ vault, screen }) {
  const tabs = [
    ["DVault", "Plugins"],
    ...(shellVaults.has(vault) ? [["DShells", "Shells"]] : []),
    ["DActivity", "Activity"],
    ["DRules", "Rules"],
    ["DProcesses", "Processes"],
    ["DVaultSettings", "Settings"],
  ];
  const current = vaultTabCurrent(screen);
  return (
    <div role="tablist" aria-label={vault} style={{ display: "flex", gap: "4px", borderBottom: "1px solid var(--line)" }}>
      {tabs.map(([id, label]) => (
        <a
          key={id}
          id={"vault-tab-" + vault + "-" + id}
          href={href(id, vault)}
          role="tab"
          class={"tab" + (current === id ? " on" : "")}
          aria-selected={current === id ? "true" : "false"}
        >
          {label}
        </a>
      ))}
    </div>
  );
}

export function SettingsTabs({ screen }) {
  const tabs = [
    ["DSettings", "General"],
    ["DSetBuddy", "Vault buddy"],
    ["DSetPaired", "MCP"],
    ["DSetRecovery", "Recovery"],
    ["DSetAbout", "About"],
  ];
  return (
    <div role="tablist" aria-label="Settings" style={{ display: "flex", gap: "4px", borderBottom: "1px solid var(--line)" }}>
      {tabs.map(([id, label]) => (
        <a
          key={id}
          id={"settings-tab-" + id}
          href={href(id)}
          role="tab"
          class={"tab" + (settingsTabOn(screen, id) ? " on" : "")}
          aria-selected={settingsTabOn(screen, id) ? "true" : "false"}
        >
          {label}
        </a>
      ))}
    </div>
  );
}

function settingsTabOn(screen, id) {
  return screen === id || (id === "DSetPaired" && screen === "DSetPairedApps");
}

export function Loading({ text = "Loading…" }) {
  return (
    <p class="empty" role="status">
      {text}
    </p>
  );
}

/** ErrorBox shows an error with a close button. Closing hides it until a
 * different error arrives; onDismiss, when given, also clears the source. */
export function ErrorBox({ text, onDismiss, recovery }) {
  const [closed, setClosed] = useState("");
  if (!text || closed === text) return null;
  // A refused state file points at Trust changed files: link to it.
  const link = recovery || /so it is not used/.test(text);
  return (
    <div class="banner error dismissable" role="alert">
      <span class="banner-text">
        {text}
        {link ? (
          <>
            {" "}
            <a href="#/DSetRecovery">{recovery ? "Settings, Recovery" : "Open Settings, Recovery"}</a>
          </>
        ) : null}
      </span>
      <button
        type="button"
        class="banner-close"
        aria-label="Dismiss"
        onClick={() => {
          setClosed(text);
          if (onDismiss) onDismiss();
        }}
      >
        ×
      </button>
    </div>
  );
}

export function Empty({ text }) {
  return <p class="empty">{text}</p>;
}

export { formatMemory, vaultStatusText };
