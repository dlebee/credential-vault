import { StepFlow, approveTitle } from "./stepflow.jsx";
import { AddSecurityKey } from "./addkey.jsx";
import { SecretWait } from "./components/components.jsx";
import { createContext } from "preact";
import { authName, waitingFor, withMethod } from "./authname.js";
import { useContext, useEffect, useLayoutEffect, useRef, useState } from "preact/hooks";
import { PluginScreen } from "./components/render.jsx";
import {
  asArray,
  formatBytes,
  formatClock,
  formatMemory,
  endsIn,
  kindLabel,
  ruleHost,
  pick,
  pluginId,
  pluginName,
  vaultKey,
  vaultSlug,
  vaultLabel,
  vaultName,
  vaultState, vaultLockingSoon,
  byError,
  formatMSS,
  remainingMs,
} from "./format.js";
import { FINGERPRINT_ERROR, keepOpenLabel, normalizeDuration, withStoredOption } from "./errors.js";
import { href } from "./routes.js";
import { onWindows } from "./shell.js";
import { Lock, toneColor, VaultLock } from "./lock.jsx";
import { useReorder } from "./reorder.js";
import {
  CopyButton,
  CatalogIcon,
  Empty,
  ErrorBox,
  Loading,
  SettingSelect,
  SettingsTabs,
  TabPanel,
  VaultHeader,
  VaultTabs,
  settingsTabId,
  vaultTabId,
} from "./ui.jsx";
import { VERSION_LABEL } from "./version.js";

function pluginStatus(view) {
  try {
    // A plugin that is not running has a status and nothing else.
    if (view && view.status) return view.status;
    const stack = view && view.stack;
    if (Array.isArray(stack)) {
      for (const node of stack) {
        if (node && node.status) return node.status;
      }
    }
  } catch {
    /* ignore */
  }
  return null;
}

/** tabStatus is what a plugin's tab icon says. tree is undefined while the
 * plugin's screen is still loading, and null when it could not be read. */
function tabStatus(notice, tree) {
  if (notice) return { level: "warning", label: "Update needed", text: notice };
  if (tree === undefined) return { level: "loading", label: "Loading…", text: "" };
  if (tree === null) return { level: "warning", label: "Status unknown", text: "Could not read this plugin's status." };
  const st = pluginStatus(tree);
  const level = st && (st.level === "warning" || st.level === "error") ? st.level : "ready";
  const label = level === "error" ? "Error" : level === "warning" ? "Needs attention" : "Ready";
  return { level, label, text: (st && st.text) || "" };
}

let tabSeq = 0;

/**
 * PluginTab is one plugin in the strip: an icon and the name, and nothing
 * that changes its size. The icon's shape and color give the state. Its
 * details show in a popover: on hover over the icon, and on keyboard focus.
 */
function PluginTab({ name, to, on, status }) {
  const [open, setOpen] = useState(false);
  const [end, setEnd] = useState(false);
  const [id] = useState(() => "plugin-tab-" + ++tabSeq);
  const timer = useRef(null);
  const icon = useRef(null);
  const clear = () => {
    if (timer.current) clearTimeout(timer.current);
    timer.current = null;
  };
  const show = (delay) => {
    clear();
    timer.current = setTimeout(() => {
      // Near the right edge the popover opens to the left.
      const r = icon.current && icon.current.getBoundingClientRect();
      setEnd(!!r && r.left + 330 > (window.innerWidth || 0));
      setOpen(true);
    }, delay);
  };
  const hide = () => {
    clear();
    timer.current = setTimeout(() => setOpen(false), 100);
  };
  useEffect(() => clear, []);
  return (
    <span class="plugin-tab-wrap">
      <a
        href={to}
        class={"plugin-tab" + (on ? " on" : "")}
        aria-describedby={id}
        onFocus={(e) => {
          if (e.currentTarget.matches(":focus-visible")) show(0);
        }}
        onBlur={hide}
        onKeyDown={(e) => {
          if (e.key === "Escape") {
            clear();
            setOpen(false);
          }
        }}
      >
        <span ref={icon} class={"tab-info " + status.level} aria-hidden="true" onMouseEnter={() => show(150)} onMouseLeave={hide}>
          {status.level === "loading" ? "" : status.level === "ready" ? "i" : "!"}
        </span>
        <span class="tab-name">{name}</span>
      </a>
      <span class="sr-only" id={id}>
        {status.label + (status.text ? ": " + status.text : "")}
      </span>
      {open ? (
        <span class={"info-pop tab-pop small" + (end ? " end" : "")} role="tooltip" onMouseEnter={() => show(0)} onMouseLeave={hide}>
          <strong>{status.label}</strong>
          {status.text ? <span class="info-line">{status.text}</span> : null}
        </span>
      ) : null}
    </span>
  );
}

/** What first-run setup says about Touch ID on this Mac, from the
 * engine's prompt-free check. */
function touchIdNow(availability) {
  switch (availability) {
    case "available":
      return { ok: true, text: "Ready on this Mac." };
    case "not-available":
      return { ok: false, text: "Not available on this Mac right now: no sensor, none paired (a closed lid or a keyboard without Touch ID), or no fingerprint set up." };
    case "locked-out":
      return { ok: true, text: "Locked after too many tries. Unlock your Mac with its password, then try again." };
    default:
      return { ok: true, text: "Could not check Touch ID on this Mac. Trying it will tell." };
  }
}

/** title capitalises a method's name for a heading: "security key" →
 * "Security key". The name itself comes from the core. */
export function title(name) {
  if (!name || name.length < 2 || name[1] !== name[1].toLowerCase()) return name; // "iPhone passkey" stays
  return name[0].toUpperCase() + name.slice(1);
}

/** What first-run setup says about the Mac password on this Mac. */
function macPasswordNow(availability) {
  return availability === "available"
    ? { ok: true, text: "Your Mac's login password, in the system's password window. Works without Touch ID." }
    : { ok: false, text: "Not available on this Mac: set a login password in System Settings first." };
}

/** One line per method kind, the same in setup and on Unlock methods. */
const METHOD_SUMMARY = {
  touchid: "Your fingerprint on this Mac",
  macpassword: "Your Mac's login password",
  fido2: "Plug in your key and confirm with it. Any FIDO2-compatible security key, such as a YubiKey.",
  passkey: "Face ID on your iPhone",
};

/** The warning every Mac password choice carries: the method is global. */
export const MAC_PASSWORD_WARNING =
  "Anyone who knows this Mac's login password can then unlock every vault and approve actions in it, as your other unlock methods would.";

// Start over: on every wizard step, quiet, on the left. Setup writes nothing
// until its last step, so this only forgets what is held in memory.
function StartOver({ onConfirm }) {
  const [asking, setAsking] = useState(false);
  if (!asking) {
    return (
      <div class="setup-actions">
        <button type="button" class="btn q s" onClick={() => setAsking(true)}>
          Start over
        </button>
      </div>
    );
  }
  return (
    <div class="setup-actions" role="alert">
      <span class="small mut">This erases what you've set up so far.</span>
      <button type="button" class="btn q s" onClick={() => setAsking(false)}>
        Keep going
      </button>
      <button type="button" class="btn s" onClick={() => { setAsking(false); onConfirm(); }}>
        Start over
      </button>
    </div>
  );
}

/** methodRows is what the core's setup options say about each method: one row
 * per method, built the same way as "Add a method" on the Unlock methods
 * screen. Every method's name comes from the core (the method itself). */
function methodRows(options) {
  const methods = asArray(pick(options, "methods", "Methods"));
  return ["touchid", "macpassword", "fido2", "passkey"]
    .map((kind) => methods.find((m) => pick(m, "kind", "Kind") === kind))
    .filter(Boolean)
    .filter((m) => !onWindows() || pick(m, "kind", "Kind") !== "macpassword") // never there
    .map((m) => {
      const kind = pick(m, "kind", "Kind");
      const plain = pick(m, "name", "Name") || kind;
      const built = !!pick(m, "built", "Built");
      const avail = pick(m, "availability", "Availability");
      let ok = built && avail === "available";
      let reason = "";
      let note = "";
      if (kind === "touchid") {
        const touchState = touchIdNow(avail);
        ok = built && touchState.ok;
        if (avail === "not-available") reason = "No Touch ID on this Mac";
        if (avail === "locked-out") note = "Touch ID is locked after too many tries; unlock your Mac with its password first.";
        note = note || (ok ? "" : touchState.text);
      } else if (kind === "macpassword" && built && !ok) {
        reason = "This Mac has no login password";
      } else if (built && !ok) {
        reason = pick(m, "reason", "Reason") || "Can't be used right now";
      }
      return { kind, plain, name: title(plain), built, ok, reason, note, detail: pick(m, "detail", "Detail") || "" };
    });
}

/** MethodChoices lists the methods to start with, for setup and recovery: a
 * one-line summary, the same button for every method that can be used, a plain
 * reason or "Coming soon" otherwise. */
function MethodChoices({ rows, pending, onChoose }) {
  const [chosen, setChosen] = useState("");
  const [confirm, setConfirm] = useState("");
  const choose = (kind) => {
    setConfirm("");
    setChosen(kind);
    onChoose(kind);
  };
  return (
    <ul class="um-list setup-methods" role="list" aria-label="Unlock methods">
      {rows.map((r) => {
        const warning = addWarning(r.kind);
        const asking = confirm === r.kind && r.ok;
        return (
          <li key={r.kind} class="um-row" role="listitem" aria-label={r.name} aria-disabled={r.ok ? undefined : "true"} data-state={r.ok ? "ready" : r.built ? "unavailable" : "soon"}>
            <span class="um-name">
              <span class="body-strong">{r.name}</span>
              {r.kind === "touchid" && r.ok ? <span class="badge um-rec">Recommended</span> : null}
              <InfoToggle label={"About " + r.name}>
                <MethodNotes kind={r.kind} />
                {warning && r.kind !== "passkey" ? <span class="info-line">{warning}</span> : null}
                {r.note ? <span class="info-line">{r.note}</span> : null}
                {!r.built ? <span class="info-line">Not in this build of Credential Vault yet.</span> : null}
                {r.detail ? <span class="info-line">Details: {r.detail}</span> : null}
                <span class="info-line">You can add more methods later, on Unlock methods.</span>
              </InfoToggle>
            </span>
            <span class="um-state small mut">{!r.built ? "" : r.ok ? METHOD_SUMMARY[r.kind] : r.reason}</span>
            <span class="um-actions">
              {asking ? (
                <>
                  <button type="button" class="btn q s" onClick={() => setConfirm("")} disabled={pending}>
                    Cancel
                  </button>
                  <button type="button" class="btn p s" onClick={() => choose(r.kind)} disabled={pending}>
                    {"Use " + r.plain}
                  </button>
                </>
              ) : (
                <button
                  type="button"
                  class={r.ok ? "btn p s" : "btn s um-off"}
                  onClick={() => (warning ? setConfirm(r.kind) : choose(r.kind))}
                  disabled={pending || !r.ok}
                >
                  {pending && chosen === r.kind ? waitingFor(r.plain) : !r.built ? "Coming soon" : "Use " + r.plain}
                </button>
              )}
            </span>
            {asking ? (
              <span class="um-confirm small" role="note">
                {warning}
              </span>
            ) : null}
          </li>
        );
      })}
    </ul>
  );
}

export function SetupScreen({ step, pending, options, error, onStart, onChoose, onCheckAgain, onOpenVaults, onDismissError, flow, flowKeys, onFlowStart, onFlowBack, onFlowCancel, onFlowFinish, onFlowAnother, onFlowGo, onStartOver }) {
  const current = step;
  // This screen only shows when this Mac has no installation to recover.
  const [noData, setNoData] = useState(false);
  const methods = asArray(pick(options, "methods", "Methods"));
  const canFinish = options ? !!pick(options, "canFinish", "CanFinish") : true;
  const pw = methods.find((m) => pick(m, "kind", "Kind") === "macpassword" && pick(m, "built", "Built"));
  const rows = methodRows(options);
  const anyOk = rows.some((r) => r.ok);
  return (
    <main class="page setup-page">
      <div class={"setup-card" + (current === 2 && flow ? " wide" : "")}>
        <div class="setup-progress" role="progressbar" aria-valuemin="1" aria-valuemax="4" aria-valuenow={current + 1} aria-label="Setup progress">
          {[0, 1, 2, 3].map((i) => (
            <span key={i} class={"setup-seg" + (i < current ? " done" : i === current ? " on" : "")} />
          ))}
        </div>
        {error ? <ErrorBox text={error} onDismiss={onDismissError} recovery={error === FINGERPRINT_ERROR} /> : null}
        {current === 0 ? (
          <div class="setup-body">
            <Lock id="setup" size={72} tone="ok" intro solid />
            <h1 class="h">Keep your CLI logins sealed</h1>
            <p class="mut">A vault is a small encrypted space on this Mac for tools like the Azure CLI and kubectl. Their logins live inside it, and nothing can use them until you unlock it.</p>
            <ul class="setup-points">
              <li>First you write down a recovery code. It always opens every vault.</li>
              <li>Then you pick how you unlock day to day.</li>
              <li>Each unlock lasts a few minutes, then the vault locks again, and everything is written to an audit log.</li>
            </ul>
            {!canFinish ? (
              <p class="mut small" role="note">
                This Mac has no unlock method Credential Vault can use yet: Touch ID isn't available here
                {pw ? ", and this Mac has no login password" : ", and the other methods aren't built yet"}. Setup can't finish on this Mac, so it
                won't show a recovery code it couldn't use. Nothing has been written.
              </p>
            ) : (
              <p class="mut small">Takes about two minutes</p>
            )}
          </div>
        ) : null}
        {current === 1 ? (
          <div class="setup-body">
            <h1 class="h">Write down your recovery code</h1>
            <p role="status">Continue in the window that opened.</p>
            <p class="mut">The recovery code is shown and typed only in that native window, never on this page. It takes effect when you finish the next step.</p>
          </div>
        ) : null}
        {current === 2 && flow ? (
          <div class="setup-body">
            <StepFlow
              name="security key"
              kind={flow.kind}
              withApprove={false}
              backup={!!flow.backup}
              heading={flow.phase === "done" ? "Security key added" : flow.backup ? "Add a backup security key" : "Set up your first security key"}
              intro={(flow.backup && flow.phase !== "done" ? "Use a different key from your first one. " : "") + (flow.phase === "ready" ? "Nothing is saved until the last step. You can go back and pick another method, or cancel, at any point." : "")}
              steps={flow.steps}
              phase={flow.phase}
              error={flow.error}
              note={flowKeys < 2 ? "With only one key, losing it means using another method or your recovery code." : "You can add more keys later, on Unlock methods."}
              offer={flow.phase === "done" && flowKeys === 1 ? "Do you want to set up a backup security key now? Any one of your keys opens your vaults." : ""}
              onAnother={flow.phase === "done" && flowKeys === 1 ? onFlowAnother : undefined}
              onGo={onFlowGo}
              onStart={onFlowStart}
              onBack={onFlowBack}
              onCancel={onFlowCancel}
              onFinish={onFlowFinish}
            />
          </div>
        ) : null}
        {current === 2 && !flow ? (
          <div class="setup-body">
            <h1 class="h">Choose how to unlock</h1>
            <p class="mut">
              Pick the main way to open your vaults. It is one setting for the whole app, and every vault still keeps its own key and its own lock. Your
              recovery code always works too.
            </p>
            <MethodChoices rows={rows} pending={pending} onChoose={onChoose} />
            <p class="mut small">You can add more methods later, on Unlock methods.</p>
            {!anyOk ? (
              <p class="mut small" role="note">
                Nothing is saved until a method is set up. Your recovery code waits for 15 minutes; if Touch ID comes back (open the lid, connect the
                keyboard), check again.
              </p>
            ) : null}
          </div>
        ) : null}
        {current === 3 ? (
          <div class="setup-body">
            <Lock id="setup-done" size={72} tone="ok" intro solid />
            <h1 class="h">You're set up</h1>
            <p class="mut">Create vaults whenever you need them.</p>
          </div>
        ) : null}
        {current === 0 ? (
          <div class="setup-actions">
            <button type="button" class="btn p" onClick={onStart} disabled={pending || !canFinish}>
              Get started
            </button>
            <button type="button" class="btn q" onClick={() => setNoData(true)}>
              Recover vaults…
            </button>
          </div>
        ) : null}
        {current === 0 && noData ? (
          <p class="small" role="status">
            Nothing to recover on this Mac yet. Copy the .cv folder from your old Mac's home folder first, then open the app again.
          </p>
        ) : null}
        {current === 2 && !anyOk ? (
          <div class="setup-actions">
            <button type="button" class="btn q" onClick={onCheckAgain} disabled={pending}>
              Check again
            </button>
          </div>
        ) : null}
        {(current === 1 || current === 2) && onStartOver ? <StartOver onConfirm={onStartOver} /> : null}
        {current === 3 ? (
          <div class="setup-actions">
            <button type="button" class="btn p" onClick={onOpenVaults}>
              Open Vaults
            </button>
          </div>
        ) : null}
      </div>
    </main>
  );
}

/** VaultsScreen is a launcher: every vault in one compact list. Unlocking
 * a vault opens it; to work in another vault, come back here or pick it in
 * the sidebar. */
export function VaultsScreen({ vaults, uses, onOrder, pluginsByVault, loading, error, onNew, onLock, onUnlock, now, onDismissError, unlocking }) {
  const names = vaults.map(vaultName);
  const sort = useReorder(names, onOrder || (() => {}));
  const several = vaults.length > 1 && !!onOrder;
  const rows = sort.names.map((n) => vaults[names.indexOf(n)]).filter(Boolean);
  return (
    <main class="page">
      <div class="page-head">
        <h1 class="h">All vaults</h1>
        {onNew ? (
          <button type="button" class="btn p" onClick={onNew}>
            + New vault
          </button>
        ) : null}
      </div>
      {error ? <ErrorBox text={error} onDismiss={onDismissError} recovery={error === FINGERPRINT_ERROR} /> : null}
      {loading ? <Loading /> : null}
      {!loading && vaults.length === 0 ? (
        <div class="empty-first">
          <Lock id="first" size={72} intro />
          <Empty text="No vaults yet. Create your first vault to keep credentials in a locked VM." />
          {onNew ? (
            <button type="button" class="btn p" onClick={onNew}>
              Create your first vault
            </button>
          ) : null}
        </div>
      ) : null}
      {several ? <p class="mut small">Drag to change the order. When several open vaults can serve a tool, the top one is used.</p> : null}
      {vaults.length > 0 ? (
        <ul class="vlist" aria-label="Vaults" ref={sort.list}>
          {rows.map((v, i) => {
            const name = vaultName(v);
            const open = vaultState(v) === "open";
            const soon = open && vaultStatusSoon(v, now);
            const plugs = asArray(pluginsByVault[name]);
            const busy = unlocking === name;
            const used = usedNow(uses, name);
            return (
              <li class={"vrow" + (sort.dragging === name ? " dragging" : "")} key={name}>
                {several ? (
                  <span class="vrow-move">
                    <button type="button" class="vgrip" aria-label={"Move " + vaultLabel(v) + ": drag, or use the arrow keys"} title="Drag to change the order" {...sort.handle(name)}>
                      <svg width="10" height="16" viewBox="0 0 10 16" fill="currentColor" aria-hidden="true">
                        {[3, 8, 13].map((y) => [2, 8].map((x) => <circle key={x + "," + y} cx={x} cy={y} r="1.4" />))}
                      </svg>
                    </button>
                    <span class="vsteps">
                      <button type="button" aria-label={"Move " + vaultLabel(v) + " up"} disabled={i === 0} onClick={(e) => sort.step(e, name, -1)}>
                        ▲
                      </button>
                      <button type="button" aria-label={"Move " + vaultLabel(v) + " down"} disabled={i === rows.length - 1} onClick={(e) => sort.step(e, name, 1)}>
                        ▼
                      </button>
                    </span>
                  </span>
                ) : null}
                <VaultLock vault={v} size={34} now={now} waiting={busy} />
                <a class="vrow-name" href={href("DVault", name)} aria-label={vaultLabel(v)}>
                  <span>{vaultLabel(v)}</span>
                  <small class="mono" style={{ color: toneColor(v, now) }}>
                    {!open ? "locked" : soon ? sidebarSoon(v, now) : openText(v, now)}
                  </small>
                  {used ? <small class="mut">{used}</small> : null}
                </a>
                <span class="vrow-plugins">
                  {plugs.slice(0, 3).map((p) => (
                    <span class="badge" key={pluginId(p)}>
                      {pluginName(p)}
                    </span>
                  ))}
                  {plugs.length > 3 ? <span class="badge">+{plugs.length - 3}</span> : null}
                </span>
                <span class="vrow-act">
                  {open ? (
                    <>
                      <button type="button" class="btn q s" aria-label={"Lock " + vaultLabel(v)} onClick={() => onLock(name)}>
                        Lock
                      </button>
                      <a class="btn s" href={href("DVault", name)}>
                        Open
                      </a>
                    </>
                  ) : (
                    <button type="button" class="btn p s" aria-label="Unlock" disabled={!!unlocking} onClick={() => onUnlock(name)}>
                      {busy ? waitingFor() : withMethod("Unlock")}
                    </button>
                  )}
                </span>
              </li>
            );
          })}
        </ul>
      ) : null}
    </main>
  );
}

/** usedNow says which tools use this vault although another open one could
 * serve them too, or "". */
export function usedNow(uses, name) {
  const mine = asArray(uses).filter((u) => u.vault === name && asArray(u.over).length);
  const tools = [...new Set(mine.map((u) => u.tool))];
  return tools.length ? "used now by " + tools.join(", ") : "";
}

/** usedElsewhere says which vault above this one a plugin's tool uses now. */
export function usedElsewhere(uses, name, plugin) {
  const by = new Map();
  for (const u of asArray(uses)) {
    if (u.plugin !== plugin || !asArray(u.over).includes(name)) continue;
    const key = u.tool + "\n" + u.vault;
    by.set(key, [...(by.get(key) || []), ...(u.for ? [u.for] : [])]);
  }
  return [...by].map(([key, hosts]) => {
    const [tool, vault] = key.split("\n");
    return tool + (onWindows() ? " on this computer uses vault " : " on this Mac uses vault ") + vault + " now" + (hosts.length ? " for " + hosts.join(", ") : "") + ": it is above this one in All vaults.";
  });
}

function vaultStatusSoon(v, now) {
  return vaultLockingSoon(v, now);
}
function sidebarSoon(v, now) {
  const until = pick(v, "openUntil", "OpenUntil");
  const left = Math.max(0, Date.parse(until) - now);
  const s = Math.floor(left / 1000);
  return "locks in " + Math.floor(s / 60) + ":" + String(s % 60).padStart(2, "0");
}
function openText(v, now) {
  const until = pick(v, "openUntil", "OpenUntil");
  const left = Math.max(0, Date.parse(until) - now);
  const s = Math.floor(left / 1000);
  return "open · " + Math.floor(s / 60) + ":" + String(s % 60).padStart(2, "0") + " left";
}

/**
 * UnlockChoices is the unlock settings a locked vault's card needs: the
 * primary method and the rule's methods ({ primary, methods: [{ id, kind }] }).
 * Without it the card says only "Unlock": the primary method answers.
 */
export const UnlockChoices = createContext(null);

/** UnlockCard fills the tab area of a locked vault: one large round
 * button in the middle that asks the primary method. When the rule has
 * other methods, "Use another method" asks one of them for this unlock. */
export function UnlockCard({ vault, pending, onUnlock }) {
  const choices = useContext(UnlockChoices);
  const [picking, setPicking] = useState(false);
  const [asking, setAsking] = useState("");
  const methods = asArray(choices && choices.methods);
  const primary = (choices && choices.primary) || (methods[0] && methods[0].id) || "";
  const primaryName = primary ? methodName(primary, methods) : "";
  const others = methods.filter((m) => m.id !== primary);
  const unlock = (id) => {
    setAsking(id ? methodName(id, methods) : primaryName);
    if (onUnlock) id ? onUnlock(id) : onUnlock();
  };
  return (
    <div class={"unlock-card" + (pending ? " waiting" : "")}>
      <button type="button" class="unlock-big" onClick={() => unlock("")} disabled={pending} aria-label={primaryName ? "Unlock with " + primaryName : "Unlock"}>
        <span class="unlock-ring">
          <VaultLock vault={vault} size={112} waiting={!!pending} />
        </span>
        <span class="unlock-label">{primaryName ? "Unlock with " + primaryName : "Unlock"}</span>
      </button>
      <h2 class="h">{vaultLabel(vault)} is locked</h2>
      {pending ? (
        <p role="status">{waitingFor(asking || primaryName || undefined)}</p>
      ) : (
        <p class="mut">Its plugins, tools and rules are sealed until you unlock it.</p>
      )}
      {others.length && !pending ? (
        picking ? (
          <div class="unlock-others" role="group" aria-label="Other unlock methods">
            {others.map((m) => (
              <button type="button" class="btn s" key={m.id} onClick={() => unlock(m.id)}>
                {"Use " + methodName(m.id, methods)}
              </button>
            ))}
          </div>
        ) : (
          <button type="button" class="btn s ghost" onClick={() => setPicking(true)}>
            Use another method
          </button>
        )
      ) : null}
    </div>
  );
}

export function PluginsScreen({
  vault,
  plugins,
  uses,
  pluginViews,
  selected,
  view,
  viewError,
  loading,
  pending,
  secretWait,
  onEvent,
  loginBox,
  onRemove,
  onUpdate,
  canUpdate,
  updateCheck,
  onCheckUpdate,
  onDismissCheck,
  updating,
  onUpdateAll,
  batchNote,
  onDismissBatch,
  now,
  onKeep,
  onLock,
  screen,
  onUnlock,
  onDismissError,
}) {
  const name = vaultName(vault);
  const rec = plugins.find((p) => pluginId(p) === selected) || plugins[0];
  const views = pluginViews || {};
  return (
    <main class="page">
      <VaultHeader vault={vault} now={now} onKeep={onKeep} onLock={onLock} pending={pending} />
      <VaultTabs vault={name} screen={screen} />
      <TabPanel labelledBy={vaultTabId(name, screen)}>
        {vaultState(vault) !== "open" ? (
          <UnlockCard vault={vault} pending={pending} onUnlock={onUnlock} />
        ) : plugins.length === 0 ? (
          <div class="empty-plugins">
            <CatalogIcon />
            <h2 class="h">No plugins in this vault yet</h2>
            <p>A plugin puts a tool's credentials in this vault, so you can use the tool without the credentials leaving it.</p>
            <a href={href("DCatalog", name)} class="btn p">
              Add plugin
            </a>
          </div>
        ) : (
          <>
            <div class="plugin-tabs">
              {plugins.map((p) => {
                const id = pluginId(p);
                const on = id === (rec && pluginId(rec));
                const tree = views[id] || (on && view) || views[id];
                return <PluginTab key={id} name={pluginName(p)} to={href("DVault", name, id)} on={on} status={tabStatus(pick(p, "notice", "Notice"), tree)} />;
              })}
              <a href={href("DCatalog", name)} class="btn q s">
                + Add plugin
              </a>
              {plugins.length > 1 ? (
                <button type="button" class="btn q s" onClick={onUpdateAll} disabled={!!updating}>
                  {updating && updating.vault === name && updating.looking ? "Checking…" : "Update all"}
                </button>
              ) : null}
              {batchNote && !batchNote.failed.length ? (
                <span class="mut batch-note" role="status">
                  {batchNote.updated.length ? "Updated " + batchNote.updated.join(", ") : "All plugins are up to date"}
                </span>
              ) : null}
            </div>
            {batchNote && batchNote.failed.length ? (
              <ErrorBox
                text={
                  (batchNote.updated.length ? "Updated " + batchNote.updated.join(", ") + ". " : "") +
                  "Not updated: " +
                  byError(batchNote.failed).map((f) => f.names.join(", ") + " (" + f.error + ")").join(", ")
                }
                onDismiss={onDismissBatch}
              />
            ) : null}
            {updating && updating.vault === name && updating.all && !updating.looking ? (
              <InstallProgress progress={updating.progress} fallback="Getting the new versions…" bar />
            ) : null}
            {rec ? (
              <section class="plugin-box">
                <div class="plugin-head">
                  <h2 class="h">{pluginName(rec)}</h2>
                  <span class="mut" style={{ fontSize: "12px", display: "flex", alignItems: "center", gap: "4px" }}>
                    {pick(rec, "version", "Version")} · {pick(rec, "repository", "Repository")}
                    {canUpdate && !pick(rec, "notice", "Notice") ? (
                      <button type="button" class="btn q s" onClick={() => onUpdate && onUpdate(pluginId(rec))} disabled={!!updating}>
                        Update
                      </button>
                    ) : null}
                    {!canUpdate && !pick(rec, "notice", "Notice") ? (
                      <>
                        <span role="status">{updateCheck && updateCheck.current ? "· Up to date" : ""}</span>
                        <button type="button" class="btn q s" onClick={onCheckUpdate} disabled={!!updating || !!(updateCheck && updateCheck.busy)}>
                          {updateCheck && updateCheck.busy ? "Checking…" : "Check for updates"}
                        </button>
                      </>
                    ) : null}
                    <button type="button" class="btn q s" onClick={() => onRemove(pluginId(rec))}>
                      Remove
                    </button>
                  </span>
                </div>
                {usedElsewhere(uses, name, pluginId(rec)).map((line) => (
                  <p class="mut small" role="note" key={line}>
                    {line}
                  </p>
                ))}
                {updateCheck && updateCheck.error ? <ErrorBox text={updateCheck.error} onDismiss={onDismissCheck} /> : null}
                {updating && updating.vault === name && updating.plugin === pluginId(rec) ? (
                  <InstallProgress progress={updating.progress} fallback="Getting the new version…" bar />
                ) : null}
                {pick(rec, "notice", "Notice") ? (
                  <div class="banner reminder-banner" role="status">
                    <span class="banner-text">{pick(rec, "notice", "Notice")}</span>
                    <button type="button" class="btn s" onClick={() => onUpdate && onUpdate(pluginId(rec))} disabled={!!updating}>
                      Update {pluginName(rec)}
                    </button>
                  </div>
                ) : null}
                {loading ? <Loading text="Loading plugin…" /> : null}
                {viewError ? <ErrorBox text={viewError} onDismiss={onDismissError} recovery={viewError === FINGERPRINT_ERROR} /> : null}
                {secretWait ? <SecretWait /> : null}
                {view ? <PluginScreen tree={view} onEvent={onEvent} loginBox={loginBox} /> : null}
                <p class="mut" style={{ margin: 0, fontSize: "12px" }}>
                  Everything inside the box is drawn by the plugin from the shared component set. The app draws the rest.
                </p>
              </section>
            ) : null}
          </>
        )}
      </TabPanel>
    </main>
  );
}

export function LockedPlugins(props) {
  return (
    <main class="page">
      <VaultHeader vault={props.vault} now={props.now} onKeep={props.onKeep} onLock={props.onLock} pending={props.pending} />
      <VaultTabs vault={vaultName(props.vault)} screen={props.screen} />
      <TabPanel labelledBy={vaultTabId(vaultName(props.vault), props.screen)}>
        {props.error ? <ErrorBox text={props.error} onDismiss={props.onDismissError} recovery={props.error === FINGERPRINT_ERROR} /> : null}
        <UnlockCard vault={props.vault} pending={props.pending} onUnlock={props.onUnlock} />
      </TabPanel>
    </main>
  );
}

export function ShellsScreen({ vault, now, onKeep, onLock, pending, locked, onUnlock, children }) {
  const name = vaultName(vault);
  return (
    <main class="page">
      <VaultHeader vault={vault} now={now} onKeep={onKeep} onLock={onLock} pending={pending} />
      <VaultTabs vault={name} screen="DShells" />
      <TabPanel labelledBy={vaultTabId(name, "DShells")}>
        {locked ? (
          <UnlockCard vault={vault} pending={pending} onUnlock={onUnlock} />
        ) : (
          <>
            <p class="mut" style={{ margin: 0, fontSize: "14px" }}>
              Terminals inside {name}. Tools from {name}'s plugins are on the path. Shells close when {name} locks.
            </p>
            {children}
          </>
        )}
      </TabPanel>
    </main>
  );
}

export function ActivityScreen({ vault, snap, entries, loading, error, now, onKeep, onLock, pending, locked, onUnlock, audit, onDismissError, logDamaged, onRestartLog }) {
  const name = vaultName(vault);
  const rules = asArray(pick(snap, "rules", "Rules"));
  const refused = asArray(pick(snap, "refused", "Refused"));
  let bytesIn = 0;
  let bytesOut = 0;
  let connections = 0;
  for (const r of rules) {
    bytesIn += Number(pick(r, "bytesIn", "BytesIn") || 0);
    bytesOut += Number(pick(r, "bytesOut", "BytesOut") || 0);
    connections += Number(pick(r, "connections", "Connections") || 0);
  }
  return (
    <main class="page">
      <VaultHeader vault={vault} now={now} onKeep={onKeep} onLock={onLock} pending={pending} />
      <VaultTabs vault={name} screen={audit ? "DAudit" : "DActivity"} />
      <TabPanel labelledBy={vaultTabId(name, audit ? "DAudit" : "DActivity")}>
      {logDamaged ? (
        <div class="banner reminder-banner" role="alert">
          <span class="banner-text">
            This vault's activity log was changed outside the app or is damaged, and takes no new entries. Starting a new log keeps the old files in a folder beside it.
          </span>
          <button type="button" class="btn s" onClick={onRestartLog} disabled={!!pending}>
            Start a new activity log
          </button>
        </div>
      ) : null}
      {locked ? (
        <UnlockCard vault={vault} pending={pending} onUnlock={onUnlock} />
      ) : (
        <>
          <div role="tablist" aria-label="Activity" style={{ display: "flex", gap: "4px" }}>
            <a id="activity-tab-network" href={href("DActivity", name)} role="tab" class={"tab" + (!audit ? " on" : "")} aria-selected={!audit ? "true" : "false"}>
              Network
            </a>
            <a id="activity-tab-audit" href={href("DAudit", name)} role="tab" class={"tab" + (audit ? " on" : "")} aria-selected={audit ? "true" : "false"}>
              Audit
            </a>
          </div>
          <TabPanel labelledBy={audit ? "activity-tab-audit" : "activity-tab-network"}>
          {error ? <ErrorBox text={error} onDismiss={onDismissError} recovery={error === FINGERPRINT_ERROR} /> : null}
          {loading ? <Loading /> : null}
          {!audit ? (
            <>
              <div class="stat-strip" role="group" aria-label="Network totals">
                <span><b>{formatBytes(bytesIn)}</b> in</span>
                <span><b>{formatBytes(bytesOut)}</b> out</span>
                <span><b>{connections}</b> connections</span>
                <span><b>{rules.length}</b> rules used</span>
                <span class={refused.length ? "warn" : undefined}><b>{refused.length}</b> refused</span>
              </div>
              <div class="page-head tight">
                <h2 class="h sub">Traffic by rule</h2>
                <a href={href("DRules", name)} class="btn q s">
                  Edit rules
                </a>
              </div>
              {rules.length === 0 && !loading ? <Empty text="No network activity yet." /> : null}
              {rules.length > 0 ? (
                <div class="tw compact">
                  <table class="tb compact">
                    <thead>
                      <tr>
                        <th>Rule</th>
                        <th class="num">Conn.</th>
                        <th class="num">In</th>
                        <th class="num">Out</th>
                        <th class="num">Last</th>
                      </tr>
                    </thead>
                    <tbody>
                      {rules.map((r) => (
                        <tr key={pick(r, "rule", "Rule")}>
                          <td class="mono clip" title={pick(r, "rule", "Rule")}>{pick(r, "rule", "Rule")}</td>
                          <td class="num">{pick(r, "connections", "Connections")}</td>
                          <td class="num">{formatBytes(pick(r, "bytesIn", "BytesIn"))}</td>
                          <td class="num">{formatBytes(pick(r, "bytesOut", "BytesOut"))}</td>
                          <td class="num mono mut">{formatClock(pick(r, "lastUsed", "LastUsed"))}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : null}
              <h2 class="h sub">Refused</h2>
              {refused.length === 0 && !loading ? <Empty text="No refused connections." /> : null}
              {refused.length > 0 ? (
                <div class="tw compact">
                  <table class="tb compact">
                    <thead>
                      <tr>
                        <th class="t">Time</th>
                        <th>Host</th>
                        <th>Tried by</th>
                      </tr>
                    </thead>
                    <tbody>
                      {refused.map((r, i) => (
                        <tr key={i}>
                          <td class="mono mut t">{formatClock(pick(r, "time", "Time"))}</td>
                          <td class="mono clip" title={pick(r, "host", "Host")}>{pick(r, "host", "Host")}</td>
                          <td class="mut">
                            {pick(r, "plugin", "Plugin")} · {pick(r, "daemon", "Daemon")}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : null}
            </>
          ) : (
            <AuditTable entries={entries} loading={loading} />
          )}
          </TabPanel>
        </>
      )}
      </TabPanel>
    </main>
  );
}

/** auditDetail turns an entry's fields into one short line: the sentence
 * the engine wrote when there is one, otherwise "key value" pairs. */
export function auditDetail(fields) {
  const f = fields && typeof fields === "object" ? fields : {};
  const text = f.what || f.reason;
  const skip = new Set(["what", "reason", "through"]);
  const rest = Object.keys(f)
    .filter((k) => !skip.has(k) && f[k] !== "" && f[k] != null)
    .map((k) => k + " " + f[k]);
  const parts = [];
  if (text) parts.push(String(text));
  if (rest.length) parts.push(rest.join(" · "));
  if (f.through) parts.push("through " + f.through);
  return parts.join(" · ");
}

// auditKey keeps a row's key when newer entries are added above it, so
// a refresh adds rows instead of redrawing every one.
function auditKey(e, fromEnd) {
  return [pick(e, "time", "Time"), pick(e, "kind", "Kind"), pick(e, "plugin", "Plugin"), fromEnd].join("|");
}

function AuditTable({ entries, loading }) {
  const rows = asArray(entries);
  return (
    <>
      {rows.length === 0 && !loading ? <Empty text="No audit entries yet." /> : null}
      {rows.length > 0 ? (
        <div class="tw compact tall">
          <table class="tb compact">
            <thead>
              <tr>
                <th class="t">Time</th>
                <th class="who">Who</th>
                <th class="kind">Kind</th>
                <th>What happened</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((e, i) => {
                const detail = auditDetail(pick(e, "fields", "Fields"));
                return (
                  <tr key={auditKey(e, rows.length - i)}>
                    <td class="mono mut t">{formatClock(pick(e, "time", "Time"))}</td>
                    <td class="who">{pick(e, "plugin", "Plugin") || "You"}</td>
                    <td class="mono kind">{pick(e, "kind", "Kind")}</td>
                    <td class="clip mut" title={detail}>
                      {detail}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      ) : null}
      <p class="mut small">The audit log is kept on this Mac, outside the vault, and plugins can only add to it.</p>
    </>
  );
}

const RULE_KIND_ORDER = { fixed: 0, "your value": 1, asked: 2, yours: 3, blocked: 4 };

/** sortRules orders the Rules table by one column, host breaking ties. */
export function sortRules(rules, { col, dir }) {
  const val = (r) => {
    const host = pick(r, "host", "Host") || "";
    if (col === "kind") return RULE_KIND_ORDER[kindLabel(pick(r, "kind", "Kind"), !!pick(r, "blocked", "Blocked"))] ?? 9;
    if (col === "for") return asArray(pick(r, "plugins", "Plugins")).join(", ");
    if (col === "via") return asArray(pick(r, "via", "Via")).join(", ");
    if (col === "how") return pick(r, "how", "How") || "";
    return host;
  };
  return [...rules].sort((a, b) => {
    const x = val(a), y = val(b);
    const c = typeof x === "number" ? x - y : String(x).localeCompare(String(y));
    if (c !== 0) return c * dir;
    return String(pick(a, "host", "Host")).localeCompare(String(pick(b, "host", "Host")));
  });
}

export function RulesScreen({ vault, rules, loading, error, pendingHost, now, onKeep, onLock, pending, locked, onUnlock, onBlock, onUnblock, onAdd, onRemove, onDismissError }) {
  const name = vaultName(vault);
  // Sorted by kind first (fixed, your value, asked, yours, blocked), then host.
  // Any header sorts by that column; clicking it again reverses.
  const [sort, setSort] = useState({ col: "kind", dir: 1 });
  const list = sortRules(asArray(rules), sort);
  const head = (col, label, cls) => {
    const on = sort.col === col;
    return (
      <th class={cls} aria-sort={on ? (sort.dir > 0 ? "ascending" : "descending") : "none"}>
        <button type="button" class={"th-sort" + (on ? " on" : "")} onClick={() => setSort(on ? { col, dir: -sort.dir } : { col, dir: 1 })}>
          {label}
          <span class="th-arrow" aria-hidden="true">{on ? (sort.dir > 0 ? "▲" : "▼") : ""}</span>
        </button>
      </th>
    );
  };
  return (
    <main class="page">
      <VaultHeader vault={vault} now={now} onKeep={onKeep} onLock={onLock} pending={pending} />
      <VaultTabs vault={name} screen="DRules" />
      <TabPanel labelledBy={vaultTabId(name, "DRules")}>
      {locked ? (
        <UnlockCard vault={vault} pending={pending} onUnlock={onUnlock} />
      ) : (
        <>
          <p class="mut rules-intro">
            The only internet hosts {name} may reach; their traffic is on the Activity tab. A plugin's rule can't be removed, only blocked.
          </p>
          <div class="row-actions" style={{ justifyContent: "flex-start" }}>
            <button type="button" class="btn s" onClick={onAdd}>
              Add rule…
            </button>
          </div>
          <div class="rules-legend mut">
            <span title="Listed by the plugin and approved when you added it">
              <span class="badge r">fixed</span> plugin's own
            </span>
            <span title="Comes from a value you set, such as your git hosts">
              <span class="badge">your value</span> from your settings
            </span>
            <span title="Approved by you, one at a time">
              <span class="badge w">asked</span> approved by you
            </span>
            <span title="Added by you, or by an app with your approval. It can end by itself, and you can remove it.">
              <span class="badge">yours</span> added by you
            </span>
            <span title="Refused and never asked about again. Unblocking asks for your approval.">
              <span class="badge e">blocked</span> refused
            </span>
          </div>
          {error ? <ErrorBox text={error} onDismiss={onDismissError} recovery={error === FINGERPRINT_ERROR} /> : null}
          {loading ? <Loading /> : null}
          {list.length === 0 && !loading ? <Empty text="No rules yet." /> : null}
          {list.length > 0 ? (
            <div class="tw compact rules-table">
              <table class="tb compact">
                <thead>
                  <tr>
                    {head("host", "Host")}
                    {head("for", "Added by", "r-for")}
                    {head("via", "Provided by", "r-via")}
                    {head("kind", "Kind", "r-kind")}
                    {head("how", "Added", "r-how")}
                    <th class="r-act"></th>
                  </tr>
                </thead>
                <tbody>
                  {list.map((r) => {
                    const host = pick(r, "host", "Host");
                    const blocked = !!pick(r, "blocked", "Blocked");
                    const kind = kindLabel(pick(r, "kind", "Kind"), blocked);
                    // via: the plugin whose integration provided the host,
                    // such as azure-cli for a cluster Kubernetes added, or
                    // for Azure DevOps that Git added.
                    const via = asArray(pick(r, "via", "Via")).join(", ");
                    const plugins = asArray(pick(r, "plugins", "Plugins")).join(", ") || (r.manual ? r.app || "you" : "");
                    const how = r.expiresAt && !blocked ? endsIn(r.expiresAt, now) : pick(r, "how", "How");
                    return (
                      <tr key={host}>
                        <td class="mono clip" title={host} style={blocked ? { textDecoration: "line-through" } : undefined}>
                          {host}
                        </td>
                        <td class="mut clip" title={plugins}>
                          {plugins}
                        </td>
                        <td class="mut clip" title={via || (kind === "yours" ? "no plugin" : "the plugin's own")}>
                          {via || "—"}
                        </td>
                        <td>
                          <span class={"badge " + (kind === "fixed" ? "r" : kind === "asked" ? "w" : kind === "blocked" ? "e" : "")}>{kind}</span>
                        </td>
                        <td class="mut clip" title={r.expiresAt && !blocked ? how + " (" + pick(r, "how", "How") + ")" : how}>
                          {how}
                        </td>
                        <td style={{ textAlign: "right" }}>
                          {blocked ? (
                            pendingHost === host ? (
                              <span role="status">{"w" + waitingFor().slice(1)}</span>
                            ) : (
                              <button type="button" class="btn q s" onClick={() => onUnblock(host)}>
                                Unblock…
                              </button>
                            )
                          ) : kind === "your value" ? (
                            <a href={href("DVaultSettings", name)} class="btn q s">
                              Edit value
                            </a>
                          ) : kind === "yours" ? (
                            <button type="button" class="btn s d" onClick={() => onRemove(host)}>
                              Remove
                            </button>
                          ) : (
                            <button type="button" class="btn s d" onClick={() => onBlock(host)}>
                              Block
                            </button>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          ) : null}
        </>
      )}
      </TabPanel>
    </main>
  );
}

const RULE_TIMES = [
  { value: "15", label: "15 minutes" },
  { value: "60", label: "1 hour" },
  { value: "480", label: "8 hours" },
  { value: "1440", label: "24 hours" },
  { value: "0", label: "Until I remove it" },
];

/** AddRuleDialog adds a rule no plugin owns, for a while or until removed. */
export function AddRuleDialog({ vault, pending, error, onAdd, onClose, onDismissError }) {
  const [text, setText] = useState("");
  const [minutes, setMinutes] = useState("60");
  const host = ruleHost(text);
  const submit = () => {
    if (host && !pending) onAdd(host, Number(minutes));
  };
  useEffect(() => {
    if (pending) return undefined;
    const onKey = (e) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey, true);
    return () => window.removeEventListener("keydown", onKey, true);
  }, [pending, onClose]);
  return (
    <div class="dialog-back">
      <div class="dialog" role="dialog" aria-label="Add a rule">
        <h2 class="h">Add a rule</h2>
        <p class="mut small">Every plugin in {vault} can reach this host.</p>
        {error ? <ErrorBox text={error} onDismiss={onDismissError} /> : null}
        <label>
          <span class="lbl">Host</span>
          <input
            class="inp mono"
            value={text}
            autoFocus
            spellcheck={false}
            autocapitalize="off"
            autocomplete="off"
            placeholder="myvault.vault.azure.net"
            aria-describedby="add-rule-hint"
            onInput={(e) => setText(e.currentTarget.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") submit();
            }}
          />
        </label>
        <p id="add-rule-hint" class="mut small">
          {text && !host ? "Use a host name, such as api.example.com or *.example.com. IP addresses are not allowed." : "Port 443 unless you add another, such as :8443. TLS connections only."}
        </p>
        <SettingSelect id="rule-time" label="Allow for" value={minutes} options={RULE_TIMES} onChange={setMinutes} />
        {pending ? (
          <p role="status">{waitingFor()}</p>
        ) : (
          <div class="row-actions">
            <button type="button" class="btn q" onClick={onClose}>
              Cancel
            </button>
            <button type="button" class="btn p" onClick={submit} disabled={!host}>
              {withMethod("Add")}
            </button>
          </div>
        )}
      </div>
    </div>
  );
}

/** NameSetting edits a vault's display name. The key beside it is fixed:
 * files, exports and commands use it. Saving asks no Touch ID. */
function NameSetting({ vault, onConfigure }) {
  const key = vaultName(vault);
  const stored = String(pick(vault, "label", "Label") || "");
  const [draft, setDraft] = useState(stored);
  const [seen, setSeen] = useState(stored);
  if (stored !== seen) {
    setSeen(stored);
    setDraft(stored);
  }
  const clean = draft.trim();
  const changed = clean !== stored;
  const save = () => {
    if (changed && onConfigure) onConfigure({ label: clean });
  };
  return (
    <section>
      <h2 class="h" style={{ fontSize: "16px", marginBottom: "4px" }}>
        Name
      </h2>
      <div class="name-setting">
        <label>
          <span class="lbl">Display name</span>
          <input
            class="inp"
            value={draft}
            maxLength={64}
            placeholder={key}
            aria-describedby="vault-name-hint"
            onInput={(e) => setDraft(e.currentTarget.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") save();
              if (e.key === "Escape") setDraft(stored);
            }}
          />
        </label>
        <button type="button" class="btn s" disabled={!changed} onClick={save}>
          Save
        </button>
      </div>
      <p id="vault-name-hint" class="mut small">
        What the app shows. Empty shows the key. Key <code>{key}</code> never changes: files, exports and <code>cv</code> commands use it.
      </p>
    </section>
  );
}

export function VaultSettingsScreen({ vault, now, onKeep, onLock, pending, onDestroy, onConfigure, onShells, error, onDismissError }) {
  const name = vaultName(vault);
  return (
    <main class="page">
      <VaultHeader vault={vault} now={now} onKeep={onKeep} onLock={onLock} pending={pending} />
      <VaultTabs vault={name} screen="DVaultSettings" />
      <TabPanel labelledBy={vaultTabId(name, "DVaultSettings")}>
      <p class="mut">For {vaultLabel(vault)} only. Settings for the whole app are behind the gear at the top right.</p>
      {error ? <ErrorBox text={error} onDismiss={onDismissError} recovery={error === FINGERPRINT_ERROR} /> : null}
      <NameSetting vault={vault} onConfigure={onConfigure} />
      <section>
        <h2 class="h" style={{ fontSize: "16px", marginBottom: "4px" }}>
          Unlocking
        </h2>
        <SettingSelect
          id="unlock-for"
          label="Unlock for"
          hint={"How long " + name + " stays open after it is unlocked. Changing this asks for your approval."}
          value={normalizeDuration(pick(vault, "unlockFor", "UnlockFor") || "15m")}
          options={withStoredOption(
            UNLOCK_FOR_OPTIONS,
            normalizeDuration(pick(vault, "unlockFor", "UnlockFor") || "15m"),
            normalizeDuration(pick(vault, "unlockFor", "UnlockFor") || "15m")
          )}
          onChange={(v) => onConfigure && onConfigure({ unlockFor: v })}
        />
      </section>
      <section>
        <h2 class="h" style={{ fontSize: "16px", marginBottom: "4px" }}>
          Resources
        </h2>
        <SettingSelect
          id="memory"
          label="Memory"
          hint={"For " + name + "'s VM. Takes effect the next time it unlocks."}
          value={String(pick(vault, "memoryMB", "MemoryMB") || 2048)}
          options={withStoredOption(
            [
              { value: "2048", label: "2 GB" },
              { value: "1024", label: "1 GB" },
              { value: "4096", label: "4 GB" },
            ],
            String(pick(vault, "memoryMB", "MemoryMB") || 2048),
            formatMemory(pick(vault, "memoryMB", "MemoryMB") || 2048)
          )}
          onChange={(v) => onConfigure && onConfigure({ memoryMB: Number(v) })}
        />
        <SettingSelect
          id="cpus"
          label="CPUs"
          hint="Takes effect the next time it unlocks."
          value={String(pick(vault, "cpus", "CPUs") || 2)}
          options={withStoredOption(
            [
              { value: "2", label: "2" },
              { value: "1", label: "1" },
              { value: "4", label: "4" },
            ],
            String(pick(vault, "cpus", "CPUs") || 2)
          )}
          onChange={(v) => onConfigure && onConfigure({ cpus: Number(v) })}
        />
      </section>
      <section>
        <h2 class="h" style={{ fontSize: "16px", marginBottom: "4px" }}>
          Shells
        </h2>
        <div class="setting-row">
          <div class="copy">
            <div class="body-strong">{pick(vault, "shells", "Shells") ? "Shells are allowed" : "Shells are off"}</div>
            <div class="mut small">
              A shell is a terminal inside {name} with every plugin's tools and sign-ins. Turning this on asks for your approval. Turning it off closes any open shell.
            </div>
          </div>
          <button
            type="button"
            class="switch"
            role="switch"
            aria-label="Allow shells"
            aria-checked={pick(vault, "shells", "Shells") ? "true" : "false"}
            onClick={() => onShells && onShells(!pick(vault, "shells", "Shells"))}
          />
        </div>
      </section>
      <section class="careful">
        <h2 class="h" style={{ fontSize: "16px", margin: "12px 0 4px" }}>
          Careful
        </h2>
        <div class="setting-row">
          <div class="copy">
            <div class="body-strong">Destroy {vaultLabel(vault)}</div>
            <div class="mut small">Deletes the vault, its disk and every sign-in in it. Cannot be undone.</div>
          </div>
          <button type="button" class="btn s d" onClick={onDestroy}>
            Destroy…
          </button>
        </div>
      </section>
      </TabPanel>
    </main>
  );
}

export function CatalogScreen({ plugins, installed, settings, loading, error, onCatalogSettings, onDismissError, forVault, forVaultLabel }) {
  const list = asArray(plugins);
  const cat = (settings && settings.catalog) || {};
  return (
    <main class="page">
      <div class="page-head">
        <div>
          <h1 class="h">Plugin catalog</h1>
          <p>Plugins from the sources below. Add one to a vault here or from the vault’s Plugins tab.</p>
        </div>
      </div>
      {error ? <ErrorBox text={error} onDismiss={onDismissError} recovery={error === FINGERPRINT_ERROR} /> : null}
      {loading ? <Loading /> : null}
      <div class="seg">
        <span class="on">All {list.length}</span>
      </div>
      {list.length === 0 && !loading ? <Empty text="No plugins in the catalog." /> : null}
      <div class="catalog-grid">
        {list.map((p) => {
          const id = pluginId(p);
          const where = Object.keys(installed)
            .filter((v) => asArray(installed[v]).some((r) => pluginId(r) === id))
            .join(", ");
          return (
            <div class="catalog-card" key={id} role="article" aria-label={pluginName(p)}>
              <div style={{ display: "flex", justifyContent: "space-between" }}>
                <span class="h" style={{ fontSize: "15px" }}>
                  {pluginName(p)}
                </span>
                {pick(p, "official", "Official") ? <span class="badge r">Official</span> : null}
              </div>
              <p class="mut" style={{ margin: 0, fontSize: "13px", flex: 1 }}>
                {pick(p, "description", "Description")}
              </p>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <span class="mut" style={{ fontSize: "12px" }}>
                  {where ? "In " + where : "Not added"}
                </span>
                {forVault && asArray(installed[forVault]).some((r) => pluginId(r) === id) ? (
                  <span class="mut small">Already in {forVaultLabel || forVault}</span>
                ) : (
                  <a href={forVault ? href("DInstall", id, forVault) : href("DInstall", id)} class="btn s">
                    {forVault ? "Add to " + (forVaultLabel || forVault) + "…" : "Add to a vault…"}
                  </a>
                )}
              </div>
            </div>
          );
        })}
      </div>
      <section>
        <h2 class="h" style={{ fontSize: "16px" }}>
          Sources
        </h2>
        <p class="mut">Every plugin is a GitHub release checked against its SHA256SUMS.</p>
        <div class="tw">
          <table class="tb">
            <thead>
              <tr>
                <th>Source</th>
                <th>Repository</th>
                <th>Plugins</th>
                <th>Added</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td>Official</td>
                <td class="mono">github.com/dlebee/credential-vault</td>
                <td class="mut">{list.length} plugins</td>
                <td class="mut">built in</td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>
      <section>
        <h2 class="h" style={{ fontSize: "16px" }}>
          Updates and development
        </h2>
        <SettingSelect
          id="check-updates"
          label="Check for plugin updates"
          value={cat.checkUpdates || "daily"}
          options={[
            { value: "daily", label: "Daily" },
            { value: "weekly", label: "Weekly" },
            { value: "never", label: "Never" },
          ]}
          onChange={(v) => onCatalogSettings({ ...cat, checkUpdates: v })}
        />
        <SettingSelect
          id="install-updates"
          label="Install updates"
          hint="An update that asks for new hosts or tools always waits for you."
          value={cat.installUpdates || "ask"}
          options={[
            { value: "ask", label: "Ask me" },
            { value: "auto", label: "Automatically, if nothing new is asked" },
          ]}
          onChange={(v) => onCatalogSettings({ ...cat, installUpdates: v })}
        />
        <SettingSelect
          id="dev-folder"
          label="Load plugins from a folder"
          hint="For building your own plugin. Shows a Developer badge on the vault that uses it."
          value={cat.developerFolder ? "on" : "off"}
          options={[
            { value: "off", label: "Off" },
            { value: "on", label: "On" },
          ]}
          onChange={(v) => onCatalogSettings({ ...cat, developerFolder: v === "on" })}
        />
      </section>
    </main>
  );
}

function megabytes(n) {
  return (Number(n || 0) / (1 << 20)).toFixed(1) + " MB";
}

/** InstallProgress says what an install is doing right now: a download
 * with a real bar, the Touch ID wait, or the copy into the vault. Before
 * the first of these it shows fallback, with a moving bar when bar is set. */
export function InstallProgress({ progress, fallback, bar }) {
  const p = progress || {};
  if (p.phase === "download") {
    const total = Number(p.total || 0);
    const done = Math.min(Number(p.done || 0), total || Infinity);
    return (
      <div class="install-progress" role="status">
        <div class="with-lock">
          <Lock id="install" size={28} busy calm />
          Downloading {p.item || "tools"} · {megabytes(done)}
          {total ? " of " + megabytes(total) : ""}
        </div>
        <progress max={total || 1} value={total ? done : 0} aria-label={"Downloading " + (p.item || "tools")} />
      </div>
    );
  }
  if (p.phase === "approve") {
    return (
      <div class="install-progress" role="status">
        <div class="with-lock">
          <Lock id="install" size={28} waiting calm />
          {"Downloads done and checked. " + waitingFor()}
        </div>
      </div>
    );
  }
  if (p.phase === "transfer") {
    return (
      <div class="install-progress" role="status">
        <div class="with-lock">
          <Lock id="install" size={28} busy calm />
          Installing in the vault…
        </div>
        <progress aria-label="Installing in the vault" />
      </div>
    );
  }
  return (
    <div class="install-progress" role="status">
      {fallback}
      {bar ? <progress aria-label={fallback} /> : null}
    </div>
  );
}

export function InstallScreen({ plan, vaults, pluginsByVault, selectedVault, setSelectedVault, fixedVault, variables, setVariables, customHost, setCustomHost, pending, error, onAdd, onCancel, onDismissError, progress, optionalChosen, onToggleOptional }) {
  if (!plan) {
    return (
      <main class="page">
        {progress && progress.phase === "download" ? (
          <InstallProgress progress={progress} />
        ) : (
          <Loading text="Reading the plugin and checking its tools…" />
        )}
        {error ? <ErrorBox text={error} onDismiss={onDismissError} recovery={error === FINGERPRINT_ERROR} /> : null}
      </main>
    );
  }
  const vars = asArray(pick(plan, "variables", "Variables"));
  const hosts = asArray(pick(plan, "hosts", "Hosts"));
  // A host that comes from a value picked above (such as git's hosts) is
  // "you picked it"; every other host is the plugin's own.
  const pickedValues = new Set(
    Object.values(variables || {})
      .flat()
      .map((v) => String(v).toLowerCase())
  );
  const pickedHost = (h) => pickedValues.has(String(h).toLowerCase().replace(/:\d+$/, ""));
  const tools = asArray(pick(plan, "tools", "Tools"));
  const optional = asArray(pick(plan, "optional", "Optional"));
  const daemons = asArray(pick(plan, "daemons", "Daemons"));
  const exports = asArray(pick(plan, "exports", "Exports"));
  const vault = selectedVault;
  return (
    <main class="page">
      <div class="page-head">
        <div>
          <h1 class="h">Add {pick(plan, "name", "Name")}</h1>
          <p>
            Official · {pick(plan, "repository", "Repository")}
            {pick(plan, "path", "Path") ? " · " + pick(plan, "path", "Path") : ""}
          </p>
        </div>
      </div>
      {error ? <ErrorBox text={error} onDismiss={onDismissError} recovery={error === FINGERPRINT_ERROR} /> : null}
      <div class="st r">
        <span class="g r" />
        <b>Download checked</b>
        <span>
          {pick(plan, "tag", "Tag")} matches its SHA256SUMS
        </span>
      </div>
      {fixedVault ? (
        <p class="install-into" aria-label="Into vault">
          Into <b>{vaultLabel(vaults.find((v) => vaultName(v) === vault) || { name: vault })}</b>
          <span class="mut small">
            {" · "}
            {vaults.some((v) => vaultName(v) === vault && vaultState(v) !== "open") ? "locked · unlocking it adds it" : "open"}
          </span>
        </p>
      ) : (
      <section>
        <h3 class="h">Which vault</h3>
        <div style={{ display: "flex", flexWrap: "wrap", gap: "8px" }}>
          {vaults.map((v) => {
            const n = vaultName(v);
            const has = asArray(pluginsByVault[n]).some((p) => pluginId(p) === pick(plan, "id", "ID"));
            return (
              <button
                type="button"
                key={n}
                class={"vault-pick" + (vault === n ? " on" : "")}
                disabled={has}
                onClick={() => setSelectedVault(n)}
              >
                <span class={"dot" + (vault === n ? " on" : "")} />
                <span>
                  <b>{vaultLabel(v)}</b>
                  <div class="mut small">{has ? "already has " + pick(plan, "name", "Name") : vaultState(v) !== "open" ? "locked · unlocking it adds it" : "open"}</div>
                </span>
              </button>
            );
          })}
        </div>
      </section>
      )}
      {vars.map((vr) => {
        const vname = pick(vr, "name", "Name");
        const choices = asArray(pick(vr, "choices", "Choices"));
        const selected = asArray(variables[vname]);
        return (
          <section key={vname}>
            <h3 class="h">{pick(vr, "description", "Description") || vname}</h3>
            <div style={{ display: "flex", flexWrap: "wrap", gap: "8px" }}>
              {choices.map((c) => {
                const on = selected.includes(c);
                return (
                  <button
                    type="button"
                    key={c}
                    class={"choice" + (on ? " on" : "")}
                    aria-pressed={on}
                    onClick={() => {
                      const next = on ? selected.filter((x) => x !== c) : selected.concat(c);
                      setVariables({ ...variables, [vname]: next });
                    }}
                  >
                    <span class={"dot" + (on ? " on" : "")} />
                    <span class="mono">{c}</span>
                  </button>
                );
              })}
            </div>
            {pick(vr, "custom", "Custom") ? (
              <div style={{ display: "flex", gap: "8px", alignItems: "flex-end", marginTop: "8px" }}>
                <label style={{ flex: 1 }}>
                  <span class="lbl">Your own host</span>
                  <input class="inp" value={customHost} placeholder="git.example.com" onInput={(e) => setCustomHost(e.currentTarget.value)} />
                  <span class="mut small">A host name or *.domain, never a bare *.</span>
                </label>
                <button
                  type="button"
                  class="btn s"
                  onClick={() => {
                    if (!customHost) return;
                    setVariables({ ...variables, [vname]: selected.concat(customHost) });
                    setCustomHost("");
                  }}
                >
                  Add
                </button>
              </div>
            ) : null}
          </section>
        );
      })}
      <section>
        <h3 class="h">Internet it may reach</h3>
        {hosts.length === 0 ? <Empty text="No fixed hosts." /> : null}
        {hosts.length > 0 ? (
          <div class="tw">
            <table class="tb">
              <thead>
                <tr>
                  <th>Host</th>
                  <th>Why</th>
                </tr>
              </thead>
              <tbody>
                {hosts.map((h) => (
                  <tr key={h}>
                    <td class="mono">{h}</td>
                    <td>{pickedHost(h) ? "you picked it above" : "the plugin needs it"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : null}
        <p class="mut small">{pick(plan, "dynamic", "Dynamic") ? "May ask for your approval to reach more hosts later." : "It never asks for other hosts."}</p>
      </section>
      <section>
        <h3 class="h">What it brings</h3>
        <div class="tw">
          <table class="tb">
            <thead>
              <tr>
                <th>Part</th>
                <th>What it does</th>
              </tr>
            </thead>
            <tbody>
              {tools.map((t) => (
                <tr key={pick(t, "name", "Name")}>
                  <td>
                    <b>{pick(t, "name", "Name")}</b> <span class="mono">{pick(t, "range", "Range") || pick(t, "version", "Version")}</span>
                  </td>
                  <td>{pick(t, "source", "Source") || "tool"}</td>
                </tr>
              ))}
              {optional.map((t) => {
                const name = pick(t, "name", "Name");
                const range = pick(t, "range", "Range");
                const on = !!(optionalChosen && optionalChosen[name]);
                return (
                  <tr key={name} class="install-optional">
                    <td>
                      <label>
                        <input
                          type="checkbox"
                          checked={on}
                          disabled={!onToggleOptional || pending}
                          onChange={() => onToggleOptional && onToggleOptional(name)}
                          aria-label={"Also add " + name}
                        />{" "}
                        <b>{name}</b> <span class="mut">optional</span>
                      </label>
                      {range ? <div class="mut small mono">{"newest within " + range}</div> : null}
                    </td>
                    <td>{pick(t, "description", "Description")}</td>
                  </tr>
                );
              })}
              {daemons.map((d) => (
                <tr key={pick(d, "name", "Name")}>
                  <td>
                    <b>{pick(d, "name", "Name")}</b> <span class="mut">(daemon)</span>
                  </td>
                  <td>runs in the vault</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
      <section>
        <h3 class="h">Files it makes on your Mac</h3>
        {exports.length === 0 ? <Empty text="No files." /> : null}
        {exports.map((f) => (
          <div class="copyline" key={f}>
            <code>{"~/.cv/exports/" + pick(plan, "id", "ID") + "/" + f}</code>
            <CopyButton value={"~/.cv/exports/" + pick(plan, "id", "ID") + "/" + f} />
          </div>
        ))}
      </section>
      <div class="row-actions install-bar">
        <button type="button" class="btn q" onClick={onCancel}>
          Cancel
        </button>
        {pending ? (
          <InstallProgress progress={progress} fallback="Preparing the install…" />
        ) : (
          <button type="button" class="btn p" onClick={onAdd} disabled={!vault}>
            {vault && vaults.find((v) => vaultName(v) === vault && vaultState(v) !== "open")
              ? "Unlock " + vault + " and add with " + (authName() || "authentication")
              : withMethod("Add")}
          </button>
        )}
      </div>
    </main>
  );
}

export function SettingsGeneral({ settings, onSave, error, onDismissError, children }) {
  const g = (settings && settings.general) || {};
  const yn = [
    { value: "yes", label: "Yes" },
    { value: "no", label: "No" },
  ];
  return (
    <main class="page">
      <div class="page-head">
        <div>
          <h1 class="h">Settings</h1>
          <p>For the whole app and every vault. A vault's own settings are on its Settings tab.</p>
        </div>
      </div>
      <SettingsTabs screen="DSettings" />
      <TabPanel labelledBy={settingsTabId("DSettings")}>
      {error ? <ErrorBox text={error} onDismiss={onDismissError} /> : null}
      <div style={{ maxWidth: "820px", display: "flex", flexDirection: "column", gap: "20px" }}>
        <section>
          <h2 class="h" style={{ fontSize: "16px" }}>
            Locking
          </h2>
          <SettingSelect id="lock-sleep" label="Lock every vault when the Mac sleeps" hint="Also when the screen locks." value={g.lockOnSleep ? "yes" : "no"} options={yn} onChange={(v) => onSave({ lockOnSleep: v === "yes", startAtLogin: !!g.startAtLogin, menuBar: !!g.menuBar, appearance: g.appearance || "dark", maxUnlock: g.maxUnlock || "8h" })} />
          <SettingSelect
            id="max-unlock"
            label="Longest a vault may stay open"
            hint="Caps every vault's own unlock time."
            value={g.maxUnlock || "8h"}
            options={[
              { value: "8h", label: "8 hours" },
              { value: "1h", label: "1 hour" },
              { value: "24h", label: "24 hours" },
            ]}
            onChange={(v) => onSave({ lockOnSleep: !!g.lockOnSleep, startAtLogin: !!g.startAtLogin, menuBar: !!g.menuBar, appearance: g.appearance || "dark", maxUnlock: v })}
          />
        </section>
        <section>
          <h2 class="h" style={{ fontSize: "16px" }}>
            App
          </h2>
          <SettingSelect id="start-login" label="Start at login" hint="Opens in the menu bar and shows the buddy." value={g.startAtLogin ? "yes" : "no"} options={yn} onChange={(v) => onSave({ lockOnSleep: !!g.lockOnSleep, startAtLogin: v === "yes", menuBar: !!g.menuBar, appearance: g.appearance || "dark", maxUnlock: g.maxUnlock || "8h" })} />
          <SettingSelect
            id="appearance"
            label="Appearance"
            value={g.appearance || "dark"}
            options={[
              { value: "dark", label: "Dark" },
              { value: "light", label: "Light" },
              { value: "system", label: "Match the Mac" },
            ]}
            onChange={(v) => onSave({ lockOnSleep: !!g.lockOnSleep, startAtLogin: !!g.startAtLogin, menuBar: !!g.menuBar, appearance: v, maxUnlock: g.maxUnlock || "8h" })}
          />
          <SettingSelect
            id="menubar"
            label="Menu bar icon"
            hint="Shows how many vaults are open."
            value={g.menuBar ? "show" : "hide"}
            options={[
              { value: "show", label: "Show" },
              { value: "hide", label: "Hide" },
            ]}
            onChange={(v) => onSave({ lockOnSleep: !!g.lockOnSleep, startAtLogin: !!g.startAtLogin, menuBar: v === "show", appearance: g.appearance || "dark", maxUnlock: g.maxUnlock || "8h" })}
          />
        </section>
        {children}
      </div>
      </TabPanel>
    </main>
  );
}

export function SettingsBuddy({ settings, vaults, now, onSave, onLock, onUnlock, onKeep, error, onDismissError }) {
  const b = (settings && settings.buddy) || {};
  return (
    <main class="page">
      <div class="page-head">
        <div>
          <h1 class="h">Settings</h1>
          <p>For the whole app and every vault. A vault's own settings are on its Settings tab.</p>
        </div>
      </div>
      <SettingsTabs screen="DSetBuddy" />
      <TabPanel labelledBy={settingsTabId("DSetBuddy")}>
      {error ? <ErrorBox text={error} onDismiss={onDismissError} /> : null}
      <BuddyPreview now={now} keepOpenAdds={b.keepOpenAdds || "15m"} slim={b.size === "slim"} />
      <section>
        <h2 class="h" style={{ fontSize: "16px" }}>
          Buddy
        </h2>
        <SettingSelect
          id="buddy-show"
          label="Show the buddy"
          value={b.show || "always"}
          options={[
            { value: "always", label: "Always" },
            { value: "open", label: "Only while a vault is open" },
            { value: "never", label: "Never" },
          ]}
          onChange={(v) => onSave({ ...b, show: v })}
        />
        <SettingSelect
          id="buddy-size"
          label="Size"
          hint="Slim is about a third narrower."
          value={b.size || "normal"}
          options={[
            { value: "normal", label: "Normal" },
            { value: "slim", label: "Slim" },
          ]}
          onChange={(v) => onSave({ ...b, size: v })}
        />
        <SettingSelect
          id="buddy-vaults"
          label="Which vaults"
          value={b.vaults || "all"}
          options={[
            { value: "all", label: "Every vault" },
            { value: "open", label: "Open vaults only" },
          ]}
          onChange={(v) => onSave({ ...b, vaults: v })}
        />
      </section>
      <section>
        <h2 class="h" style={{ fontSize: "16px" }}>
          Reminders
        </h2>
        <SettingSelect
          id="buddy-remind"
          label="Remind me before a vault locks"
          hint="The vault’s ring turns amber and the reminder slides in."
          value={b.remindBefore || "2m"}
          options={[
            { value: "2m", label: "2 minutes before" },
            { value: "5m", label: "5 minutes before" },
            { value: "0", label: "Don't remind me" },
          ]}
          onChange={(v) => onSave({ ...b, remindBefore: v })}
        />
        <SettingSelect
          id="buddy-notify"
          label="Also send a notification"
          value={b.notify ? "yes" : "no"}
          options={[
            { value: "no", label: "No" },
            { value: "yes", label: "Yes" },
          ]}
          onChange={(v) => onSave({ ...b, notify: v === "yes" })}
        />
      </section>
      </TabPanel>
    </main>
  );
}

function reminderBody(name) {
  if (name === "git") return "git pull and push through git stop working when it locks.";
  return "Tools that use " + name + " stop working when it locks.";
}

// BuddyPreview is a fixed sample of the buddy for Settings: made-up vaults,
// never the user's own, so it looks the same with or without vaults.
// The buddy is on the left and the reminder it slides in is on the right.
function BuddyPreview({ now, keepOpenAdds, slim }) {
  const t = typeof now === "number" ? now : Date.now();
  const iso = (ms) => new Date(t + ms).toISOString();
  const sample = [
    { name: "prod", state: "open", openUntil: iso((12 * 60 + 40) * 1000), unlockFor: "15m" },
    { name: "git", state: "open", openUntil: iso(118 * 1000), unlockFor: "15m" },
    { name: "research", state: "locked", unlockFor: "15m" },
  ];
  const none = () => {};
  return (
    <section class="buddy-preview" aria-label="Vault buddy preview">
      <div class="buddy-preview-col">
        <div class="lbl">Buddy</div>
        <BuddyCard vaults={sample} now={t} onLock={none} onUnlock={none} onKeep={none} onOpen={none} keepOpenAdds={keepOpenAdds} slim={slim} preview />
      </div>
      <div class="buddy-preview-col">
        <div class="lbl">How it works</div>
        <div class="mut small">
          <p>Floats above other apps where you put it, and comes back there. The arrow on top opens Credential Vault. When the buddy is not showing, <b>Show vault buddy</b> in the menu of the menu bar or tray icon brings it back.</p>
          <p>
            Each vault is a lock that empties with the time left. Press it to <b>Lock</b> or <b>Unlock</b>; the key locks every vault. With more than three vaults it shows the open ones; press the number under them to see all. Unlock and Keep open ask for your approval.
          </p>
          <p>
            Before a vault locks, a bubble pops out beside the buddy with <b>{keepOpenLabel(keepOpenAdds)}</b>; its × lets it lock.
          </p>
          <p>The buddy shows only once a vault exists.</p>
        </div>
      </div>
    </section>
  );
}

export function MainReminder({ vault, now, name, time, onKeep, onLock }) {
  return (
    <div class="banner reminder-banner" style={{ "--tone": toneColor(vault, now) }} role="alert">
      <VaultLock vault={vault} now={now} size={34} />
      <span class="banner-text">
        {name} locks in{" "}
        <span class="mono" style={{ color: "var(--tone)" }}>
          {time}
        </span>
        . {reminderBody(name)}
      </span>
      <div class="row-actions">
        <button type="button" class="btn p s" onClick={onKeep}>
          Keep open
        </button>
        <button type="button" class="btn q s" onClick={onLock}>
          Lock now
        </button>
      </div>
    </div>
  );
}

// An app asks either to unlock a vault or to keep an open one open longer;
// the approval text starts with which.
const asksToExtend = (reason) => String(reason || "").startsWith("keep vault ");

export function ApprovalBanner({ app, vault, reason }) {
  return (
    <div class="banner ask-banner" role="status">
      <Lock id={"ask " + vault} size={34} waiting calm />
      <span>
        {app} is asking to {asksToExtend(reason) ? "keep " + vault + " open" : "unlock " + vault}: {reason}
      </span>
    </div>
  );
}

const BI = { width: 18, height: 18, viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", "stroke-width": "2", "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true" };
const IconPlus = () => (
  <svg {...BI}>
    <path d="M12 6v12M6 12h12" />
  </svg>
);
const IconAsk = () => (
  <svg {...BI}>
    <path d="M9.1 9a3 3 0 0 1 5.8 1c0 2-3 3-3 3" />
    <path d="M12 17h.01" />
  </svg>
);
const IconKey = () => (
  <svg {...BI}>
    <circle cx="8" cy="15" r="4" />
    <path d="M10.8 12.2 20 3M16 7l3 3M18 5l2 2" />
  </svg>
);
const IconOpen = () => (
  <svg {...BI}>
    <path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6M15 3h6v6M10 14 21 3" />
  </svg>
);
/** BuddyDial is one vault: its name above, and its lock, which empties with
 * the time left. A press unlocks or locks it. Locking soon adds a small Keep
 * open button at its side. */
function BuddyDial({ v, now, soon, slim, small, working, asking, onLock, onUnlock, onKeep, onOpen }) {
  const name = vaultName(v);
  const open = vaultState(v) === "open";
  const state = !open ? "locked" : soon ? "soon" : "open";
  const left = open ? formatMSS(remainingMs(pick(v, "openUntil", "OpenUntil"), now)) : "";
  const status = !open ? "locked" : soon ? sidebarSoon(v, now) : openText(v, now);
  const busy = working === name;
  // One lock for every state, under the button, so it can move from one to
  // the next.
  const lock = <VaultLock vault={v} now={now} size={small ? 26 : slim ? 32 : 40} waiting={asking || (busy && !open)} busy={busy && open} />;
  return (
    <div class={"dial " + state} title={vaultLabel(v) + " · " + status}>
      <div class="dial-face">
        {lock}
        {asking || busy ? (
          <span class={"dial-in " + (asking ? "ask" : "wait")} role="status" aria-label={(asking ? "Asking to unlock " : "Waiting for ") + name} title={asking ? waitingFor() : undefined} />
        ) : (
          <button type="button" class="dial-in" aria-label={open ? "Lock" : "Unlock"} title={(open ? "Lock " : "Unlock ") + name} disabled={!!working} onClick={() => (open ? onLock(name) : onUnlock(name))} />
        )}
        {asking ? (
          <span class="dial-q" aria-hidden="true">
            <IconAsk />
          </span>
        ) : state === "soon" && !busy ? (
          <button type="button" class="dial-keep" aria-label="Keep open" title={"Keep " + name + " open"} disabled={!!working} onClick={() => onKeep(name)}>
            <IconPlus />
          </button>
        ) : null}
      </div>
      <span class="dial-name" title="Double-click to open the app" onDblClick={() => onOpen && onOpen()}>
        {vaultLabel(v)}
      </span>
      {small && !asking && !busy && !open ? null : (
        <span class="dial-time mono" style={{ color: toneColor(v, now) }}>
          {asking ? "asking" : busy ? (slim ? "wait" : "waiting") : open ? left : "locked"}
        </span>
      )}
      <span class="sr-only">{status}</span>
    </div>
  );
}

/** BuddyBubble is the speech bubble beside the pill when a vault is about
 * to lock: its name, the time left, Keep open, and a × to let it lock. */
function BuddyBubble({ v, now, side, working, keepOpenAdds, onKeep, onDismiss }) {
  const name = vaultName(v);
  return (
    <div class={"bud-bubble " + (side === "left" ? "to-right" : "to-left")} style={{ "--tone": toneColor(v, now) }} role="alert" aria-label={vaultLabel(v) + " locks soon"}>
      <div class="bub-top">
        <b>{vaultLabel(v)}</b> locks in <span class="mono">{formatMSS(remainingMs(pick(v, "openUntil", "OpenUntil"), now))}</span>
        {onDismiss ? (
          <button type="button" class="bub-x" aria-label="Let it lock" title="Let it lock" onClick={() => onDismiss(v)}>
            ×
          </button>
        ) : null}
      </div>
      <button type="button" class="btn s bub-keep" disabled={!!working} onClick={() => onKeep(name)}>
        {working === name ? "Waiting…" : keepOpenLabel(keepOpenAdds)}
      </button>
    </div>
  );
}

/** AskBubble is the speech bubble beside the pill while an app asks to
 * unlock a vault, or to keep it open longer: who asks, for which vault, and why. Touch ID answers. */
function AskBubble({ approval, side }) {
  const app = approval.app || "An app";
  const vault = approval.vault || "a vault";
  // The reason is the Touch ID text: "unlock vault “dev” for 7 minutes
  // because Claude Desktop asked: “push the branch”". Show the parts.
  const reason = String(approval.reason || "");
  const asked = reason.match(/asked: “([^]*)”\s*$/);
  const why = asked ? asked[1] : reason;
  const span = reason.match(/ for (\d+ (?:minutes?|hours?))/);
  const extend = asksToExtend(reason);
  return (
    <div class={"bud-bubble bud-ask " + (side === "left" ? "to-right" : "to-left")} role="status" aria-label={app + " asks to " + (extend ? "keep " + vault + " open" : "unlock " + vault)}>
      <div class="bub-top">
        <span>
          <b>{app}</b> asks to {extend ? "keep" : "unlock"} <b>{vault}</b>
          {extend ? " open" : ""}
          {span ? " for " + span[1] : ""}
        </span>
      </div>
      {why ? <div class="bub-why">“{why}”</div> : null}
      <div class="bub-hint">Answer in the approval prompt</div>
    </div>
  );
}

// BUDDY_ALL is how many vaults the pill shows in full. With more it shows the
// open ones and a count, and the count opens the grid with every vault.
const BUDDY_ALL = 3;

const IconFold = () => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path d="M4 9h5V4M20 15h-5v5M9 9 3 3M15 15l6 6" />
  </svg>
);

export function BuddyCard({ vaults, none = "No vaults yet", now, onLock, onLockAll, onUnlock, onKeep, reminder, preview, onDismissReminder, onOpen, keepOpenAdds, onDragStart, cardRef, working, side, bubbleHidden, onDismissBubble, note, onDismissNote, approval, slim }) {
  const anyOpen = vaults.some((v) => vaultState(v) === "open");
  const soonOf = (v) => {
    const open = vaultState(v) === "open";
    const reminded = open && reminder && vaultName(reminder) === vaultName(v);
    return open && (reminded || vaultStatusSoon(v, now));
  };
  // The bubble is for the vault that locks first among those locking soon,
  // unless the user waved it off for this window.
  const bubble = vaults
    .filter((v) => soonOf(v) && !(bubbleHidden && bubbleHidden(v)))
    .sort((a, b) => remainingMs(pick(a, "openUntil", "OpenUntil"), now) - remainingMs(pick(b, "openUntil", "OpenUntil"), now))[0];
  // A short note from the app (such as which sign-in gh uses) shows in the
  // same place when no vault is about to lock.
  // An app asking to unlock comes first: it waits on the person now.
  const ask = approval && (approval.vault || approval.app) ? approval : null;
  const showBubble = !ask && bubble;
  const showNote = !ask && !bubble && note;
  const many = vaults.length > BUDDY_ALL;
  const [all, setAll] = useState(false);
  const wide = many && all;
  // The grid folds once a vault opens: that is what it was opened for.
  const openNames = vaults.filter((v) => vaultState(v) === "open").map(vaultName);
  const wasOpen = useRef(openNames);
  useEffect(() => {
    if (openNames.some((n) => !wasOpen.current.includes(n))) setAll(false);
    wasOpen.current = openNames;
  }, [openNames.join("\n")]);
  // A locked vault stays in the pill while it is being unlocked.
  const dials = many && !wide ? vaults.filter((v) => vaultState(v) === "open" || working === vaultName(v) || (ask && ask.vault === vaultName(v))) : vaults;
  const rest = vaults.length - dials.length;
  return (
    <div class={"buddy-wrap" + (slim ? " slim" : "") + (ask || bubble || showNote ? " has-bubble" : "") + (side === "left" ? " side-left" : "")} ref={cardRef}>
      {ask ? <AskBubble approval={ask} side={side} /> : null}
      {showBubble ? <BuddyBubble v={bubble} now={now} side={side} working={working} keepOpenAdds={keepOpenAdds} onKeep={onKeep} onDismiss={onDismissBubble} /> : null}
      {showNote ? (
        <div class={"bud-bubble bud-note " + (side === "left" ? "to-right" : "to-left")} role="status">
          <div class="bub-top">
            {note}
            {onDismissNote ? (
              <button type="button" class="bub-x" aria-label="Dismiss" title="Dismiss" onClick={onDismissNote}>
                ×
              </button>
            ) : null}
          </div>
        </div>
      ) : null}
      <div
        class={"buddy bud" + (wide ? " wide" : "") + (onDragStart ? " drag" : "")}
        role={preview ? undefined : "dialog"}
        aria-label={preview ? undefined : "Vault buddy"}
        onPointerDown={onDragStart}
        onContextMenu={(e) => {
          // A right-click does nothing: no browser menu, and the buddy stays.
          // A two-finger tap on a trackpad is one, so it must not hide it.
          if (!preview) e.preventDefault();
        }}
      >
        <button type="button" class="bud-ib bud-open" aria-label="Open Credential Vault" title="Open Credential Vault" onClick={() => onOpen && onOpen()}>
          <IconOpen />
        </button>
        {wide ? (
          <button type="button" class="bud-ib bud-fold" aria-label="Show open vaults only" title="Show open vaults only" onClick={() => setAll(false)}>
            <IconFold />
          </button>
        ) : null}
        <span class="bud-line" />
        {vaults.length === 0 && none ? <p class="empty">{none}</p> : null}
        <div class="bud-dials" style={wide ? { gridTemplateColumns: "repeat(" + (vaults.length > 8 ? 3 : 2) + ", 68px)" } : undefined}>
          {dials.map((v) => {
            const name = vaultName(v);
            const soon = soonOf(v);
            return <BuddyDial key={name} v={v} now={now} soon={soon} slim={slim} small={wide} working={working} asking={!!ask && ask.vault === name} onLock={onLock} onUnlock={onUnlock} onKeep={onKeep} onOpen={onOpen} />;
          })}
        </div>
        {many && !wide ? (
          <button type="button" class="bud-more" aria-label={"Show all " + vaults.length + " vaults"} title="Show all vaults" onClick={() => setAll(true)}>
            <b>{rest ? "+" + rest : vaults.length}</b>
            {rest ? "locked" : "all"}
          </button>
        ) : null}
        <span class="bud-line" />
        <div class="bud-foot">
          <button
            type="button"
            class="bud-ib"
            aria-label="Lock all"
            title="Lock all vaults"
            disabled={!anyOpen || !!working}
            onClick={() => (onLockAll ? onLockAll() : vaults.forEach((v) => vaultState(v) === "open" && onLock(vaultName(v))))}
          >
            <IconKey />
          </button>
        </div>
      </div>
    </div>
  );
}

function formatWhen(iso) {
  if (!iso) return "not used yet";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return d.toLocaleString("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", hour12: false });
}

/** CommandLine shows a shell command with a Copy button. The clipboard
 * API may be missing on the app's page scheme, so it falls back to a
 * selection copy. */
function CommandLine({ text }) {
  const ref = useRef(null);
  const [copied, setCopied] = useState(false);
  async function copy() {
    let ok = false;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
        ok = true;
      }
    } catch {
      /* fall back below */
    }
    if (!ok && ref.current) {
      try {
        const sel = window.getSelection();
        const range = document.createRange();
        range.selectNodeContents(ref.current);
        sel.removeAllRanges();
        sel.addRange(range);
        ok = document.execCommand("copy");
        sel.removeAllRanges();
      } catch {
        ok = false;
      }
    }
    setCopied(ok);
    if (ok) setTimeout(() => setCopied(false), 1500);
  }
  return (
    <div class="cmd-line">
      <code ref={ref}>{text}</code>
      <button type="button" class="btn q s" onClick={copy}>
        {copied ? "Copied" : "Copy"}
      </button>
    </div>
  );
}

export function SettingsIntegrations({ settings, onSave, pending, error, onDismissError }) {
  const op = (settings && settings.integrations && settings.integrations.onePassword) || {};
  const saved = op.account || "";
  const [account, setAccount] = useState(saved);
  useEffect(() => setAccount(saved), [saved]);
  const save = (change) => onSave({ onePassword: { on: !!op.on, account: saved, ...change } });
  return (
    <main class="page">
      <div class="page-head">
        <div>
          <h1 class="h">Settings</h1>
          <p>For the whole app and every vault. A vault's own settings are on its Settings tab.</p>
        </div>
      </div>
      <SettingsTabs screen="DSetIntegrations" />
      <TabPanel labelledBy={settingsTabId("DSetIntegrations")}>
        {error ? <ErrorBox text={error} onDismiss={onDismissError} /> : null}
        <div style={{ maxWidth: "820px", display: "flex", flexDirection: "column", gap: "20px" }}>
          <section>
            <h2 class="h" style={{ fontSize: "16px" }}>
              1Password
            </h2>
            <div class="setting-row">
              <div class="copy">
                <div class="body-strong">Give secrets to plugins</div>
                <div class="mut small">
                  When a plugin asks for a token or a key, press Choose from 1Password… and pick the item. You approve each one by name. The plugin never sees which item it came from.
                </div>
              </div>
              <button type="button" class="switch" role="switch" aria-label="Give secrets to plugins from 1Password" aria-checked={op.on ? "true" : "false"} disabled={pending} onClick={() => save({ on: !op.on })} />
            </div>
            {op.on ? (
              <>
                <form
                  class="setting-row"
                  onSubmit={(e) => {
                    e.preventDefault();
                    save({ account: account.trim() });
                  }}
                >
                  <div class="copy">
                    <div class="body-strong">Account</div>
                    <div class="mut small">Its sign-in address, such as my-team.1password.com. Left empty, the app asks which one when 1Password has more than one.</div>
                  </div>
                  <div class="ctrl" style={{ display: "flex", gap: "8px" }}>
                    <input class="inp" aria-label="1Password account" value={account} onInput={(e) => setAccount(e.currentTarget.value)} autocomplete="off" spellcheck={false} />
                    <button type="submit" class="btn q" disabled={pending || account.trim() === saved}>
                      Save
                    </button>
                  </div>
                </form>
                <p class="mut small">
                  Needs 1Password's op tool on this Mac, and "Integrate with 1Password CLI" on in 1Password under Settings, Developer. 1Password asks you too, once for each time you choose, and its question covers the whole account. The app lists item names only while you choose, and reads only the item you approved, a file in it included. A pasted secret reference (op://…) works too.
                </p>
              </>
            ) : null}
          </section>
        </div>
      </TabPanel>
    </main>
  );
}

export function SettingsPaired({ onInstallDesktop, revealed, onHide, sub, mcp, pending, error, onDismissError, onToggle, onShowNames, onPair, onUnpair, pairShown, onReveal, onAddClaudeCode, installing }) {
  const p = mcp || { enabled: false, showVaultNames: true, apps: [] };
  const apps = asArray(p.apps);
  const tab = sub === "apps" ? "apps" : "general";
  return (
    <main class="page">
      <div class="page-head">
        <div>
          <h1 class="h">Settings</h1>
          <p>For the whole app and every vault. A vault's own settings are on its Settings tab.</p>
        </div>
      </div>
      <div class="settings-sticky">
        <SettingsTabs screen="DSetPaired" />
      <div class="seg mcp-subtabs" role="tablist" aria-label="MCP">
        <a href={href("DSetPaired")} role="tab" class={tab === "general" ? "on" : ""} aria-selected={tab === "general" ? "true" : "false"}>
          General
        </a>
        <a href={href("DSetPairedApps")} role="tab" class={tab === "apps" ? "on" : ""} aria-selected={tab === "apps" ? "true" : "false"}>
          Paired apps ({apps.length})
        </a>
      </div>
      </div>
      <TabPanel labelledBy={settingsTabId("DSetPaired")}>
      {error ? <ErrorBox text={error} onDismiss={onDismissError} /> : null}
      {pairShown ? <p role="status">The pairing code is shown in a native window.</p> : null}
      {pending ? <p role="status">{waitingFor()}</p> : null}
      {tab === "general" ? (
        <div class="mcp-pane">
      <div class="setting-row">
        <div class="copy">
          <div class="body-strong">{p.enabled ? "MCP is on" : "MCP is off"}</div>
          <div class="mut small">
            When off, no AI app can ask to open a vault and nothing new can be paired. Your paired apps stay listed. Turning it back on asks for your approval.
          </div>
        </div>
        <button
          type="button"
          class="switch"
          role="switch"
          aria-label="MCP"
          aria-checked={p.enabled ? "true" : "false"}
          onClick={() => onToggle && onToggle(!p.enabled)}
        />
      </div>
        <SettingSelect
          id="show-names"
          label="Let paired apps see vault names"
          hint="Without this they see only open or locked."
          value={p.showVaultNames ? "yes" : "no"}
          options={[
            { value: "yes", label: "Yes" },
            { value: "no", label: "No" },
          ]}
          onChange={(v) => onShowNames && onShowNames(v === "yes")}
        />
        </div>
      ) : (
        <div class="mcp-pane">
        {p.canInstallDesktop ? (
          <div class="setting-row">
            <div class="copy">
              <div class="body-strong">Claude Desktop</div>
              <div class="mut small">
                {p.claudeDesktop
                  ? "✓ Extension installed, paired as Claude Desktop."
                  : "Installs the credential-vault extension in Claude Desktop with its own pairing. Asks for your approval the first time; Claude then asks you to confirm."}
              </div>
            </div>
            <button
              type="button"
              class={p.claudeDesktop ? "btn q s" : "btn s"}
              disabled={!p.enabled || installing === "desktop"}
              onClick={() => onInstallDesktop && onInstallDesktop()}
            >
              {installing === "desktop" ? "Opening Claude…" : p.claudeDesktop ? "Reinstall" : "Install Claude Desktop extension"}
            </button>
          </div>
        ) : null}
        <div class="setting-row">
          <div class="copy">
            <div class="body-strong">Pair a new app</div>
            <div class="mut small">Name the app, such as Claude Code or Cursor. Asks for your approval; the name appears in every unlock prompt it causes.</div>
          </div>
          <button type="button" class="btn s" onClick={() => onPair && onPair()}>
            Pair an app…
          </button>
        </div>
      {apps.length === 0 ? <Empty text="No paired apps." /> : null}
      {apps.length > 0 ? (
        <div class="mcp-apps">
          {apps.map((a) => {
            const name = pick(a, "name", "Name");
            const client = pick(a, "client", "Client");
            const command = pick(a, "command", "Command");
            const last = pick(a, "lastUsed", "LastUsed");
            const installed = !!pick(a, "claudeCode", "ClaudeCode");
            const desktop = !!pick(a, "desktop", "Desktop");
            const busy = installing === name;
            return (
              <div class="mcp-app" key={name}>
                <div class="mcp-app-head">
                  <div class="copy">
                    <div class="body-strong">{name}</div>
                    <div class="mut small">
                      Paired {formatWhen(pick(a, "created", "Created"))}
                      {" · "}
                      {last ? "last used " + formatWhen(last) : "not used yet"}
                      {client ? " · connects as " + client : ""}
                    </div>
                    {desktop ? (
                      <div class="mut small">Used by the Claude Desktop extension.</div>
                    ) : null}
                    {installed && !desktop ? (
                      <div class="small mcp-installed">✓ Claude Code extension installed. New Claude Code sessions use it; in an open one, run /mcp.</div>
                    ) : null}
                  </div>
                  <div class="row-actions">
                    {desktop ? null : (
                      <button
                        type="button"
                        class={installed ? "btn q s" : "btn s"}
                        disabled={!p.enabled || busy}
                        onClick={() => onAddClaudeCode && onAddClaudeCode(name)}
                      >
                        {busy ? "Installing…" : installed ? "Reinstall" : "Install Claude Code extension"}
                      </button>
                    )}
                    <button type="button" class="btn q s" onClick={() => onReveal && onReveal(name)}>
                      Reveal code…
                    </button>
                    <button type="button" class="btn q s" onClick={() => onUnpair && onUnpair(name)}>
                      Unpair…
                    </button>
                  </div>
                </div>
                {revealed && revealed.name === name ? (
                  <div class="mcp-code">
                    <span class="mut small">Pairing code</span>
                    <CommandLine text={revealed.code} />
                    <button type="button" class="btn q s" onClick={() => onHide && onHide()}>
                      Hide
                    </button>
                  </div>
                ) : null}
                {command && !desktop ? <CommandLine text={command} /> : null}
              </div>
            );
          })}
          <p class="mut small">
            The Claude Code extension uses this pairing's code file; the code itself is never copied into Claude Code. Reveal code shows it here after your approval, for other apps; it can only ask to unlock, and every unlock still needs your approval.
          </p>
        </div>
      ) : null}
        </div>
      )}
      </TabPanel>
    </main>
  );
}

/**
 * A method's name, from the core (each method names itself): "Touch ID",
 * "security key". A second one of a kind ("fido2-2") is "security key 2".
 * An id without a known method is shown as it is.
 */
function methodName(id, methods) {
  const m = asArray(methods).find((x) => pick(x, "id", "ID") === id);
  const name = m && pick(m, "name", "Name");
  if (!name) return id;
  const kind = pick(m, "kind", "Kind");
  if (id === kind || kind === "touchid" || kind === "macpassword") return name; // one per Mac: never numbered
  const n = String(id).startsWith(kind + "-") ? String(id).slice(kind.length + 1) : "";
  return /^[0-9]+$/.test(n) ? name + " " + n : id;
}

/** The global unlock rule in words: "Touch ID alone", "2 of: Touch ID; key A or key B". */
export function unlockRuleText(unlock) {
  const k = pick(unlock, "k", "K") || 1;
  const slots = asArray(pick(unlock, "slots", "Slots"));
  const methods = pick(unlock, "methods", "Methods");
  const names = slots.map((s) => asArray(s).map((id) => methodName(id, methods)).join(" or "));
  if (slots.length === 1 && k === 1) return names[0] + " alone";
  if (k === slots.length) return "all of: " + names.join("; ");
  return k + " of: " + names.join("; ");
}

/** UnlockMoveHero fills the page until the installation moves to the
 * unlock settings: like a locked vault's card, one large round button. The
 * move is required; there is no "later". */
export function UnlockMoveHero({ pending, onMove, error, onDismissError }) {
  const label = withMethod("Move");
  return (
    <main class="page move-page">
      <div class={"unlock-card" + (pending ? " waiting" : "")} role="region" aria-label="New unlock settings">
        <button type="button" class="unlock-big" onClick={onMove} disabled={pending} aria-label={label}>
          <span class="unlock-ring">
            <Lock id="move" size={112} waiting={!!pending} />
          </span>
          <span class="unlock-label">{label}</span>
        </button>
        <h2 class="h">Move to the new unlock settings</h2>
        {pending ? (
          <p role="status">{waitingFor()}</p>
        ) : (
          <p class="mut move-copy">
            {"One approval with " + (authName() || "your unlock method") + "."} Every vault keeps its own key and its own lock, and your recovery
            code stays the same. A copy of the earlier sign-in is kept so the move can be undone.
          </p>
        )}
        {error ? <ErrorBox text={error} onDismiss={onDismissError} /> : null}
      </div>
    </main>
  );
}

/**
 * What each method is and what it guards against, from how it works. No
 * scores or rankings: the notes state the mechanism, and "Not checked here"
 * names what this app has not verified. Whether to use a method stays the
 * person's choice.
 */
const METHOD_NOTES = {
  touchid: {
    about: "Your fingerprint on this Mac.",
    guards: "Needs this Mac and one of its enrolled fingerprints. The key is made in the Secure Enclave and cannot be copied off this Mac.",
    unknown: "Not checked here: how hard the fingerprint sensor is to fool (that is Apple's hardware).",
  },
  recovery: {
    about: "12 words that open every vault on their own, without the rule. They cannot be turned off.",
    guards: "Lets you back in when every other method is gone. Anyone who has the words and your files can open every vault, so keep them offline.",
    unknown: "",
  },
  macpassword: {
    about: "The password you sign in to this Mac with, typed in the system's password window.",
    guards:
      "Works without Touch ID. The key is made in the Secure Enclave and cannot be copied off this Mac, but it is only as strong as the password: someone who sees or guesses it can open every vault on this Mac.",
    unknown: "Not checked here: whether changing your login password keeps this key working. If it stops working, use your recovery code.",
  },
  fido2: {
    about: "Any FIDO2-compatible security key, such as a YubiKey. A spare key counts as the same key.",
    guards: "Needs the physical key plugged in, and its PIN if it has one. Its secret stays on the key.",
    unknown: "",
  },
  passkey: {
    about: "A passkey approved with Face ID on your iPhone, or on a Mac that has the passkey.",
    guards:
      "Needs a device signed in to your Apple Account. The passkey syncs through iCloud Keychain, so anyone who controls that account, or any device signed in to it, can approve this unlock. It is not tied to this Mac.",
    unknown:
      "Not checked here: that the same secret comes back from every device and sharing path. The app checks it once, on this Mac, when you add it. Needs a signed build with a passkey domain set up; if that is missing, adding is refused with the reason.",
  },
};

function MethodNotes({ kind }) {
  const n = METHOD_NOTES[kind];
  if (!n) return <p class="mut card-about">No notes for this method yet.</p>;
  return (
    <>
      <p class="mut card-about">{n.about}</p>
      <p class="small card-guards">
        <span class="body-strong">Protects with: </span>
        {n.guards}
      </p>
      {n.unknown ? <p class="mut small card-guards">{n.unknown}</p> : null}
    </>
  );
}

/**
 * The unlock methods still to come. They are listed so the page says what
 * is planned, never offered: no button, nothing to set up.
 */
const LATER_METHODS = [
  { kind: "touchid" },
  { kind: "macpassword" },
  { kind: "fido2" },
  { kind: "passkey" },
];

/**
 * methodState says what the configuration and this Mac report for one
 * registered method, kept apart: in the rule or not (from the rule's slots),
 * and whether its key is still intact here (the engine's prompt-free check;
 * unknown when not reported). That check does not say whether the sensor
 * can be used right now (a closed lid): the app has no such data yet.
 * Nothing is assumed from the method's kind.
 */
export function methodState(m, inRule) {
  const id = pick(m, "id", "ID");
  const usable = pick(m, "usable", "Usable");
  const ruled = inRule.has(id);
  const device =
    usable === true
      ? "Its key is intact on this Mac"
      : usable === false
        ? "Its key no longer works on this Mac. Use the recovery code."
        : "Not checked on this Mac";
  if (!ruled) return { key: "registered", badge: "Not in the rule", tone: "", config: "Registered, but the rule does not use it", device };
  if (usable === false) return { key: "broken", badge: "Needs recovery", tone: "w", config: "In the rule", device };
  return { key: "enabled", badge: "Enabled", tone: "r", config: "In the rule", device };
}

let infoSeq = 0;

/**
 * InfoToggle is a small (i) that shows its details in a popover: on hover
 * after a short delay, and on keyboard focus. It stays open while the
 * pointer is on the icon or the popover, and closes on leaving both, on
 * blur and on Esc. A click does nothing special.
 */
export function InfoToggle({ label, children }) {
  const [open, setOpen] = useState(false);
  const [up, setUp] = useState(false);
  const [id] = useState(() => "info-" + ++infoSeq);
  const timer = useRef(null);
  const btn = useRef(null);
  // Open upward when the icon sits low and there is more room above.
  useLayoutEffect(() => {
    if (!open || !btn.current || typeof window === "undefined") return;
    const r = btn.current.getBoundingClientRect();
    const below = (window.innerHeight || 0) - r.bottom;
    setUp(below < 320 && r.top > below);
  }, [open]);
  const clear = () => {
    if (timer.current) clearTimeout(timer.current);
    timer.current = null;
  };
  const show = (delay) => {
    clear();
    timer.current = setTimeout(() => setOpen(true), delay);
  };
  const hide = () => {
    clear();
    timer.current = setTimeout(() => setOpen(false), 100);
  };
  useEffect(() => clear, []);
  return (
    <span class="info" onMouseEnter={() => show(150)} onMouseLeave={hide}>
      <button
        ref={btn}
        type="button"
        class="info-btn"
        aria-label={label}
        aria-describedby={open ? id : undefined}
        aria-expanded={open ? "true" : "false"}
        onFocus={() => show(0)}
        onBlur={hide}
        onKeyDown={(e) => {
          if (e.key === "Escape") {
            clear();
            setOpen(false);
          }
        }}
      >
        i
      </button>
      {open ? (
        <span class={"info-pop small" + (up ? " up" : "")} role="tooltip" id={id}>
          {children}
        </span>
      ) : null}
    </span>
  );
}

// HoverTip is the styled tooltip (the same pop as the (i) hover info) for a
// short text on a control, also a disabled one: hover or focus shows it.
function HoverTip({ text, children }) {
  const [open, setOpen] = useState(false);
  const [id] = useState(() => "tip-" + ++infoSeq);
  const timer = useRef(null);
  const clear = () => {
    if (timer.current) clearTimeout(timer.current);
    timer.current = null;
  };
  const show = (delay) => {
    clear();
    timer.current = setTimeout(() => setOpen(true), delay);
  };
  const hide = () => {
    clear();
    timer.current = setTimeout(() => setOpen(false), 100);
  };
  useEffect(() => clear, []);
  if (!text) return children;
  return (
    <span class="info tip" onMouseEnter={() => show(150)} onMouseLeave={hide} onFocusIn={() => show(0)} onFocusOut={hide} aria-describedby={open ? id : undefined}>
      {children}
      {open ? (
        <span class="info-pop tip-pop small up" role="tooltip" id={id}>
          {text}
        </span>
      ) : null}
    </span>
  );
}

// The warning shown before a method that widens who can open the vaults.
function addWarning(kind) {
  if (kind === "macpassword") return MAC_PASSWORD_WARNING;
  if (kind === "passkey") return "It syncs through iCloud Keychain: anyone who controls that account, or any device signed in to it, can approve.";
  return "";
}

/**
 * UnlockScreen is built around what you can do: your methods (the default
 * marked, set another as default, remove one), and the methods you can add.
 * A state shows only when something is wrong. Details sit behind each (i).
 * The recovery code is not a method here: it lives in Settings › Recovery.
 */
export function UnlockScreen({ unlock, loading, pending, onMove, onAdd, onPrimary, onRemove, onRename, error, onDismissError, flow, onFlowStart, onFlowBack, onFlowCancel, onFlowFinish, onFlowAnother, onFlowGo, keyFlow, onPreferred }) {
  const [confirm, setConfirm] = useState("");
  const [renaming, setRenaming] = useState("");
  const [renameTo, setRenameTo] = useState("");
  // Old data can have several methods and no default. The app never picks one: it asks.
  const needsDefault = !!pick(unlock, "needsDefault", "NeedsDefault");
  const slots = asArray(pick(unlock, "slots", "Slots"));
  const primary = needsDefault ? "" : pick(unlock, "primary", "Primary") || (asArray(slots[0])[0] || "");
  const ruleFormat = !!pick(unlock, "ruleFormat", "RuleFormat");
  const offered = !!pick(unlock, "moveOffered", "MoveOffered");
  const methods = asArray(pick(unlock, "methods", "Methods"));
  const inRuleIds = new Set(slots.flatMap((sl) => asArray(sl)));
  // A method that is not set up (never added, or removed) is not in the list of yours; it is in Add a method.
  const kinds = methods.filter((m) => !ruleFormat || inRuleIds.has(pick(m, "id", "ID"))).map((m) => pick(m, "kind", "Kind"));
  // A kind the core can register reports "" (ready) or a plain reason in
  // `enrollable`, with details in `enrollInfo`; a kind missing there is not
  // in this build at all.
  const enrollable = pick(unlock, "enrollable", "Enrollable") || {};
  const enrollInfo = pick(unlock, "enrollInfo", "EnrollInfo") || {};
  const canEnrol = (kind) => Object.prototype.hasOwnProperty.call(enrollable, kind);
  const kindNames = pick(unlock, "kindNames", "KindNames") || {};
  // Only kinds this build can register are listed: a kind the core reports
  // nothing for (not released yet) is not shown at all.
  const toAdd = LATER_METHODS.filter((l) => !kinds.includes(l.kind) && canEnrol(l.kind)).map((l) => ({ kind: l.kind, name: title(kindNames[l.kind] || l.kind) }));
  const inRule = new Set(slots.flatMap((sl) => asArray(sl)));
  const ruleCount = methods.filter((m) => inRule.has(pick(m, "id", "ID"))).length;
  const simple = slots.length === 1 && (pick(unlock, "k", "K") || 1) === 1;
  const asks = pick(unlock, "asks", "Asks");
  const defaultName = asks || (simple && primary ? title(methodName(primary, methods)) : "");
  const touch = pick(unlock, "touchID", "TouchID");
  const touchNow = {
    available: "Touch ID can be used on this Mac now.",
    "not-available": "Touch ID isn't available on this Mac right now.",
    "locked-out": "Touch ID is locked after too many tries; unlock your Mac with its password.",
  }[touch];
  const problem = (m, st) => {
    if (st.key === "broken") return "Needs recovery";
    if (st.key === "registered") return "Not in use";
    if (pick(m, "kind", "Kind") === "touchid" && (touch === "not-available" || touch === "locked-out")) return "Touch ID unavailable right now";
    return "";
  };
  const keyCount = methods.filter((m) => pick(m, "kind", "Kind") === "fido2").length;
  // The default comes first; security keys are one method, so they move together.
  const top = ruleFormat && ruleCount > 0 && inRule.has(primary) ? methods.find((m) => pick(m, "id", "ID") === primary) : null;
  const isTop = (m) => !!top && (m === top || (pick(top, "kind", "Kind") === "fido2" && pick(m, "kind", "Kind") === "fido2"));
  const ordered = [...methods.filter(isTop), ...methods.filter((m) => !isTop(m))];
  // Adding a security key is its own flow, apart from setup and other methods.
  if (keyFlow && keyFlow.flow) {
    return (
      <main class="page unlock-page flow-page">
        <AddSecurityKey
          flow={keyFlow.flow}
          approveLabel={approveTitle(asks || authName())}
          first={keyCount === (keyFlow.flow.phase === "done" ? 1 : 0)}
          alone={keyCount === 1}
          onStart={keyFlow.onStart}
          onBack={keyFlow.onBack}
          onCancel={keyFlow.onCancel}
          onDone={keyFlow.onDone}
          onGo={keyFlow.onGo}
        />
      </main>
    );
  }
  if (flow) {
    const fk = flow.kind;
    const nm = title(kindNames[fk] || (fk === "fido2" ? "security key" : fk));
    const heading = "Add " + nm;
    return (
      <main class="page unlock-page flow-page">
        <StepFlow
          name={nm}
          kind={fk}
          heading={heading}
          intro={flow.phase === "ready" ? "Nothing is saved until the last step. You can go back or cancel at any point." : ""}
          steps={flow.steps}
          phase={flow.phase}
          error={flow.error}
          approveLabel={approveTitle(asks || authName())}
          onStart={onFlowStart}
          onBack={onFlowBack}
          onCancel={onFlowCancel}
          onFinish={onFlowFinish}
          onAnother={undefined}
          onGo={onFlowGo}
        />
      </main>
    );
  }
  return (
    <main class="page unlock-page">
      <div class="page-head">
        <div>
          <h1 class="h">Unlock methods</h1>
          {unlock ? (
            <p class="unlock-sub">
              <span aria-label="Default method">{defaultName ? "Default: " + defaultName : "Rule: " + unlockRuleText(unlock)}</span>{" "}
              <InfoToggle label="About unlock methods">
                One setup for the whole app: a method in use opens every vault, never just one. Your methods open one master key; each vault still has its
                own key and lock. Every request asks the default; you can pick another for one unlock. Now: {unlockRuleText(unlock)}.
              </InfoToggle>
            </p>
          ) : null}
        </div>
      </div>
      {error ? <ErrorBox text={error} onDismiss={onDismissError} /> : null}
      {loading && !unlock ? <Loading /> : null}
      {unlock ? (
        <>
          {!ruleFormat ? (
            <div class="setting-row">
              <div class="copy">
                <div class="body-strong">New unlock settings</div>
                <div class="mut small">
                  {offered
                    ? "Moves to the new unlock settings with one approval with " + (authName() || "your unlock method") + ". Vaults and the recovery code stay as they are."
                    : "Turned off on this Mac (CV_NO_MIGRATE). Vaults open as before."}
                </div>
              </div>
              {offered ? (
                <button type="button" class="btn s" onClick={onMove} disabled={pending === "move"}>
                  {pending === "move" ? waitingFor() : "Move now…"}
                </button>
              ) : null}
            </div>
          ) : null}

          <section class="um-section" aria-label="Your methods">
            <h2 class="um-h">Your methods</h2>
            {needsDefault ? (
              <p class="um-warn small" role="alert">
                Choose your default unlock method. It is the one every request asks first; you can still pick another for one unlock.
              </p>
            ) : null}
            <ul class="um-list" aria-label="Unlock methods" role="list">
              {ordered.map((m) => {
                const id = pick(m, "id", "ID");
                const kind = pick(m, "kind", "Kind");
                if (kind === "fido2") {
                  // Security keys are one method with a row per key.
                  if (id !== pick(methods.find((x) => pick(x, "kind", "Kind") === "fido2"), "id", "ID")) return null;
                  const keyRows = methods.filter((x) => pick(x, "kind", "Kind") === "fido2");
                  const ids = keyRows.map((x) => pick(x, "id", "ID"));
                  const inUse = ids.filter((x) => inRule.has(x));
                  const groupDefault = ruleFormat && inUse.length > 0 && inUse.includes(primary) && ruleCount > 0;
                  const why = enrollable.fido2;
                  return (
                    <li class="um-group" key="fido2-group" role="listitem" aria-label="Security key" data-state={inUse.length ? "ready" : "idle"}>
                      <div class="um-row um-group-head">
                        <span class="um-name">
                          <span class="body-strong">Security key</span>
                          <InfoToggle label="About Security key">
                            <MethodNotes kind="fido2" />
                            <span class="info-line">Any one of your keys opens your vaults. Each key has its own confirmation and PIN.</span>
                          </InfoToggle>
                        </span>
                        <span class="um-state small mut">{keyRows.length === 1 ? "1 key" : keyRows.length + " keys"}</span>
                        <span class="um-actions">
                          {groupDefault ? <span class="badge ok um-pill">Default</span> : null}
                          {ruleFormat && inUse.length > 0 && !groupDefault && onPrimary ? (
                            <button type="button" class="btn q s" onClick={() => onPrimary(inUse[0])} disabled={!!pending}>
                              {pending === "primary:" + inUse[0] ? waitingFor() : "Set as default"}
                            </button>
                          ) : null}
                        </span>
                      </div>
                      <ul class="um-keys" role="list" aria-label="Security keys">
                        {keyRows.map((k) => {
                          const kid = pick(k, "id", "ID");
                          const label = pick(k, "label", "Label") || "Security key";
                          const added = pick(k, "added", "Added");
                          const several = keyRows.length >= 2;
                          const preferredId = pick(unlock, "preferredKey", "PreferredKey") || pick(keyRows[0], "id", "ID");
                          const isPreferred = several && kid === preferredId;
                          const only = inRule.has(kid) && ruleCount <= 1;
                          // Removing is refused up front, with the reason, in two cases.
                          const removeWhy = isPreferred
                            ? "To remove this key, make another key preferred first."
                            : !several && groupDefault
                              ? "To remove this key, add another unlock method and make it the default first."
                              : only
                                ? "Your only method can't be removed. Add another first."
                                : "";
                          const editing = renaming === kid;
                          return (
                            <li class="um-key" key={kid} role="listitem" aria-label={label}>
                              {editing ? (
                                <span class="um-key-name">
                                  <input
                                    class="um-key-input"
                                    aria-label="Key name"
                                    value={renameTo}
                                    maxLength={64}
                                    onInput={(e) => setRenameTo(e.currentTarget.value)}
                                    onKeyDown={(e) => {
                                      if (e.key === "Enter" && renameTo.trim()) {
                                        onRename && onRename(kid, renameTo.trim());
                                        setRenaming("");
                                      } else if (e.key === "Escape") setRenaming("");
                                    }}
                                  />
                                </span>
                              ) : (
                                <span class="um-key-name">
                                  <span class="body-strong">{label}</span>
                                  {added ? <span class="small mut"> Added {String(added).slice(0, 10)}</span> : null}
                                  {!inRule.has(kid) ? <span class="small mut"> Not in use</span> : null}
                                </span>
                              )}
                              <span class="um-actions">
                                {editing ? (
                                  <>
                                    <button type="button" class="btn q s" onClick={() => setRenaming("")}>
                                      Cancel
                                    </button>
                                    <button
                                      type="button"
                                      class="btn p s"
                                      disabled={!renameTo.trim() || !!pending}
                                      onClick={() => {
                                        onRename && onRename(kid, renameTo.trim());
                                        setRenaming("");
                                      }}
                                    >
                                      Save
                                    </button>
                                  </>
                                ) : (
                                  <>
                                    <span class="um-slot">
                                      {isPreferred ? <span class="badge r um-pill">Preferred</span> : null}
                                      {several && !isPreferred && onPreferred ? (
                                        <button type="button" class="btn q s" onClick={() => onPreferred(kid)} disabled={!!pending}>
                                          {pending === "preferred:" + kid ? waitingFor() : "Set as preferred"}
                                        </button>
                                      ) : null}
                                    </span>
                                    <button
                                      type="button"
                                      class="btn q s um-fixed"
                                      onClick={() => {
                                        setRenaming(kid);
                                        setRenameTo(label);
                                      }}
                                      disabled={!!pending}
                                    >
                                      Rename
                                    </button>
                                    <HoverTip text={removeWhy}>
                                      <button
                                        type="button"
                                        class="btn q s um-fixed"
                                        onClick={() => onRemove && onRemove(kid)}
                                        disabled={!!pending || only || !!removeWhy}
                                      >
                                        {pending === "remove:" + kid ? waitingFor() : "Remove"}
                                      </button>
                                    </HoverTip>
                                  </>
                                )}
                              </span>
                            </li>
                          );
                        })}
                      </ul>
                      <div class="um-group-add">
                        <button type="button" class="btn q s" disabled={!!why || !!pending || !canEnrol("fido2")} onClick={() => onAdd && onAdd("fido2")}>
                          Add another key
                        </button>
                        {why ? <span class="small mut"> {why}</span> : null}
                      </div>
                    </li>
                  );
                }
                if (ruleFormat && !inRule.has(id)) return null;
                const st = methodState(m, inRule);
                const name = title(methodName(id, methods));
                const bad = problem(m, st);
                const isDefault = ruleFormat && inRule.has(id) && primary === id && ruleCount > 0;
                const last = inRule.has(id) && ruleCount <= 1;
                return (
                  <li class="um-row" key={id} role="listitem" aria-label={name} data-state={st.key}>
                    <span class="um-name">
                      <span class="body-strong">{name}</span>
                      <InfoToggle label={"About " + name}>
                        <MethodNotes kind={kind} />
                        <span class="info-line">
                          {st.config}. {st.device}.
                        </span>
                        {kind === "touchid" && touchNow ? <span class="info-line">{touchNow}</span> : null}
                        {kind === "macpassword" ? <span class="info-line">{MAC_PASSWORD_WARNING}</span> : null}
                      </InfoToggle>
                    </span>
                    <span class={"um-state small" + (bad && bad !== "Not in use" ? " warn" : " mut")}>{bad}</span>
                    <span class="um-actions">
                      {isDefault ? <span class="badge ok um-pill">Default</span> : null}
                      {ruleFormat && inRule.has(id) && !isDefault && onPrimary ? (
                        <button type="button" class="btn q s" onClick={() => onPrimary(id)} disabled={!!pending}>
                          {pending === "primary:" + id ? waitingFor() : "Set as default"}
                        </button>
                      ) : null}
                      {inRule.has(id) && canEnrol(kind) ? (
                        <HoverTip text={last ? "Your only method can't be removed. Add another first." : isDefault ? "Make another method the default first." : ""}>
                          <button type="button" class="btn q s" onClick={() => onRemove && onRemove(id)} disabled={!!pending || last || isDefault}>
                            {pending === "remove:" + id ? waitingFor() : "Remove"}
                          </button>
                        </HoverTip>
                      ) : null}
                    </span>
                  </li>
                );
              })}
            </ul>
            {ruleFormat && ruleCount === 1 ? (
              <p class="um-warn small" role="note">
                Only one method opens your vaults. Add another so losing it never leaves you with only the recovery code.
              </p>
            ) : null}
          </section>

          {toAdd.length ? (
            <section class="um-section" aria-label="Add a method">
              <h2 class="um-h">Add a method</h2>
              <ul class="um-list" role="list" aria-label="Methods to add">
                {toAdd.map((l) => {
                  const built = canEnrol(l.kind);
                  const info = enrollInfo[l.kind] || {};
                  const why = built ? enrollable[l.kind] : "";
                  const soon = !built || !!pick(info, "notBuilt", "NotBuilt");
                  const ready = built && !why && !soon;
                  const detail = pick(info, "detail", "Detail");
                  const warning = addWarning(l.kind);
                  return (
                    <li class="um-row" key={l.kind} role="listitem" aria-label={l.name} data-state={ready ? "addable" : soon ? "soon" : "unavailable"}>
                      <span class="um-name">
                        <span class="body-strong">{l.name}</span>
                        <InfoToggle label={"About " + l.name}>
                          <MethodNotes kind={l.kind} />
                          {warning && l.kind !== "passkey" ? <span class="info-line">{warning}</span> : null}
                          {soon ? <span class="info-line">Not in this build of Credential Vault yet.</span> : null}
                          {detail ? <span class="info-line">Details: {detail}</span> : null}
                          <span class="info-line">Adding asks your current method once, then this method's own. Your recovery code stays.</span>
                        </InfoToggle>
                      </span>
                      <span class="um-state small mut">{soon ? "" : why || METHOD_SUMMARY[l.kind] || ""}</span>
                      <span class="um-actions">
                        {confirm === l.kind && ready ? (
                          <>
                            <button type="button" class="btn q s" onClick={() => setConfirm("")} disabled={!!pending}>
                              Cancel
                            </button>
                            <button
                              type="button"
                              class="btn p s"
                              onClick={() => {
                                setConfirm("");
                                onAdd && onAdd(l.kind);
                              }}
                              disabled={!!pending}
                            >
                              {withMethod("Add")}
                            </button>
                          </>
                        ) : (
                          <button
                            type="button"
                            class={ready ? "btn p s" : "btn s um-off"}
                            disabled={!ready || !!pending}
                            onClick={() => (warning ? setConfirm(l.kind) : onAdd && onAdd(l.kind))}
                          >
                            {pending === "add:" + l.kind ? waitingFor() : soon ? "Coming soon" : "Add"}
                          </button>
                        )}
                      </span>
                      {confirm === l.kind && ready ? (
                        <span class="um-confirm small" role="note">
                          {warning}
                        </span>
                      ) : null}
                    </li>
                  );
                })}
              </ul>
            </section>
          ) : null}

          <p class="mut small um-foot">
            Lost access? Use your recovery code in <a href={href("DSetRecovery")}>Settings › Recovery</a>.
          </p>
        </>
      ) : null}
    </main>
  );
}

const RECOVERY_WORDS_STEP = ["Enter your 12 recovery words", "Type them in the window that opened.", "They prove these vaults are yours."];

/** RecoverPanel: pick the new unlock method, then the 12 words (in a native
 * window), then the new method proves itself. It replaces the old methods. */
function RecoverPanel({ options, old, pending, flow, recoveredText, onChoose, onCancel, onFlowStart, onFlowBack, onFlowCancel, onFlowGo, onFlowFinish }) {
  if (flow) {
    return (
      <StepFlow
        name="security key"
        kind={flow.kind}
        approveWords={RECOVERY_WORDS_STEP}
        heading={flow.phase === "done" ? "Vaults recovered" : "Recover with a security key"}
        intro={flow.phase === "ready" ? "Nothing changes until the last step. You can go back and pick another method, or cancel, at any point." : ""}
        steps={flow.steps}
        phase={flow.phase}
        error={flow.error}
        doneText={recoveredText}
        onGo={onFlowGo}
        onStart={onFlowStart}
        onBack={onFlowBack}
        onCancel={onFlowCancel}
        onFinish={onFlowFinish}
      />
    );
  }
  return (
    <section class="um-flow" aria-label="Recover vaults">
      <h2 class="um-h">Choose a new way to unlock</h2>
      <p class="small">
        {old.length ? "It replaces what opens your vaults now: " + old.join(", ") + "." : "It replaces every method that opens your vaults now."} You can add
        more methods afterwards, on Unlock methods.
      </p>
      <p class="mut small">You need your 12 recovery words. Nothing changes until the new method works.</p>
      <MethodChoices rows={methodRows(options)} pending={pending} onChoose={onChoose} />
      {pending ? <p class="small" role="status">Continue in the window that opened.</p> : null}
      <div class="um-flow-actions">
        <button type="button" class="btn q s" onClick={onCancel}>
          Cancel
        </button>
      </div>
    </section>
  );
}

export function SettingsRecovery({ pending, shown, setup, onRecover, onNewCode, onTrust, onConfirmTrust, onCancelTrust, refused, onDestroyAll, error, onDismissError, recovered, trusted, recover }) {
  return (
    <main class="page">
      <div class="page-head">
        <div>
          <h1 class="h">Settings</h1>
          <p>For the whole app and every vault. A vault's own settings are on its Settings tab.</p>
        </div>
      </div>
      <SettingsTabs screen="DSetRecovery" />
      <TabPanel labelledBy={settingsTabId("DSetRecovery")}>
      <p>
        Every vault shares one sign-in, backed by one recovery code. The ways to open them are on <a href={href("DUnlock")}>Unlock methods</a>.
      </p>
      {error ? <ErrorBox text={error} onDismiss={onDismissError} recovery={error === FINGERPRINT_ERROR} /> : null}
      {shown ? (
        <p role="status">The recovery code is shown in a native sheet.</p>
      ) : null}
      {recovered != null && !recover ? (
        <p role="status">{recovered}</p>
      ) : null}
      {trusted != null ? (
        <p role="status">Trusted {trusted} files as they are now</p>
      ) : null}
      {recover ? <RecoverPanel {...recover} pending={pending === "recover"} /> : null}

      <section>
        <h2 class="h" style={{ fontSize: "16px" }}>
          Recovery
        </h2>
        <div class="setting-row">
          <div class="copy">
            <div class="body-strong">Recover vaults</div>
            <div class="mut small">If you can't unlock any more (changed fingerprints, a lost key, a new Mac with your .cv folder copied over), your recovery code sets up a new unlock method and brings every vault back. It replaces the methods you have now.</div>
          </div>
          <button type="button" class="btn s" onClick={onRecover} disabled={!!pending || !!recover}>
            Recover vaults…
          </button>
        </div>
        <div class="setting-row">
          <div class="copy">
            <div class="body-strong">New recovery code</div>
            <div class="mut small">Makes a new code for all vaults and retires the old one. Asks for your approval.</div>
          </div>
          <button type="button" class="btn s" onClick={onNewCode}>
            Make a new code…
          </button>
        </div>
        <div class="setting-row">
          <div class="copy">
            <div class="body-strong">Trust changed files</div>
            <div class="mut small">Plugin, network rule and settings files that another program changed are refused until you check them. This trusts them as they are now. Asks for your approval.</div>
          </div>
          <button type="button" class="btn s" onClick={onTrust} disabled={setup === false || refused != null}>
            Trust changed files…
          </button>
          {refused != null ? (
            <div class="trust-check" role="group" aria-label="Files to trust">
              {refused.length > 0 ? (
                <>
                  <div class="body-strong">Changed outside Credential Vault</div>
                  <ul class="trust-files">
                    {refused.map((f) => (
                      <li class="mono" key={f}>
                        {f}
                      </li>
                    ))}
                  </ul>
                  <div class="mut small">Trust these only if you changed them yourself.</div>
                </>
              ) : (
                <div class="mut small">No file has been refused since Credential Vault started. Unlock the vault that failed first to see which files changed.</div>
              )}
              <div class="trust-act">
                <button type="button" class="btn q s" onClick={onCancelTrust} disabled={pending === "trust"}>
                  Cancel
                </button>
                <button type="button" class="btn p s" onClick={onConfirmTrust} disabled={refused.length === 0 || pending === "trust"}>
                  {pending === "trust" ? waitingFor() : "Trust these files"}
                </button>
              </div>
            </div>
          ) : null}
        </div>
      </section>
      <section class="careful">
        <h2 class="h" style={{ fontSize: "16px", margin: "12px 0 4px" }}>
          Careful
        </h2>
        <div class="setting-row">
          <div class="copy">
            <div class="body-strong">Destroy all vaults</div>
            <div class="mut small">Deletes every vault, its disk and every sign-in in it, and the shared recovery code. Asks for your approval. Cannot be undone.</div>
            {setup === false ? <div class="mut small">Nothing to destroy yet</div> : null}
          </div>
          <button type="button" class="btn s d" onClick={onDestroyAll} disabled={setup === false}>
            Destroy all vaults…
          </button>
        </div>
      </section>
      </TabPanel>
    </main>
  );
}

export function SettingsAbout() {
  return (
    <main class="page">
      <div class="page-head">
        <div>
          <h1 class="h">Settings</h1>
          <p>For the whole app and every vault. A vault's own settings are on its Settings tab.</p>
        </div>
      </div>
      <SettingsTabs screen="DSetAbout" />
      <TabPanel labelledBy={settingsTabId("DSetAbout")}>
      <Lock id="about" size={72} tone="ok" intro solid />
      <p class="h">Credential Vault</p>
      <p class="mut">
        {VERSION_LABEL} · macOS
      </p>
      <section>
        <h2 class="h" style={{ fontSize: "16px" }}>
          Updates
        </h2>
        <p>Up to date</p>
      </section>
      <section>
        <h2 class="h" style={{ fontSize: "16px" }}>
          Help
        </h2>
        <p>Logs. The app's own logs. Never contains secrets.</p>
        <p>Source and licences</p>
        <p class="mut">github.com/dlebee/credential-vault</p>
      </section>
      </TabPanel>
    </main>
  );
}

/** validVaultName matches the core rule: starts with a letter, then
 * lowercase letters, digits or hyphens, 32 characters at most. */
export function validVaultName(name) {
  return /^[a-z][a-z0-9-]{0,31}$/.test(name) && !name.endsWith("-");
}

/** UNLOCK_FOR_OPTIONS are the unlock windows a vault offers. 1h30 is
 * stored as 90m, the form normalizeDuration gives "1h30m0s". */
export const UNLOCK_FOR_OPTIONS = [
  ...[1, 2, 3, 4, 5, 7, 10, 15, 20, 25, 30].map((m) => ({ value: m + "m", label: m + (m === 1 ? " minute" : " minutes") })),
  { value: "1h", label: "1 hour" },
  { value: "90m", label: "1 hour 30 minutes" },
  { value: "2h", label: "2 hours" },
];

export function NewVaultDialog({ name, setName, label, setLabel, pending, error, onCreate, onClose, onDismissError }) {
  // The key follows the display name until it is edited by hand.
  const [keyTouched, setKeyTouched] = useState(false);
  const ok = validVaultName(name);
  const hint =
    name && !/^[a-z]/.test(name)
      ? "Start with a letter."
      : "Lowercase letters, numbers and hyphens. Files, exports and cv commands use it, and it can't be changed later.";
  const submit = (e) => {
    if (e.key === "Enter" && ok && !pending) onCreate();
  };
  // Escape cancels, like the Cancel button. While Touch ID is up, the
  // system prompt's own Cancel ends the create (nothing is written before
  // approval).
  // Capture phase: a focused terminal swallows keys before they bubble.
  useEffect(() => {
    if (pending) return undefined;
    const onKey = (e) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey, true);
    return () => window.removeEventListener("keydown", onKey, true);
  }, [pending, onClose]);
  // Take focus from the page (a terminal keeps it otherwise, and typing
  // would go into the shell).
  const nameRef = useRef(null);
  useLayoutEffect(() => {
    if (nameRef.current) nameRef.current.focus();
  }, []);
  return (
    <div class="dialog-back">
      <div class="dialog" role="dialog" aria-label="New vault">
        <h2 class="h">New vault</h2>
        {error ? <ErrorBox text={error} onDismiss={onDismissError} /> : null}
        <label>
          <span class="lbl">Name</span>
          <input
            class="inp"
            ref={nameRef}
            value={label === undefined ? name : label}
            autoFocus
            maxLength={64}
            placeholder="Work vault"
            autocomplete="off"
            onInput={(e) => {
              const text = e.currentTarget.value;
              if (setLabel) setLabel(text);
              if (!keyTouched) setName(vaultKey(text));
            }}
            onKeyDown={submit}
          />
        </label>
        <label>
          <span class="lbl">Key</span>
          <input
            class="inp mono"
            value={name}
            spellcheck={false}
            autocapitalize="off"
            autocomplete="off"
            aria-describedby="new-vault-hint"
            onInput={(e) => {
              const next = vaultSlug(e.currentTarget.value);
              e.currentTarget.value = next;
              setKeyTouched(true);
              setName(next);
            }}
            onKeyDown={submit}
          />
        </label>
        <p id="new-vault-hint" class="mut small">{hint}</p>
        {pending ? (
          <p role="status">{waitingFor()}</p>
        ) : (
          <div class="row-actions">
            <button type="button" class="btn q" onClick={onClose}>
              Cancel
            </button>
            <button type="button" class="btn p" onClick={onCreate} disabled={!ok}>
              {withMethod("Create")}
            </button>
          </div>
        )}
      </div>
    </div>
  );
}

export function ConfirmDialog({ title, body, confirmLabel, danger, pending, touchId, working, onConfirm, onClose }) {
  return (
    <div class="dialog-back">
      <div class="dialog" role="dialog" aria-label={title}>
        <h2 class="h">{title}</h2>
        {body ? <div class="mut">{body}</div> : null}
        {pending ? (
          working ? (
            <div class="install-progress" role="status">
              <div>{working}</div>
              <progress aria-label={working} />
            </div>
          ) : (
            <p role="status">{touchId ? waitingFor() : "Working…"}</p>
          )
        ) : (
          <div class="row-actions">
            <button type="button" class="btn q" onClick={onClose}>
              Cancel
            </button>
            <button type="button" class={"btn " + (danger ? "d" : "p")} onClick={onConfirm}>
              {confirmLabel}
            </button>
          </div>
        )}
      </div>
    </div>
  );
}

export function NameDialog({ title, name, setName, pending, touchId, error, confirmLabel, onConfirm, onClose }) {
  return (
    <div class="dialog-back">
      <div class="dialog" role="dialog" aria-label={title}>
        <h2 class="h">{title}</h2>
        {error ? <ErrorBox text={error} /> : null}
        <label>
          <span class="lbl">Name</span>
          <input
            class="inp"
            aria-label="Name"
            value={name}
            onInput={(e) => setName(e.currentTarget.value)}
            onChange={(e) => setName(e.currentTarget.value)}
          />
        </label>
        {pending ? (
          <p role="status">{touchId ? waitingFor() : "Working…"}</p>
        ) : (
          <div class="row-actions">
            <button type="button" class="btn q" onClick={onClose}>
              Cancel
            </button>
            <button
              type="button"
              class="btn p"
              onClick={(e) => {
                const field = e.currentTarget.closest("[role=dialog]")?.querySelector("input");
                onConfirm(field ? field.value : name);
              }}
              disabled={!String(name || "").trim()}
            >
              {confirmLabel}
            </button>
          </div>
        )}
      </div>
    </div>
  );
}

export function MissingVault() {
  return (
    <main class="page">
      <h1 class="h">No such vault</h1>
      <p>
        <a href="#/DVaults">All vaults</a>
      </p>
    </main>
  );
}

export { pluginStatus };
