import { useEffect, useRef, useState } from "preact/hooks";
import { asArray, engineNow, formatMSS, noteEngineTime, pick, remainingMs, vaultLabel, vaultName } from "./format.js";
import { applyAppearance } from "./errors.js";
import { setAuthName } from "./authname.js";
import { href, parseRoute } from "./routes.js";
import { ApprovalBanner, MainReminder, MissingVault, NewVaultDialog, UnlockMoveHero } from "./screens.jsx";
import { ErrorBox, setShellVaults, Starting, Shell, titlebarMouseDown } from "./ui.jsx";
import { BuddyContainer } from "./containers/buddy.jsx";
import { CatalogContainer } from "./containers/catalog.jsx";
import { UnlockContainer } from "./containers/unlock.jsx";
import { InstallContainer } from "./containers/install.jsx";
import { SettingsAboutContainer, SettingsBuddyContainer, SettingsGeneralContainer, SettingsIntegrationsContainer, SettingsPairedContainer, SettingsRecoveryContainer } from "./containers/settings.jsx";
import { SetupContainer } from "./containers/setup.jsx";
import { useScreenState } from "./containers/state.js";
import { findVault, VAULT_SCREENS } from "./containers/util.js";
import { VaultContainer } from "./containers/vault.jsx";
import { VaultsContainer } from "./containers/vaults.jsx";

export function App({ bridge }) {
  const [route, setRoute] = useState(() => parseRoute(typeof location !== "undefined" ? location.hash : ""));
  const [now, setNow] = useState(engineNow());
  const [vaults, setVaults] = useState([]);
  // Which vault az, gh, wrangler, git and ssh on the computer use now.
  const [uses, setUses] = useState([]);
  const [setupDone, setSetupDone] = useState(null);
  const [setupStep, setSetupStep] = useState(0);
  // The setup screen stays up while a method's steps run and until its last
  // page is dismissed, even once the installation exists (a window regaining
  // focus refreshes the vault list, which would otherwise swap the screen).
  const [setupHold, setSetupHold] = useState(false);
  const setupHoldRef = useRef(false);
  const [setupPending, setSetupPending] = useState(false);
  const [pluginsByVault, setPluginsByVault] = useState({});
  const [rulesByVault, setRulesByVault] = useState({});
  const [settings, setSettings] = useState(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");
  const [bridgeGone, setBridgeGone] = useState(false);
  const [touchDepth, setTouchDepth] = useState(0);
  const [approval, setApproval] = useState(null);
  // What an install is doing while nobody is asked for anything yet.
  const [installing, setInstalling] = useState("");
  const [newOpen, setNewOpen] = useState(false);
  const [newName, setNewName] = useState("");
  const [newLabel, setNewLabel] = useState("");
  const [reminder, setReminder] = useState(null);
  // The offer to move to the unlock settings: shown on each start until the
  // move is made; "Not now" hides it until the next start.
  const [moveOffered, setMoveOffered] = useState(false);
  const moveScreen = useScreenState();

  const routeRef = useRef(route);
  const vaultsRef = useRef(vaults);
  const setupPendingRef = useRef(false);
  const loadViewRef = useRef(null);
  const loadActivityRef = useRef(null);
  const loadPluginViewsRef = useRef(null);
  const createScreen = useScreenState();
  const appearanceRef = useRef("dark");
  routeRef.current = route;
  vaultsRef.current = vaults;
  appearanceRef.current = pick((settings && settings.general) || {}, "appearance", "Appearance") || "dark";

  function onTouchId(on) {
    setTouchDepth((n) => Math.max(0, n + (on ? 1 : -1)));
  }

  // The name of the unlock method requests ask, for every waiting label and
  // approval button. Re-read with the vault list: the primary can change.
  const [, setAuth] = useState("");
  async function refreshAuthName() {
    try {
      const u = await bridge.call("unlock.settings", {});
      const n = (u && typeof u.asks === "string" && u.asks) || "";
      setAuthName(n);
      setAuth(n);
    } catch {
      setAuthName("");
      setAuth("");
    }
  }

  // Lists are asked for often and may answer out of order. A list asked for
  // before the newest one shown, or before a vault.changed, is out of date.
  const listAsked = useRef(0);
  const listShown = useRef(0);
  const [listed, setListed] = useState(false);

  /** showChange shows a vault opening or locking at once, from the event
   * itself; the full list follows. */
  function showChange(data) {
    if (!data || (data.state !== "open" && data.state !== "locked")) return;
    if (data.state === "open" && !data.until) return;
    listShown.current = ++listAsked.current;
    setVaults((list) => list.map((v) => (vaultName(v) === data.vault ? { ...v, state: data.state, openUntil: data.state === "open" ? data.until : "" } : v)));
  }

  async function refreshVaults() {
    refreshAuthName();
    const asked = ++listAsked.current;
    const res = await bridge.call("vault.list", {});
    const list = asArray(pick(res, "vaults", "Vaults"));
    if (asked < listShown.current) return list;
    listShown.current = asked;
    setListed(true);
    setShellVaults(list.filter((v) => pick(v, "shells", "Shells")).map((v) => vaultName(v)));
    setVaults(list);
    setUses(asArray(pick(res, "uses", "Uses")));
    const setup = pick(res, "setup", "Setup");
    setSetupDone(setup !== false);
    if (setup === false && !setupPendingRef.current && !setupHoldRef.current) setSetupStep(0);
    // The buddy shows neither plugins nor rules.
    if (routeRef.current.screen === "buddy") return list;
    const plugs = {};
    const rules = {};
    for (const v of list) {
      const name = vaultName(v);
      try {
        const p = await bridge.call("plugin.installed", { vault: name });
        plugs[name] = asArray(pick(p, "plugins", "Plugins"));
      } catch {
        plugs[name] = [];
      }
      try {
        const r = await bridge.call("rules.list", { vault: name });
        rules[name] = asArray(pick(r, "rules", "Rules"));
      } catch {
        rules[name] = [];
      }
    }
    setPluginsByVault(plugs);
    setRulesByVault(rules);
    return list;
  }

  async function load() {
    setLoading(true);
    setLoadError("");
    try {
      if (bridge.ready) await bridge.ready();
      await refreshVaults();
      const s = await bridge.call("settings.get", {});
      setSettings(s);
      applyAppearance(pick(pick(s, "general", "General") || {}, "appearance", "Appearance") || "dark");
      try {
        const u = await bridge.call("unlock.settings", {});
        setMoveOffered(!!pick(u, "moveOffered", "MoveOffered"));
      } catch {
        setMoveOffered(false); // before setup there is nothing to move
      }
    } catch (err) {
      setLoadError(err.message || "Could not load");
      if (bridge.gone) setBridgeGone(true);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    const onHash = () => setRoute(parseRoute(location.hash));
    window.addEventListener("hashchange", onHash);
    if (!location.hash) location.hash = "#/DVaults";
    setRoute(parseRoute(location.hash));
    const tick = setInterval(() => setNow(engineNow()), 1000);
    load();
    const applyEngineTime = (data) => {
      if (data && noteEngineTime(data.time)) setNow(engineNow());
    };
    const offGone = bridge.on("bridge.gone", () => setBridgeGone(true));
    const offVault = bridge.on("vault.changed", (data) => {
      applyEngineTime(data);
      if (data && data.state && data.state !== "open") {
        setReminder((r) => (r && vaultName(r) === data.vault ? null : r));
      }
      showChange(data);
      refreshVaults().catch(() => {});
    });
    const offView = bridge.on("plugin.view", (data) => {
      applyEngineTime(data);
      const current = routeRef.current;
      if (!data) return;
      if (data.vault === current.vault) {
        // One plugin changed: reload that plugin only (its chip, and the
        // box if it is the one shown).
        if (loadViewRef.current) loadViewRef.current(data.vault, data.plugin);
      }
    });
    const offTick = bridge.on("activity.tick", (data) => {
      applyEngineTime(data);
      const current = routeRef.current;
      if (data && (current.screen === "DActivity" || current.screen === "DAudit") && data.vault === current.vault) {
        if (loadActivityRef.current) loadActivityRef.current(data.vault, current.screen === "DAudit");
      }
    });
    const offRemind = bridge.on("vault.reminder", (data) => {
      applyEngineTime(data);
      const v = vaultsRef.current.find((x) => vaultName(x) === (data && data.vault));
      // A copy: the reminder remembers the lock time it was raised for.
      if (v) setReminder({ ...v });
      refreshVaults().catch(() => {});
    });
    // The other window saved settings: the buddy follows its own at once.
    const offSettings = bridge.on("settings.changed", (data) => {
      if (data) setSettings(data);
    });
    const offPending = bridge.on("approval.pending", (data) => {
      setApproval(data || {});
    });
    const offDone = bridge.on("approval.done", () => setApproval(null));
    const offInstall = bridge.on("install.progress", (data) => {
      setInstalling({ download: "Downloading…", transfer: "Installing in the vault…", removing: "Removing…" }[(data || {}).phase] || "");
    });
    const media = window.matchMedia && window.matchMedia("(prefers-color-scheme: light)");
    const onScheme = () => {
      if (appearanceRef.current === "system") applyAppearance("system");
    };
    if (media && media.addEventListener) media.addEventListener("change", onScheme);
    // A window (the buddy above all) may have been hidden while vaults
    // changed: reload the list whenever it comes back.
    const onShown = () => {
      if (document.visibilityState !== "hidden") refreshVaults().catch(() => {});
    };
    window.addEventListener("focus", onShown);
    document.addEventListener("visibilitychange", onShown);
    return () => {
      window.removeEventListener("focus", onShown);
      document.removeEventListener("visibilitychange", onShown);
      window.removeEventListener("hashchange", onHash);
      clearInterval(tick);
      offGone();
      offVault();
      offView();
      offTick();
      offRemind();
      offSettings();
      offPending();
      offDone();
      offInstall();
      if (media && media.removeEventListener) media.removeEventListener("change", onScheme);
    };
  }, []);

  useEffect(() => {
    setRoute(parseRoute(location.hash));
  }, [route.path]);

  useEffect(() => {
    const appearance = pick((settings && settings.general) || {}, "appearance", "Appearance") || "dark";
    appearanceRef.current = appearance;
    applyAppearance(appearance);
  }, [settings && settings.general && settings.general.appearance]);

  const buddy = route.screen === "buddy";
  const vaultRoute = VAULT_SCREENS.has(route.screen);
  const missingVault = vaultRoute && route.vault && vaults.length >= 0 && setupDone && !findVault(vaults, route.vault);
  const touchIdWaiting = (touchDepth > 0 && !installing) || !!approval;
  const reminderFound = reminder && findVault(vaults, vaultName(reminder));
  // A reminder ends when its vault is no longer open.
  // A reminder is for one lock time. Keep open anywhere (the buddy, this
  // window, a paired app) moves that time, and the reminder is done; both
  // the buddy and the main window see it on their next vault list.
  const untilOf = (v) => String(pick(v, "openUntil", "OpenUntil") || "");
  const reminderVault =
    reminderFound && String(pick(reminderFound, "state", "State")) === "open" && untilOf(reminderFound) === untilOf(reminder) ? reminderFound : null;
  const reminderLeft = reminderVault ? remainingMs(pick(reminderVault, "openUntil", "OpenUntil"), now) : 0;

  async function keepReminder() {
    if (!reminderVault) return;
    onTouchId(true);
    try {
      await bridge.call("vault.keepOpen", { vault: vaultName(reminderVault) });
      setReminder(null);
      await refreshVaults();
    } catch {
      /* the banner stays; the vault screen is not the owner of this error */
    } finally {
      onTouchId(false);
    }
  }

  async function lockReminder() {
    if (!reminderVault) return;
    try {
      await bridge.call("vault.lock", { vault: vaultName(reminderVault) });
      setReminder(null);
      await refreshVaults();
    } catch {
      /* ignore */
    }
  }

  let page = null;
  if (bridgeGone) {
    page = (
      <main class="page">
        <ErrorBox text="The bridge is gone" />
      </main>
    );
  } else if (setupDone === null && !loading && loadError && route.screen !== "buddy") {
    page = (
      <main class="page">
        <ErrorBox text={loadError} />
      </main>
    );
  } else if ((loading || setupDone === null) && route.screen !== "buddy") {
    page = (
      <main class="page">
        <Starting />
      </main>
    );
  } else if ((setupDone === false || setupHold) && route.screen !== "buddy") {
    page = (
      <SetupContainer
        bridge={bridge}
        step={setupStep}
        setStep={setSetupStep}
        pending={setupPending}
        setPending={setSetupPending}
        onHold={(v) => {
          setupHoldRef.current = v;
          setSetupHold(v);
        }}
        pendingRef={setupPendingRef}
        refreshVaults={refreshVaults}
        onOpenVaults={async () => {
          setSetupStep(0);
          await refreshVaults();
        }}
      />
    );
  } else if (route.screen === "DVaults") {
    page = (
      <VaultsContainer
        vaults={vaults}
        uses={uses}
        pluginsByVault={pluginsByVault}
        rulesByVault={rulesByVault}
        now={now}
        setupDone={setupDone}
        onNew={() => setNewOpen(true)}
        bridge={bridge}
        refreshVaults={refreshVaults}
        onTouchId={onTouchId}
      />
    );
  } else if (route.screen === "DCatalog") {
    const forVault = route.vault && findVault(vaults, route.vault) ? route.vault : "";
    page = (
      <CatalogContainer
        bridge={bridge}
        pluginsByVault={pluginsByVault}
        settings={settings}
        setSettings={setSettings}
        onTouchId={onTouchId}
        forVault={forVault}
        forVaultLabel={forVault ? vaultLabel(findVault(vaults, forVault)) : ""}
      />
    );
  } else if (route.screen === "DUnlock") {
    page = (
      <UnlockContainer
        bridge={bridge}
        vaults={vaults}
        now={now}
        onTouchId={onTouchId}
        onMoved={(u) => setMoveOffered(!!pick(u, "moveOffered", "MoveOffered"))}
      />
    );
  } else if (route.screen === "DInstall") {
    page = <InstallContainer bridge={bridge} route={route} vaults={vaults} pluginsByVault={pluginsByVault} refreshVaults={refreshVaults} onTouchId={onTouchId} />;
  } else if (route.screen === "DSettings") {
    page = <SettingsGeneralContainer settings={settings} setSettings={setSettings} bridge={bridge} />;
  } else if (route.screen === "DSetBuddy") {
    page = (
      <SettingsBuddyContainer
        settings={settings}
        setSettings={setSettings}
        vaults={vaults}
        now={now}
        bridge={bridge}
        refreshVaults={refreshVaults}
        onTouchId={onTouchId}
      />
    );
  } else if (route.screen === "DSetPaired" || route.screen === "DSetPairedApps") {
    page = <SettingsPairedContainer bridge={bridge} onTouchId={onTouchId} sub={route.screen === "DSetPairedApps" ? "apps" : "general"} />;
  } else if (route.screen === "DSetIntegrations") {
    page = <SettingsIntegrationsContainer settings={settings} setSettings={setSettings} bridge={bridge} />;
  } else if (route.screen === "DSetRecovery") {
    page = <SettingsRecoveryContainer bridge={bridge} setupDone={setupDone} refreshVaults={refreshVaults} onTouchId={onTouchId} />;
  } else if (route.screen === "DSetAbout") {
    page = <SettingsAboutContainer />;
  } else if (route.screen === "buddy") {
    page = (
      <BuddyContainer
        vaults={vaults}
        listed={listed}
        now={now}
        settings={settings}
        reminder={reminderVault}
        onDismissReminder={() => setReminder(null)}
        approval={approval}
        bridge={bridge}
        refreshVaults={refreshVaults}
        onTouchId={onTouchId}
      />
    );
  } else if (missingVault) {
    page = <MissingVault />;
  } else if (vaultRoute) {
    page = (
      <VaultContainer
        key={route.vault + "/" + route.screen}
        bridge={bridge}
        route={route}
        vaults={vaults}
        uses={uses}
        pluginsByVault={pluginsByVault}
        rulesByVault={rulesByVault}
        setRulesByVault={setRulesByVault}
        now={now}
        refreshVaults={refreshVaults}
        onTouchId={onTouchId}
        loadViewRef={loadViewRef}
        loadActivityRef={loadActivityRef}
        loadPluginViewsRef={loadPluginViewsRef}
      />
    );
  } else if (!vaults.length) {
    page = (
      <main class="page">
        <p class="empty">No vaults yet. Create your first vault to keep credentials in a locked VM.</p>
      </main>
    );
  } else {
    page = <MissingVault />;
  }

  // An installation on the earlier format moves before anything else: the
  // move replaces every page until it is done.
  if (moveOffered && route.screen !== "buddy") {
    page = (
      <UnlockMoveHero
        pending={moveScreen.busy === "move"}
        error={moveScreen.error}
        onDismissError={moveScreen.dismiss}
        onMove={() =>
          moveScreen.run(
            "move",
            async () => {
              const u = await bridge.call("unlock.adopt", {});
              setMoveOffered(!!pick(u, "moveOffered", "MoveOffered"));
            },
            { touchId: true, onTouchId }
          )
        }
      />
    );
  }

  return (
    <>
      <div class="toasts">
        {approval && route.screen !== "buddy" ? <ApprovalBanner app={approval.app || ""} vault={approval.vault || ""} reason={approval.reason || ""} /> : null}
        {reminderVault && route.screen !== "buddy" ? (
          <MainReminder
            vault={reminderVault}
            now={now}
            name={vaultLabel(reminderVault)}
            time={formatMSS(reminderLeft)}
            onKeep={keepReminder}
            onLock={lockReminder}
          />
        ) : null}
      </div>
      {(setupDone === true && !setupHold) || route.screen === "buddy" ? (
        <Shell route={route} vaults={vaults} now={now} buddy={buddy} touchIdWaiting={touchIdWaiting} doing={touchDepth > 0 ? installing : ""} onNewVault={() => setNewOpen(true)}>
          {page}
        </Shell>
      ) : (
        <>
          <div class="bare-titlebar" onMouseDown={titlebarMouseDown} />
          {page}
        </>
      )}
      {newOpen ? (
        <NewVaultDialog
          name={newName}
          setName={setNewName}
          label={newLabel}
          setLabel={setNewLabel}
          pending={createScreen.busy === "create"}
          error={createScreen.error}
          onDismissError={createScreen.dismiss}
          onClose={() => {
            // A cancelled dialog starts clean next time.
            createScreen.dismiss();
            setNewLabel("");
            setNewName("");
            setNewOpen(false);
          }}
          onCreate={() =>
            createScreen.run(
              "create",
              async () => {
                const shown = newLabel.trim();
                await bridge.call("vault.create", { name: newName, label: shown && shown !== newName ? shown : "" });
                setNewLabel("");
                setNewOpen(false);
                await refreshVaults();
                location.hash = href("DVault", newName);
                window.dispatchEvent(new HashChangeEvent("hashchange"));
              },
              { touchId: true, onTouchId, rethrow: true }
            ).catch((err) => {
              createScreen.setError(err.message);
            })
          }
        />
      ) : null}
    </>
  );
}
