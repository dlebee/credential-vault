import { withMethod } from "../authname.js";
import { useEffect, useRef, useState } from "preact/hooks";
import { asArray, byError, pick, pluginId, pluginName, vaultName, vaultState } from "../format.js";
import { href, resolveSelectedPlugin } from "../routes.js";
import { go } from "./util.js";
import {
  ActivityScreen,
  ConfirmDialog,
  LockedPlugins,
  MissingVault,
  PluginsScreen,
  AddRuleDialog,
  RulesScreen,
  VaultSettingsScreen,
  ShellsScreen,
  UnlockChoices,
} from "../screens.jsx";
import { onVaultErrorHanded, takeVaultError, useScreenState } from "./state.js";
import { ShellsContainer } from "./shells.jsx";
import { ProcessesScreen } from "../processes.jsx";
import { VaultProblem } from "../ui.jsx";
import { findVault, secretPromptClick, treeHasSecretPrompt } from "./util.js";

const PLUGIN_SCREENS = ["DVault", "DP_azure", "DP_gh", "DP_git", "DP_git_keys", "DP_git_setup", "DP_do", "DP_linode", "DK8sAdd", "DSecret", "DShells"];

export function VaultContainer({
  bridge,
  route,
  vaults,
  uses,
  pluginsByVault,
  rulesByVault,
  setRulesByVault,
  now,
  refreshVaults,
  onTouchId,
  loadViewRef,
  loadActivityRef,
  loadPluginViewsRef,
}) {
  const screen = useScreenState();
  const vault = findVault(vaults, route.vault);
  // An unlock started on the All vaults list that failed after it brought
  // us here: show its error on this page.
  useEffect(() => {
    const show = () => {
      const text = takeVaultError(route.vault);
      if (text) screen.setError(text);
    };
    show();
    return onVaultErrorHanded((n) => {
      if (n === route.vault) show();
    });
  }, [route.vault]);
  const [view, setView] = useState(null);
  const [viewError, setViewError] = useState("");
  const [pluginViews, setPluginViews] = useState({});
  const shownPluginRef = useRef("");
  const [snap, setSnap] = useState(null);
  const [audit, setAudit] = useState([]);
  // Why the vault's activity log takes no entries ("" when it does), by vault.
  const [logDamage, setLogDamage] = useState({});
  // What the Network or Audit tab shows now, so ticks redraw only changes.
  const activityShownRef = useRef({ key: "", text: "" });
  const [pendingHost, setPendingHost] = useState("");
  const [secretWait, setSecretWait] = useState(false);
  const [confirm, setConfirm] = useState(null);
  // removing is true from the moment Touch ID approves a removal until it
  // ends: the dialog then says "Removing…" instead of waiting for Touch ID.
  const [removing, setRemoving] = useState(false);
  useEffect(() => {
    return bridge.on("install.progress", (data) => {
      setRemoving(!!data && data.phase === "removing");
      const run = updatingRef.current;
      // A download names no plugin; the other phases do.
      // An update of all of them has no plugin of its own.
      if (!run || !data || (data.plugin && (data.vault !== run.vault || (!run.all && data.plugin !== run.plugin)))) return;
      markUpdating({ ...run, progress: data.phase !== "done" ? data : null });
      askForUpdate(data.phase === "approve");
    });
  }, []);
  // updating is the plugin update being run ({ vault, plugin, progress }).
  // The footer says it waits for Touch ID only while the prompt is up.
  const [updating, setUpdating] = useState(null);
  const updatingRef = useRef(null);
  const updateAsking = useRef(false);
  function markUpdating(run) {
    updatingRef.current = run;
    setUpdating(run);
  }
  function askForUpdate(on) {
    if (on === updateAsking.current) return;
    updateAsking.current = on;
    if (onTouchId) onTouchId(on);
  }
  const [updateAsk, setUpdateAsk] = useState(null);
  // batchAsk is the list "Update all" found ({ updates, failed, planId });
  // batchNote what came of the last one, with the vault it was for.
  const [batchAsk, setBatchAsk] = useState(null);
  const [batchNote, setBatchNote] = useState(null);
  // The throwaway login box: one at a time, for one vault and plugin.
  const [box, setBox] = useState({ available: false, open: false });
  useEffect(() => {
    bridge
      .call("loginbox.state", {})
      .then((s) => s && setBox(s))
      .catch(() => {});
    return bridge.on("loginbox.changed", (s) => s && setBox(s));
  }, []);
  const secretWaitRef = useRef(false);
  const viewLoadSeq = useRef(0);
  const selectedRef = useRef("");
  const viewsVaultRef = useRef("");

  const installedPlugins = asArray((vault && pluginsByVault[vaultName(vault)]) || []);
  const selectedPlugin = resolveSelectedPlugin(route.screen === "DShells" ? { ...route, screen: "DVault" } : route, installedPlugins);
  selectedRef.current = selectedPlugin;

  function markSecretWait(on) {
    secretWaitRef.current = on;
    setSecretWait(on);
  }

  async function loadView(v, plugin) {
    if (secretWaitRef.current) return;
    // Another plugin changed: refresh only its tab chip, never the box.
    if (plugin !== selectedRef.current) {
      bridge
        .call("plugin.view", { vault: v, plugin })
        .then((res) => setPluginViews((prev) => ({ ...prev, [plugin]: pick(res, "view", "View") || res })))
        .catch(() => {});
      return;
    }
    const seq = ++viewLoadSeq.current;
    // The box keeps showing the current screen until the new one arrives;
    // it shows loading only when it has nothing for this plugin yet.
    if (shownPluginRef.current !== v + "/" + plugin) setView(null);
    setViewError("");
    try {
      const res = await bridge.call("plugin.view", { vault: v, plugin });
      if (seq !== viewLoadSeq.current || plugin !== selectedRef.current) return;
      const tree = pick(res, "view", "View") || res;
      shownPluginRef.current = v + "/" + plugin;
      setView(tree);
      if (!treeHasSecretPrompt(tree)) markSecretWait(false);
      else if (secretWaitRef.current || route.screen === "DSecret") markSecretWait(true);
      setPluginViews((prev) => ({ ...prev, [plugin]: tree }));
    } catch (err) {
      if (seq !== viewLoadSeq.current || plugin !== selectedRef.current) return;
      setViewError(err.message || "Could not load the plugin screen");
    }
  }

  async function loadPluginViews(v) {
    const plugs = asArray(pluginsByVault[v] || []);
    // Another vault's answers say nothing about this one's plugins.
    if (viewsVaultRef.current !== v) setPluginViews({});
    viewsVaultRef.current = v;
    for (const p of plugs) {
      const id = pluginId(p);
      let tree = null;
      try {
        const res = await bridge.call("plugin.view", { vault: v, plugin: id });
        tree = pick(res, "view", "View") || res;
      } catch {
        /* the tab says its status is unknown */
      }
      if (viewsVaultRef.current !== v) return;
      setPluginViews((prev) => ({ ...prev, [id]: tree }));
    }
  }

  // loadActivity fills the Network or Audit tab. The first load of a tab
  // shows "Loading…"; the refresh every activity tick is quiet: no loading
  // line (it pushed the table down and back each second), no redraw when
  // nothing changed, and a failed refresh keeps what is shown.
  async function loadActivity(v, isAudit) {
    const key = v + (isAudit ? "/audit" : "/network");
    const quiet = activityShownRef.current.key === key;
    if (!quiet) screen.setLoading(true);
    try {
      const res = isAudit
        ? await bridge.call("activity.audit", { vault: v })
        : await bridge.call("activity.network", { vault: v });
      const data = isAudit ? asArray(pick(res, "entries", "Entries")) : res;
      if (isAudit) {
        const why = pick(res, "damaged", "Damaged") || "";
        setLogDamage((prev) => (prev[v] === why ? prev : { ...prev, [v]: why }));
      }
      const text = JSON.stringify(data);
      if (quiet && activityShownRef.current.text === text) return;
      activityShownRef.current = { key, text };
      if (isAudit) setAudit(data);
      else setSnap(data);
    } catch (err) {
      if (!quiet) screen.fail(err);
    } finally {
      if (!quiet) screen.setLoading(false);
    }
  }

  loadViewRef.current = loadView;
  loadActivityRef.current = loadActivity;
  loadPluginViewsRef.current = loadPluginViews;

  const loadRules = async (v) => {
    const r = await bridge.call("rules.list", { vault: v });
    setRulesByVault((prev) => ({ ...prev, [v]: asArray(pick(r, "rules", "Rules")) }));
  };
  // A rule ended by itself, or an app's rule was approved.
  useEffect(() => {
    if (!bridge.on || route.screen !== "DRules") return undefined;
    return bridge.on("rules.changed", (d) => {
      if (d && d.vault === route.vault) loadRules(d.vault).catch(() => {});
    });
  }, [bridge, route.screen, route.vault]);
  useEffect(() => {
    if (!vault) return;
    const v = vaultName(vault);
    const pluginScreen = PLUGIN_SCREENS.includes(route.screen);
    // What was read before a lock is old by the next unlock.
    if (vaultState(vault) !== "open") viewsVaultRef.current = "";
    if (pluginScreen && vaultState(vault) === "open" && selectedPlugin) {
      loadView(v, selectedPlugin);
      loadPluginViews(v);
    }
    if (route.screen === "DActivity") loadActivity(v, false);
    if (route.screen === "DAudit") loadActivity(v, true);
    if (route.screen === "DRules") {
      screen.setLoading(true);
      loadRules(v)
        .catch((err) => screen.fail(err))
        .finally(() => screen.setLoading(false));
    }
    if (route.screen === "DK8sAdd" && vaultState(vault) === "open") {
      bridge
        .call("plugin.event", { vault: v, plugin: "kubernetes", event: { kind: "click", id: "add-clusters" } })
        .then((res) => setView(pick(res, "view", "View") || res))
        .catch(() => loadView(v, "kubernetes"));
    }
  }, [route.screen, route.vault, route.extra, selectedPlugin, vault && vaultState(vault), installedPlugins.length]);

  // Before any early return: hooks keep their order on every render.
  const lockedForChoices = !!vault && vaultState(vault) !== "open";
  // The unlock settings for the locked card: the primary method, and the
  // rule's others for "Use another method" (one request only).
  const [choices, setChoices] = useState(null);
  useEffect(() => {
    if (!lockedForChoices) return undefined;
    let live = true;
    bridge
      .call("unlock.settings", {})
      .then((u) => {
        if (!live || !u || !u.ruleFormat) return;
        const inRule = new Set(asArray(u.slots).flat());
        const methods = asArray(u.methods)
          .filter((m) => inRule.has(pick(m, "id", "ID")))
          .map((m) => ({ id: pick(m, "id", "ID"), kind: pick(m, "kind", "Kind"), name: pick(m, "name", "Name") }));
        setChoices({ primary: u.primary || "", methods });
      })
      .catch(() => {});
    return () => {
      live = false;
    };
  }, [bridge, lockedForChoices]);
  // Update is offered only when there is a newer release. Until the answer
  // is in, and when the releases can't be read, it is not.
  const [canUpdate, setCanUpdate] = useState(false);
  // updateCheck is the check the person asked for: { busy }, { current } or
  // { error }. checkRun drops the answer of an older check.
  const [updateCheck, setUpdateCheck] = useState(null);
  const checkRun = useRef(0);
  const checkFor = vault && !lockedForChoices && PLUGIN_SCREENS.includes(route.screen) ? selectedPlugin : "";
  const checkVersion = checkFor ? pick(installedPlugins.find((p) => pluginId(p) === checkFor), "version", "Version") : "";
  useEffect(() => {
    const run = ++checkRun.current;
    setCanUpdate(false);
    setUpdateCheck(null);
    if (!checkFor) return undefined;
    bridge
      .call("plugin.checkUpdate", { vault: vaultName(vault), plugin: checkFor })
      .then((res) => run === checkRun.current && setCanUpdate(!!pick(res, "update", "Update")))
      .catch(() => {});
    return () => {
      checkRun.current++;
    };
  }, [bridge, route.vault, checkFor, checkVersion]);
  async function checkUpdateNow() {
    const run = ++checkRun.current;
    setUpdateCheck({ busy: true });
    let next;
    let update = false;
    try {
      const res = await bridge.call("plugin.checkUpdate", { vault: vaultName(vault), plugin: checkFor, now: true });
      update = !!pick(res, "update", "Update");
      next = update ? null : { current: true };
    } catch (err) {
      next = { error: err.message };
    }
    if (run !== checkRun.current) return;
    setCanUpdate(update);
    setUpdateCheck(next);
  }
  if (!vault) return <MissingVault />;

  const name = vaultName(vault);
  const locked = vaultState(vault) !== "open";

  // The vault's task manager, polled while it is open: the Processes tab
  // shows it, and every vault page shows a banner when a service stopped.
  const [procs, setProcs] = useState(null);
  const [procsError, setProcsError] = useState("");
  useEffect(() => {
    if (!name || locked) {
      setProcs(null);
      return;
    }
    let live = true;
    const load = () =>
      bridge
        .call("vault.processes", { vault: name })
        .then((res) => {
          if (!live) return;
          setProcs(res);
          setProcsError("");
        })
        .catch((err) => live && setProcsError(err.message));
    load();
    const every = route.screen === "DProcesses" ? 2000 : 5000;
    const timer = setInterval(load, every);
    return () => {
      live = false;
      clearInterval(timer);
    };
  }, [name, locked, route.screen]);
  const procProblem = !locked && procs ? pick(procs, "problem", "Problem") : "";
  const pluginScreen = PLUGIN_SCREENS.includes(route.screen);

  const onUnlock = (method) =>
    screen.run(
      "unlock",
      async () => {
        const args = { vault: name };
        if (typeof method === "string" && method) args.useMethod = method;
        await bridge.call("vault.unlock", args);
        await refreshVaults();
      },
      { touchId: true, onTouchId }
    );
  const onLock = () =>
    screen.run("lock", async () => {
      await bridge.call("vault.lock", { vault: name });
      await refreshVaults();
    });
  // The engine asks for the approval and words it.
  const onRestartLog = () =>
    screen.run(
      "restartLog",
      async () => {
        await bridge.call("activity.restartLog", { vault: name });
        setLogDamage((prev) => ({ ...prev, [name]: "" }));
        activityShownRef.current = { key: "", text: "" };
        await loadActivity(name, true);
      },
      { touchId: true, onTouchId }
    );
  const onKeep = () =>
    screen.run(
      "keep",
      async () => {
        await bridge.call("vault.keepOpen", { vault: name });
        await refreshVaults();
      },
      { touchId: true, onTouchId }
    );

  async function onPluginEvent(event) {
    if (event && event.kind === "click" && secretPromptClick(event.id)) {
      markSecretWait(true);
    }
    try {
      const res = await bridge.call("plugin.event", { vault: name, plugin: selectedPlugin, event });
      const tree = pick(res, "view", "View") || res;
      setView(tree);
      markSecretWait(false);
    } catch (err) {
      markSecretWait(false);
      setViewError(err.message);
    }
  }

  // planId is set when the person has seen what the update adds and said
  // yes: it names the release the bridge showed, and that one is applied.
  function runUpdate(plugin, then, planId) {
    if (updatingRef.current) return Promise.resolve();
    markUpdating({ vault: name, plugin, progress: null });
    return screen
      .run("update", async () => {
        await applyUpdate(plugin, typeof planId === "string" ? planId : "");
        if (then) then();
      })
      .finally(() => {
        askForUpdate(false);
        markUpdating(null);
      });
  }

  // An update that asks for something new takes two calls. The first changes
  // nothing and answers with what is new and a planId; the page shows it,
  // and the second call, with that planId, asks for approval and applies it.
  async function applyUpdate(plugin, planId) {
    const args = { vault: name, plugin };
    if (planId) args.planId = planId;
    const res = await bridge.call("plugin.update", args);
    const updated = !!pick(res, "updated", "Updated");
    const shown = pick(res, "planId", "PlanID") || "";
    // The bridge gives a planId only when there is something new to show.
    if (!updated && shown) {
      setUpdateAsk({ plugin, res, planId: shown });
      return;
    }
    await refreshVaults();
    if (selectedPlugin) loadView(name, selectedPlugin);
  }

  // Update all takes two calls: the first only reads and answers with a list,
  // which the page shows; the second applies that list with one approval.
  function runUpdateAll(planId) {
    if (updatingRef.current) return Promise.resolve();
    markUpdating({ vault: name, plugin: "", all: true, looking: !planId, progress: null });
    setBatchNote(null);
    setBatchAsk(null);
    return screen
      .run("update", async () => {
        const res = await bridge.call("plugin.updateAll", planId ? { vault: name, planId } : { vault: name });
        const updates = asArray(pick(res, "updates", "Updates"));
        const failed = asArray(pick(res, "failed", "Failed"));
        const shown = pick(res, "planId", "PlanID") || "";
        if (!planId && shown) {
          setBatchAsk({ vault: name, updates, failed, planId: shown });
          return;
        }
        setBatchNote({ vault: name, updated: updates.map((u) => u.name || u.plugin), failed });
        await refreshVaults();
        if (selectedRef.current) loadView(name, selectedRef.current);
      })
      .finally(() => {
        askForUpdate(false);
        markUpdating(null);
      });
  }

  let page = null;
  if (route.screen === "DVaultSettings") {
    page = (
      <VaultSettingsScreen
        vault={vault}
        now={now}
        onKeep={onKeep}
        onLock={onLock}
        pending={!!screen.busy}
        error={screen.error}
        onDismissError={screen.dismiss}
        onConfigure={(patch) =>
          screen.run(
            "configure",
            async () => {
              await bridge.call("vault.configure", { vault: name, ...patch });
              await refreshVaults();
            },
            { touchId: !!patch.unlockFor, onTouchId }
          )
        }
        onShells={(allow) =>
          screen.run(
            "shells",
            async () => {
              await bridge.call("vault.setShells", { vault: name, allow });
              await refreshVaults();
            },
            { touchId: allow, onTouchId }
          )
        }
        onDestroy={() => setConfirm({ kind: "destroy" })}
      />
    );
  } else if (route.screen === "DShells" && pick(vault, "shells", "Shells")) {
    page = (
      <ShellsScreen vault={vault} now={now} onKeep={onKeep} onLock={onLock} pending={screen.busy === "unlock"} locked={locked} onUnlock={onUnlock}>
        <ShellsContainer bridge={bridge} vault={name} />
      </ShellsScreen>
    );
  } else if (locked && route.screen !== "DVaultSettings") {
    page = (
        <LockedPlugins
        vault={vault}
        now={now}
        pending={screen.busy === "unlock"}
        onUnlock={onUnlock}
        onKeep={() => {}}
        onLock={() => {}}
        screen={route.screen === "DShells" ? "DVault" : route.screen}
        error={screen.error}
        onDismissError={screen.dismiss}
      />
    );
  } else if (route.screen === "DProcesses") {
    page = (
      <ProcessesScreen
        vault={vault}
        list={procs}
        error={procsError}
        onDismissError={() => setProcsError("")}
        now={now}
        onKeep={onKeep}
        onLock={onLock}
        pending={!!screen.busy}
      />
    );
  } else if (route.screen === "DActivity" || route.screen === "DAudit") {
    page = (
      <ActivityScreen
        vault={vault}
        snap={snap}
        entries={audit}
        loading={screen.loading}
        error={screen.error}
        onDismissError={screen.dismiss}
        now={now}
        onKeep={onKeep}
        onLock={onLock}
        pending={!!screen.busy}
        locked={locked}
        onUnlock={onUnlock}
        audit={route.screen === "DAudit"}
        logDamaged={route.screen === "DAudit" ? logDamage[name] : ""}
        onRestartLog={onRestartLog}
      />
    );
  } else if (route.screen === "DRules") {
    page = (
      <RulesScreen
        vault={vault}
        rules={rulesByVault[name]}
        loading={screen.loading}
        error={screen.error}
        onDismissError={screen.dismiss}
        pendingHost={pendingHost}
        now={now}
        onKeep={onKeep}
        onLock={onLock}
        pending={!!screen.busy}
        locked={locked}
        onUnlock={onUnlock}
        onAdd={() => {
          screen.dismiss();
          setConfirm({ kind: "add-rule" });
        }}
        onRemove={(host) =>
          screen.run("remove-rule", async () => {
            await bridge.call("rules.remove", { vault: name, host });
            await loadRules(name);
          })
        }
        onBlock={(host) =>
          screen.run("block", async () => {
            await bridge.call("rules.block", { vault: name, host });
            const r = await bridge.call("rules.list", { vault: name });
            setRulesByVault((prev) => ({ ...prev, [name]: asArray(pick(r, "rules", "Rules")) }));
          })
        }
        onUnblock={(host) => {
          setPendingHost(host);
          screen
            .run(
              "unblock",
              async () => {
                await bridge.call("rules.unblock", { vault: name, host });
                const r = await bridge.call("rules.list", { vault: name });
                setRulesByVault((prev) => ({ ...prev, [name]: asArray(pick(r, "rules", "Rules")) }));
              },
              { touchId: true, onTouchId }
            )
            .finally(() => setPendingHost(""));
        }}
      />
    );
  } else if (pluginScreen) {
    page = (
      <PluginsScreen
        vault={vault}
        plugins={installedPlugins}
        uses={uses}
        pluginViews={pluginViews}
        selected={selectedPlugin}
        view={view}
        viewError={viewError || screen.error}
        onDismissError={() => {
          setViewError("");
          screen.dismiss();
        }}
        loading={!view && !viewError}
        pending={screen.busy === "unlock"}
        secretWait={secretWait || route.screen === "DSecret"}
        onEvent={onPluginEvent}
        loginBox={loginBoxFor(bridge, box, setBox, vault, installedPlugins, selectedPlugin)}
        onUnlock={onUnlock}
        onUpdate={runUpdate}
        canUpdate={canUpdate}
        updateCheck={updateCheck}
        onCheckUpdate={checkUpdateNow}
        onDismissCheck={() => setUpdateCheck(null)}
        updating={updating}
        onUpdateAll={() => runUpdateAll("")}
        batchNote={batchNote && batchNote.vault === name ? batchNote : null}
        onDismissBatch={() => setBatchNote(null)}
        onRemove={(plugin) => setConfirm({ kind: "remove", plugin })}
        now={now}
        onKeep={onKeep}
        onLock={onLock}
        screen={route.screen === "DShells" ? "DVault" : route.screen}
      />
    );
  }

  return (
    <>
      <UnlockChoices.Provider value={choices}>
        <VaultProblem.Provider value={route.screen !== "DProcesses" ? procProblem : ""}>{page}</VaultProblem.Provider>
      </UnlockChoices.Provider>
      {confirm && confirm.kind === "destroy" ? (
        <ConfirmDialog
          title={"Destroy vault " + name + "?"}
          body="Everything inside it is gone for good."
          confirmLabel={"Destroy " + name}
          danger
          pending={screen.busy === "destroy"}
          touchId
          onClose={() => setConfirm(null)}
          onConfirm={() =>
            screen.run(
              "destroy",
              async () => {
                await bridge.call("vault.destroy", { vault: name });
                setConfirm(null);
                await refreshVaults();
                go(href("DVaults"));
              },
              { touchId: true, onTouchId }
            )
          }
        />
      ) : null}
      {confirm && confirm.kind === "add-rule" && route.screen === "DRules" ? (
        <AddRuleDialog
          vault={name}
          pending={screen.busy === "add-rule"}
          error={screen.error}
          onDismissError={screen.dismiss}
          onClose={() => {
            screen.dismiss();
            setConfirm(null);
          }}
          onAdd={(host, minutes) =>
            screen.run(
              "add-rule",
              async () => {
                await bridge.call("rules.add", { vault: name, host, minutes });
                setConfirm(null);
                await loadRules(name);
              },
              { touchId: true, onTouchId }
            )
          }
        />
      ) : null}
      {confirm && confirm.kind === "remove" ? (
        <ConfirmDialog
          title={"Remove " + confirm.plugin + " from " + name + "?"}
          body="Its tools, sign-ins, exports and rules in this vault are removed."
          confirmLabel="Remove"
          danger
          pending={screen.busy === "remove"}
          touchId
          working={removing ? "Removing " + confirm.plugin + "…" : ""}
          onClose={() => setConfirm(null)}
          onConfirm={() =>
            screen.run(
              "remove",
              async () => {
                await bridge.call("plugin.remove", { vault: name, plugin: confirm.plugin });
                setConfirm(null);
                await refreshVaults();
              },
              { touchId: true, onTouchId }
            )
          }
        />
      ) : null}
      {updateAsk ? (
        <ConfirmDialog
          title={"Update " + updateAsk.plugin + "?"}
          body={<UpdateAsks plugin={updateAsk.plugin} res={updateAsk.res} />}
          confirmLabel={withMethod("Update")}
          pending={screen.busy === "update"}
          touchId
          onClose={() => setUpdateAsk(null)}
          onConfirm={() => runUpdate(updateAsk.plugin, () => setUpdateAsk(null), updateAsk.planId)}
        />
      ) : null}
      {batchAsk && batchAsk.vault === name ? (
        <ConfirmDialog
          title={batchAsk.updates.length === 1 ? "Update 1 plugin?" : "Update " + batchAsk.updates.length + " plugins?"}
          body={<BatchAsks updates={batchAsk.updates} failed={batchAsk.failed} />}
          confirmLabel={withMethod("Update")}
          onClose={() => setBatchAsk(null)}
          onConfirm={() => runUpdateAll(batchAsk.planId)}
        />
      ) : null}
    </>
  );
}

// BatchAsks lists the updates one approval will cover, each with what it adds.
function BatchAsks({ updates, failed }) {
  return (
    <div class="batch-asks">
      {updates.map((u) => (
        <div key={u.plugin}>
          <p>
            <b>{u.name || u.plugin}</b> <span class="mono">{u.from + " → " + u.version}</span>
          </p>
          {addsAnything(u) ? <UpdateAsks plugin={u.plugin} res={u} /> : null}
        </div>
      ))}
      {byError(failed).map((f) => (
        <p key={f.error} class="mut">{f.names.join(", ") + (f.names.length > 1 ? " are" : " is") + " left out: " + f.error}</p>
      ))}
    </div>
  );
}

function addsAnything(res) {
  return !!res.dynamic || Object.keys(res).some((k) => Array.isArray(res[k]) && res[k].length > 0);
}

// UpdateAsks lists what an update adds to the installed plugin, in the
// install screen's words. The names are the plugin's own: the bridge has
// already written out anything in them that would not show.
function UpdateAsks({ plugin, res }) {
  const list = (key) => asArray(res && res[key]);
  const line = (label, items) => (items.length ? <p>{label + ": " + items.join(", ")}</p> : null);
  const from = (s) => s.name + " from " + (s.source || "another source") + (s.url ? " (" + s.url + ")" : "");
  // A new tool is shown with where it comes from when the bridge says it.
  const sources = list("newToolSources");
  const tool = (name) => {
    const s = sources.find((t) => t && t.name === name);
    return s ? from(s) : name;
  };
  return (
    <div class="update-asks">
      <p>This update asks for:</p>
      {line("New hosts", list("newHosts"))}
      {line("New tools", list("newTools").map(tool))}
      {line("Tools from another source", list("newSources").map(from))}
      {line("New runtimes, shared by the tools in the vault", list("newRuntimes"))}
      {line("New daemons, which run in the vault", list("newDaemons"))}
      {line("New local ports or sockets", list("newChannels"))}
      {line("Local ports or sockets made easier to reach", list("openedChannels"))}
      {line("New calls other plugins may answer for it", list("newAccepts"))}
      {line("New calls it answers for other plugins", list("newProvides"))}
      {line("New files it makes on your Mac", list("newExports").map((f) => "~/.cv/exports/" + plugin + "/" + f))}
      {res && res.dynamic ? <p>May ask for your approval to reach more hosts later.</p> : null}
    </div>
  );
}

// loginBoxFor is the device-code component's handle on the login box for
// the plugin shown: open means the box is open for this vault and plugin.
export function loginBoxFor(bridge, box, setBox, vault, plugins, selected) {
  const name = vaultName(vault);
  const rec = plugins.find((p) => pluginId(p) === selected);
  return {
    available: !!box.available,
    open: !!box.open && box.vault === name && box.plugin === selected,
    canGet: !!box.canGet,
    getting: !!box.getting,
    done: box.done || 0,
    total: box.total || 0,
    getError: box.getError || "",
    async get() {
      const s = await bridge.call("loginbox.get", {});
      if (s) setBox(s);
    },
    async openFor(url, code) {
      const title = ((rec && pluginName(rec)) || selected) + " sign-in";
      const s = await bridge.call("loginbox.open", { vault: name, plugin: selected, url, code: code || "", title });
      if (s) setBox(s);
    },
    async close() {
      await bridge.call("loginbox.close", {});
    },
  };
}
