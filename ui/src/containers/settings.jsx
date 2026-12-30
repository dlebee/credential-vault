import { withMethod } from "../authname.js";
import { useEffect, useState } from "preact/hooks";
import { asArray, pick } from "../format.js";
import { href } from "../routes.js";
import {
  ConfirmDialog,
  NameDialog,
  SettingsAbout,
  SettingsBuddy,
  SettingsGeneral,
  SettingsIntegrations,
  SettingsPaired,
  SettingsRecovery,
  title,
} from "../screens.jsx";
import { useScreenState } from "./state.js";
import { FileLimitSection } from "../filelimit.jsx";
import { useStepFlow } from "../stepflow.jsx";

export function SettingsGeneralContainer({ settings, setSettings, bridge }) {
  const screen = useScreenState();
  // macOS's open-file limit: read on open; changes ask macOS for an
  // administrator password, so they wait without a timeout.
  const [limit, setLimit] = useState(null);
  const [limitBusy, setLimitBusy] = useState("");
  const [limitError, setLimitError] = useState("");
  useEffect(() => {
    bridge
      .call("system.fileLimit", {})
      .then(setLimit)
      .catch(() => setLimit(null));
  }, []);
  const onSetLimit = async (args) => {
    setLimitBusy(args.mode);
    setLimitError("");
    try {
      setLimit(await bridge.call("system.setFileLimit", args));
    } catch (err) {
      if (err.message !== "cancelled") setLimitError(err.message);
    } finally {
      setLimitBusy("");
    }
  };
  return (
    <SettingsGeneral
      settings={settings}
      error={screen.error}
      onDismissError={screen.dismiss}
      onSave={(general) =>
        screen.run("save", async () => {
          const g = await bridge.call("settings.general", general);
          setSettings((s) => ({ ...s, general: g }));
        })
      }
    >
      <FileLimitSection state={limit} busy={limitBusy} error={limitError} onDismissError={() => setLimitError("")} onSet={onSetLimit} />
    </SettingsGeneral>
  );
}

export function SettingsBuddyContainer({ settings, setSettings, vaults, now, bridge, refreshVaults, onTouchId }) {
  const screen = useScreenState();
  const onLock = (name) =>
    screen.run("lock", async () => {
      await bridge.call("vault.lock", { vault: name });
      await refreshVaults();
    });
  const onUnlock = (name) =>
    screen.run(
      "unlock",
      async () => {
        await bridge.call("vault.unlock", { vault: name });
        await refreshVaults();
      },
      { touchId: true, onTouchId }
    );
  const onKeep = (name) =>
    screen.run(
      "keep",
      async () => {
        await bridge.call("vault.keepOpen", { vault: name });
        await refreshVaults();
      },
      { touchId: true, onTouchId }
    );
  return (
    <SettingsBuddy
      settings={settings}
      vaults={vaults}
      now={now}
      error={screen.error}
      onDismissError={screen.dismiss}
      onSave={(buddySettings) =>
        screen.run("save", async () => {
          const b = await bridge.call("settings.buddy", buddySettings);
          setSettings((s) => ({ ...s, buddy: b }));
        })
      }
      onLock={onLock}
      onUnlock={onUnlock}
      onKeep={onKeep}
    />
  );
}

export function SettingsIntegrationsContainer({ settings, setSettings, bridge }) {
  const screen = useScreenState();
  return (
    <SettingsIntegrations
      settings={settings}
      pending={screen.busy === "save"}
      error={screen.error}
      onDismissError={screen.dismiss}
      onSave={(integrations) =>
        screen.run("save", async () => {
          const next = await bridge.call("settings.integrations", integrations);
          setSettings((s) => ({ ...s, integrations: next }));
        })
      }
    />
  );
}

export function SettingsPairedContainer({ bridge, onTouchId, sub }) {
  const screen = useScreenState();
  const [mcp, setMcp] = useState(null);
  const [pairOpen, setPairOpen] = useState(false);
  const [pairName, setPairName] = useState("Claude Code");
  const [pairShown, setPairShown] = useState(false);
  const [unpairName, setUnpairName] = useState("");
  const [installing, setInstalling] = useState("");
  const [revealed, setRevealed] = useState(null);

  async function load() {
    const res = await bridge.call("mcp.state", {});
    setMcp({
      enabled: !!pick(res, "enabled", "Enabled"),
      showVaultNames: pick(res, "showVaultNames", "ShowVaultNames") !== false,
      apps: asArray(pick(res, "apps", "Apps")),
      claudeDesktop: !!pick(res, "claudeDesktop", "ClaudeDesktop"),
      canInstallDesktop: !!pick(res, "canInstallDesktop", "CanInstallDesktop"),
    });
  }

  useEffect(() => {
    screen.setLoading(true);
    load()
      .catch((err) => screen.fail(err))
      .finally(() => screen.setLoading(false));
  }, []);

  return (
    <>
      <SettingsPaired
        sub={sub}
        mcp={mcp}
        pending={screen.busy === "mcp-on" || screen.busy === "pair"}
        error={screen.error}
        onDismissError={screen.dismiss}
        pairShown={pairShown}
        onToggle={(enabled) =>
          screen.run(
            enabled ? "mcp-on" : "mcp-off",
            async () => {
              await bridge.call("mcp.setEnabled", { enabled });
              await load();
            },
            { touchId: enabled, onTouchId }
          )
        }
        onShowNames={(show) =>
          screen.run("show-names", async () => {
            await bridge.call("mcp.setShowVaultNames", { show });
            await load();
          })
        }
        onPair={() => {
          setPairShown(false);
          setPairOpen(true);
        }}
        onUnpair={(name) => setUnpairName(name)}
        installing={installing}
        revealed={revealed}
        onInstallDesktop={() => {
          setInstalling("desktop");
          screen
            .run(
              "desktop",
              async () => {
                await bridge.call("mcp.installClaudeDesktop", {});
                await load();
                // Claude asks the person to confirm; pick up the install
                // when it lands, for up to two minutes.
                let tries = 0;
                const poll = setInterval(async () => {
                  tries += 1;
                  try {
                    const res = await bridge.call("mcp.state", {});
                    if (pick(res, "claudeDesktop", "ClaudeDesktop") || tries >= 60) {
                      clearInterval(poll);
                      await load();
                    }
                  } catch {
                    clearInterval(poll);
                  }
                }, 2000);
              },
              { touchId: true, onTouchId }
            )
            .finally(() => setInstalling(""));
        }}
        onHide={() => setRevealed(null)}
        onReveal={(name) => {
          screen.run(
            "reveal",
            async () => {
              const res = await bridge.call("mcp.reveal", { name });
              const code = pick(res, "code", "Code");
              if (code) setRevealed({ name, code });
            },
            { touchId: true, onTouchId }
          );
        }}
        onAddClaudeCode={async (name) => {
          // Stays on the row: no page-wide busy state, so nothing jumps.
          setInstalling(name);
          try {
            await bridge.call("mcp.addClaudeCode", { name });
            await load();
          } catch (err) {
            screen.fail(err);
          } finally {
            setInstalling("");
          }
        }}
      />
      {pairOpen ? (
        <NameDialog
          title="Pair an app"
          name={pairName}
          setName={setPairName}
          pending={screen.busy === "pair"}
          touchId
          error={screen.error}
          confirmLabel={withMethod("Pair")}
          onClose={() => setPairOpen(false)}
          onConfirm={(typed) =>
            screen.run(
              "pair",
              async () => {
                const name = String(typed || pairName).trim();
                if (!name) return;
                await bridge.call("mcp.pair", { name });
                setPairOpen(false);
                setPairShown(true);
                await load();
              },
              { touchId: true, onTouchId }
            )
          }
        />
      ) : null}
      {unpairName ? (
        <ConfirmDialog
          title={"Unpair " + unpairName + "?"}
          body="Its code stops working at once. To use it again, pair the app again."
          confirmLabel="Unpair"
          danger
          pending={screen.busy === "unpair"}
          touchId={false}
          onClose={() => setUnpairName("")}
          onConfirm={() =>
            screen.run("unpair", async () => {
              await bridge.call("mcp.unpair", { name: unpairName });
              setUnpairName("");
              await load();
            })
          }
        />
      ) : null}
    </>
  );
}

export function SettingsRecoveryContainer({ bridge, setupDone, refreshVaults, onTouchId }) {
  const screen = useScreenState();
  const [shown, setShown] = useState(false);
  const [recovered, setRecovered] = useState(null);
  const [trusted, setTrusted] = useState(null);
  // The files Trust changed files would trust, shown before Touch ID. Null
  // until the person asks.
  const [refused, setRefused] = useState(null);
  // Recover vaults: the methods to choose from and the ones it replaces. Null
  // until the person asks.
  const [choices, setChoices] = useState(null);
  const steps = useStepFlow(bridge);

  // recover runs the whole recovery with the chosen method. The words are typed
  // in a native window; nothing is written unless the new method works.
  const recover = async (method, paced) => {
    const res = await bridge.call("vault.recover", { method, paced });
    const n = pick(res, "vaults", "Vaults") || 0;
    const m = asArray(pick(choices.options, "methods", "Methods")).find((x) => pick(x, "kind", "Kind") === method);
    const name = (m && pick(m, "name", "Name")) || method;
    setRecovered("Recovered " + n + (n === 1 ? " vault. " : " vaults. ") + title(name) + " is now the only way to unlock. Add another on Unlock methods, so losing it never leaves you with only the recovery code.");
    await refreshVaults().catch(() => {});
  };

  return (
    <SettingsRecovery
      pending={screen.busy}
      shown={shown}
      setup={setupDone}
      recovered={recovered}
      trusted={trusted}
      refused={refused}
      onCancelTrust={() => setRefused(null)}
      error={screen.error}
      onDismissError={screen.dismiss}
      onRecover={() =>
        screen.run("recover", async () => {
          setRecovered(null);
          const options = await bridge.call("setup.methods", {});
          // Which methods it replaces is a help, not a condition.
          const unlock = await bridge.call("unlock.settings", {}).catch(() => null);
          const old = asArray(pick(unlock, "methods", "Methods")).map((m) => pick(m, "label", "Label") || title(pick(m, "name", "Name") || pick(m, "kind", "Kind")));
          setChoices({ options, old });
        })
      }
      recover={
        choices && {
          ...choices,
          flow: steps.flow,
          recoveredText: recovered,
          onChoose: (method) => {
            // A security key is several steps: show them.
            if (method === "fido2") {
              screen.dismiss();
              steps.open("fido2");
              return;
            }
            screen.run("recover", async () => {
              await recover(method, false);
              setChoices(null);
            });
          },
          onCancel: async () => {
            if (screen.busy === "recover") await steps.cancel();
            setChoices(null);
          },
          onFlowStart: () => steps.start(() => recover("fido2", true)),
          onFlowGo: (step) => steps.go(step),
          onFlowCancel: () => steps.cancel(),
          onFlowBack: async () => {
            if (steps.flow && steps.flow.phase === "running") await steps.cancel();
            steps.close();
          },
          onFlowFinish: () => {
            steps.close();
            setChoices(null);
          },
        }
      }
      onNewCode={() =>
        screen.run(
          "code",
          async () => {
            await bridge.call("vault.newRecoveryCode", {});
            setShown(true);
          },
          { touchId: true, onTouchId }
        )
      }
      onTrust={() =>
        screen.run("refused", async () => {
          setTrusted(null);
          const res = await bridge.call("state.refused", {});
          const list = pick(res, "files", "Files");
          setRefused(Array.isArray(list) ? list : []);
        })
      }
      onConfirmTrust={() =>
        screen.run(
          "trust",
          async () => {
            const res = await bridge.call("state.trust", {});
            const n = pick(res, "files", "Files");
            setRefused(null);
            await refreshVaults();
            setTrusted(typeof n === "number" ? n : 0);
          },
          { touchId: true, onTouchId }
        )
      }
      onDestroyAll={() =>
        screen.run(
          "destroy",
          async () => {
            await bridge.call("vault.destroyAll", {});
            await refreshVaults();
            location.hash = href("DVaults");
            window.dispatchEvent(new HashChangeEvent("hashchange"));
          },
          { touchId: true, onTouchId }
        )
      }
    />
  );
}

export function SettingsAboutContainer() {
  return <SettingsAbout />;
}
