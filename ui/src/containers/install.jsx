import { useEffect, useState } from "preact/hooks";
import { asArray, pick, pluginId, repoParts, vaultName, vaultState } from "../format.js";
import { href } from "../routes.js";
import { InstallScreen } from "../screens.jsx";
import { useScreenState } from "./state.js";
import { go, planPlugin } from "./util.js";

export function InstallContainer({ bridge, route, vaults, pluginsByVault, refreshVaults, onTouchId }) {
  const screen = useScreenState();
  const [catalog, setCatalog] = useState([]);
  const [plan, setPlan] = useState(null);
  // Optional tools ticked on the install page (none by default).
  const [optionalChosen, setOptionalChosen] = useState({});
  const [installVault, setInstallVault] = useState("");
  const [variables, setVariables] = useState({});
  const [customHost, setCustomHost] = useState("");
  // progress is the engine's latest install.progress: a download with
  // bytes, then "approve" (Touch ID), then "transfer" into the vault.
  const [progress, setProgress] = useState(null);

  useEffect(() => {
    return bridge.on("install.progress", (data) => {
      setProgress(data && data.phase !== "done" ? data : null);
    });
  }, []);

  useEffect(() => {
    let gone = false;
    screen.setLoading(true);
    bridge
      .call("plugin.catalog", {})
      .then((cat) => {
        if (gone) return;
        const list = asArray(pick(cat, "plugins", "Plugins"));
        setCatalog(list);
        const plugin = route.vault;
        const entry = list.find((p) => pluginId(p) === plugin);
        if (!entry) {
          screen.setError("No such plugin");
          return;
        }
        const parts = repoParts(pick(entry, "repository", "Repository"), pick(entry, "path", "Path"));
        // Started from a vault's page: that vault, no picking again.
        const given = route.extra && vaults.find((x) => vaultName(x) === route.extra);
        const locked = vaults.find((x) => vaultState(x) !== "open");
        const target = (given && vaultName(given)) || (locked && vaultName(locked)) || (vaults[0] && vaultName(vaults[0])) || "";
        if (!target) return;
        setInstallVault(target);
        return planPlugin(bridge, { vault: target, owner: parts.owner, repo: parts.repo, path: parts.path }).then((p) => {
          if (gone) return;
          setPlan(p);
          const vars = {};
          for (const vr of asArray(pick(p, "variables", "Variables"))) {
            vars[pick(vr, "name", "Name")] = asArray(pick(vr, "values", "Values"));
          }
          setVariables(vars);
        });
      })
      .catch((err) => {
        if (!gone) screen.fail(err);
      })
      .finally(() => {
        if (!gone) screen.setLoading(false);
      });
    return () => {
      gone = true;
    };
  }, [route.vault, route.extra, vaults.length]);
  const fixed = !!(route.extra && vaults.some((x) => vaultName(x) === route.extra));

  return (
    <InstallScreen
      progress={progress}
      plan={plan}
      vaults={vaults}
      pluginsByVault={pluginsByVault}
      selectedVault={installVault}
      fixedVault={fixed}
      setSelectedVault={(n) => {
        setInstallVault(n);
        const cat = catalog.find((p) => pluginId(p) === route.vault);
        if (!cat) return;
        const parts = repoParts(pick(cat, "repository", "Repository"), pick(cat, "path", "Path"));
        planPlugin(bridge, { vault: n, owner: parts.owner, repo: parts.repo, path: parts.path, variables })
          .then(setPlan)
          .catch((err) => screen.fail(err));
      }}
      variables={variables}
      setVariables={setVariables}
      customHost={customHost}
      setCustomHost={setCustomHost}
      pending={screen.busy === "install"}
      optionalChosen={optionalChosen}
      onToggleOptional={(name) => setOptionalChosen((c) => ({ ...c, [name]: !c[name] }))}
      error={screen.error}
      onDismissError={screen.dismiss}
      onCancel={() => {
        go(fixed ? href("DVault", route.extra) : href("DCatalog"));
      }}
      onAdd={() =>
        screen.run(
          "install",
          async () => {
            if (plan && variables) {
              const parts = repoParts(pick(plan, "repository", "Repository"), pick(plan, "path", "Path"));
              const fresh = await planPlugin(bridge, {
                vault: installVault,
                owner: parts.owner,
                repo: parts.repo,
                path: parts.path,
                variables,
              });
              // Optional tools ticked here are added with the plugin, under
              // the same one approval; the rest stay out, as before.
              const optional = Object.fromEntries(Object.entries(optionalChosen).filter(([, on]) => on));
              const args = { planId: pick(fresh, "planId", "PlanID"), variables };
              if (Object.keys(optional).length) args.optional = optional;
              await bridge.call("plugin.install", args);
              await refreshVaults();
              go(href("DVault", installVault, pick(plan, "id", "ID")));
            }
          },
          { touchId: true, onTouchId }
        )
      }
    />
  );
}
