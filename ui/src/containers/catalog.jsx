import { useEffect, useState } from "preact/hooks";
import { asArray, pick } from "../format.js";
import { CatalogScreen } from "../screens.jsx";
import { useScreenState } from "./state.js";

export function CatalogContainer({ bridge, pluginsByVault, settings, setSettings, onTouchId, forVault, forVaultLabel }) {
  const screen = useScreenState();
  const [plugins, setPlugins] = useState([]);

  useEffect(() => {
    let gone = false;
    screen.setLoading(true);
    bridge
      .call("plugin.catalog", {})
      .then((cat) => {
        if (!gone) setPlugins(asArray(pick(cat, "plugins", "Plugins")));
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
  }, []);

  return (
    <CatalogScreen
      plugins={plugins}
      installed={pluginsByVault}
      forVault={forVault}
      forVaultLabel={forVaultLabel}
      settings={settings}
      loading={screen.loading}
      error={screen.error}
      onDismissError={screen.dismiss}
      onCatalogSettings={(catalogSettings) =>
        screen.run(
          "catalog",
          async () => {
            const next = await bridge.call("settings.catalog", catalogSettings);
            setSettings((s) => ({ ...s, catalog: next }));
          },
          { touchId: !!catalogSettings.developerFolder && !(settings && settings.catalog && settings.catalog.developerFolder), onTouchId }
        )
      }
    />
  );
}
