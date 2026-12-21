import { useState } from "preact/hooks";
import { href } from "../routes.js";
import { VaultsScreen } from "../screens.jsx";
import { handVaultError, useScreenState } from "./state.js";
import { plainError } from "../errors.js";

/** VaultsContainer runs the All vaults launcher. Unlocking a vault opens it. */
export function VaultsContainer({ vaults, pluginsByVault, now, setupDone, onNew, bridge, refreshVaults, onTouchId }) {
  const screen = useScreenState();
  const [unlocking, setUnlocking] = useState("");

  const onLock = (name) =>
    screen.run("lock", async () => {
      await bridge.call("vault.lock", { vault: name });
      await refreshVaults();
    });

  // Go to the vault as soon as Touch ID approves (the engine reports the
  // vault open before its VM has finished starting); the vault page shows
  // the rest of the start. A failed or cancelled unlock stays here, and one that fails after
  // that is handed to the vault page.
  const onUnlock = (name) => {
    setUnlocking(name);
    let gone = false;
    const go = () => {
      if (gone) return;
      gone = true;
      location.hash = href("DVault", name);
    };
    const off = bridge.on("vault.changed", (data) => {
      if (data && data.vault === name && data.state === "open") go();
    });
    return screen
      .run(
        "unlock",
        async () => {
          try {
            await bridge.call("vault.unlock", { vault: name, reason: "unlock " + name });
          } catch (err) {
            // Already on the vault page: this screen is gone, so hand the
            // error over instead of losing it.
            if (gone) handVaultError(name, plainError((err && err.message) || err || "failed"));
            throw err;
          }
          go();
          await refreshVaults();
        },
        { touchId: true, onTouchId }
      )
      .finally(() => {
        off();
        setUnlocking("");
      });
  };

  return (
    <VaultsScreen
      vaults={vaults}
      pluginsByVault={pluginsByVault}
      loading={false}
      error={screen.error}
      onDismissError={screen.dismiss}
      onNew={setupDone ? onNew : null}
      onLock={onLock}
      onUnlock={onUnlock}
      unlocking={unlocking}
      now={now}
    />
  );
}
