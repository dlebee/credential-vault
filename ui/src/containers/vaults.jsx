import { useState } from "preact/hooks";
import { href } from "../routes.js";
import { VaultsScreen } from "../screens.jsx";
import { vaultName, vaultState } from "../format.js";
import { handVaultError, useScreenState } from "./state.js";
import { plainError } from "../errors.js";

/** VaultsContainer runs the All vaults launcher. Unlocking a vault opens it. */
export function VaultsContainer({ vaults, uses, pluginsByVault, now, setupDone, onNew, bridge, refreshVaults, onTouchId }) {
  const screen = useScreenState();
  const [unlocking, setUnlocking] = useState("");

  // The order the person just chose, shown until the list has it.
  const [order, setOrder] = useState(null);
  const shown = order ? [...vaults].sort((a, b) => place(order, a) - place(order, b)) : vaults;

  const onOrder = (names) => {
    if (names.join() === shown.map(vaultName).join()) return undefined;
    setOrder(names);
    return screen
      .run(
        "order",
        async () => {
          await bridge.call("vault.order", { vaults: names });
          await refreshVaults();
        },
        // With a vault open the app can save it without asking.
        { touchId: !vaults.some((v) => vaultState(v) === "open"), onTouchId }
      )
      .finally(() => setOrder((now) => (now === names ? null : now)));
  };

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
            await bridge.call("vault.unlock", { vault: name });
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
      vaults={shown}
      uses={uses}
      onOrder={onOrder}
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

// place is where a vault is in order; one that is not there comes last.
function place(order, v) {
  const i = order.indexOf(vaultName(v));
  return i < 0 ? order.length : i;
}
