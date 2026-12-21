import { useEffect, useState } from "preact/hooks";
import { UnlockScreen } from "../screens.jsx";
import { useScreenState } from "./state.js";

/**
 * UnlockContainer loads the global unlock settings for the Unlock screen and
 * makes the move from the earlier format. Adding a method, and stopping or
 * resuming its use, are one flow for every kind: the kind is only an argument,
 * the core picks the method.
 */
export function UnlockContainer({ bridge, vaults, now, onTouchId, onMoved }) {
  const screen = useScreenState();
  const [unlock, setUnlock] = useState(null);

  useEffect(() => {
    let live = true;
    screen.setLoading(true);
    bridge
      .call("unlock.settings", {})
      .then((res) => live && setUnlock(res))
      .catch((err) => live && screen.fail(err))
      .finally(() => live && screen.setLoading(false));
    return () => {
      live = false;
    };
  }, [bridge]);

  return (
    <UnlockScreen
      unlock={unlock}
      vaults={vaults}
      now={now}
      loading={screen.loading}
      pending={screen.busy}
      error={screen.error}
      onDismissError={screen.dismiss}
      onAdd={(kind) =>
        screen.run(
          "add:" + kind,
          async () => {
            const u = await bridge.call("unlock.add", { kind, label: "Credential Vault" });
            setUnlock(u);
            if (onMoved) onMoved(u);
          },
          { touchId: true, onTouchId }
        )
      }
      onStop={(id) =>
        screen.run("stop:" + id, async () => setUnlock(await bridge.call("unlock.stop", { id })), { touchId: true, onTouchId })
      }
      onUse={(id) =>
        screen.run("use:" + id, async () => setUnlock(await bridge.call("unlock.use", { id })), { touchId: true, onTouchId })
      }
      onPrimary={(id) =>
        screen.run("primary:" + id, async () => setUnlock(await bridge.call("unlock.primary", { id })), { touchId: true, onTouchId })
      }
      onMove={() =>
        screen.run(
          "move",
          async () => {
            const u = await bridge.call("unlock.adopt", {});
            setUnlock(u);
            if (onMoved) onMoved(u);
          },
          { touchId: true, onTouchId }
        )
      }
    />
  );
}
