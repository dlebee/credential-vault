import { useEffect, useState } from "preact/hooks";
import { UnlockScreen } from "../screens.jsx";
import { useScreenState } from "./state.js";

/**
 * UnlockContainer loads the global unlock settings for the Unlock screen and
 * makes the move from the earlier format. It only reads and moves: adding or
 * changing unlock methods comes with the method PRs.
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
