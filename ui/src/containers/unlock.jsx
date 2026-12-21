import { useEffect, useState } from "preact/hooks";
import { UnlockScreen } from "../screens.jsx";
import { useScreenState } from "./state.js";
import { useStepFlow } from "../stepflow.jsx";
import { useAddKey } from "../addkey.jsx";

/**
 * UnlockContainer loads the global unlock settings for the Unlock screen and
 * makes the move from the earlier format. Adding a method, and stopping or
 * resuming its use, are one flow for every kind: the kind is only an argument,
 * the core picks the method.
 */
export function UnlockContainer({ bridge, vaults, now, onTouchId, onMoved }) {
  const screen = useScreenState();
  const [unlock, setUnlock] = useState(null);
  const steps = useStepFlow(bridge);
  const addKey = useAddKey(bridge);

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
      flow={steps.flow}
      onAdd={(kind) => (kind === "fido2" ? addKey.open() : steps.open(kind))}
      keyFlow={{
        flow: addKey.flow,
        onStart: () =>
          addKey.start(async () => {
            const u = await bridge.call("securitykey.add", { label: "", paced: true });
            setUnlock(u);
            if (onMoved) onMoved(u);
          }),
        onBack: async () => {
          if (addKey.flow && addKey.flow.phase === "running") await addKey.cancel();
          addKey.close();
        },
        onCancel: () => addKey.cancel(),
        onGo: (step) => addKey.go(step),
        onDone: () => addKey.close(),
      }}
      onFlowStart={() =>
        steps.start(async () => {
          const u = await bridge.call("unlock.add", { kind: steps.flow.kind, label: "Credential Vault", paced: true });
          setUnlock(u);
          if (onMoved) onMoved(u);
        })
      }
      onFlowBack={async () => {
        if (steps.flow && steps.flow.phase === "running") await steps.cancel();
        steps.close();
      }}
      onFlowCancel={() => steps.cancel()}
      onFlowGo={(step) => steps.go(step)}
      onFlowFinish={() => steps.close()}
            onStop={(id) =>
        screen.run("stop:" + id, async () => setUnlock(await bridge.call("unlock.stop", { id })), { touchId: true, onTouchId })
      }
      onUse={(id) =>
        screen.run("use:" + id, async () => setUnlock(await bridge.call("unlock.use", { id })), { touchId: true, onTouchId })
      }
      onRemove={(id) =>
        screen.run("remove:" + id, async () => setUnlock(await bridge.call("unlock.remove", { id })), { touchId: true, onTouchId })
      }
      onPreferred={(id) => screen.run("preferred:" + id, async () => setUnlock(await bridge.call("unlock.preferred", { id })), { touchId: false })}
      onRename={(id, name) => screen.run("rename:" + id, async () => setUnlock(await bridge.call("unlock.rename", { id, name })), { touchId: false })}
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
