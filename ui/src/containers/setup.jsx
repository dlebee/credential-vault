import { useEffect, useState } from "preact/hooks";
import { pick } from "../format.js";
import { SetupScreen } from "../screens.jsx";
import { useScreenState } from "./state.js";
import { useStepFlow } from "../stepflow.jsx";

/**
 * SetupContainer runs first-run setup in two steps: the recovery code
 * (shown and checked in native sheets), then the main unlock method. Nothing
 * is saved until the method is set up, so the method choice can be retried.
 */
export function SetupContainer({ bridge, step, setStep, pending, setPending, pendingRef, onOpenVaults, onTouchId, refreshVaults, onHold }) {
  const screen = useScreenState();
  const [options, setOptions] = useState(null);
  const steps = useStepFlow(bridge);
  // Security keys added during this setup: the first, then one backup at most.
  const [keys, setKeys] = useState(0);

  // Stay on this screen from the recovery code on: a window regaining focus
  // (after a native prompt closes) refreshes the vault list, which must never
  // send a cancelled or failed step back to the start (and a new code).
  useEffect(() => {
    if (onHold) onHold(!!steps.flow || step >= 1);
  }, [steps.flow, step]);

  const loadOptions = async () => {
    try {
      const o = await bridge.call("setup.methods", {});
      setOptions(o);
      return o;
    } catch (err) {
      setOptions(null);
      return null;
    }
  };

  useEffect(() => {
    loadOptions().then((o) => {
      // A code checked before the window reloaded still waits for a method.
      if (o && pick(o, "pending", "Pending") && step === 0) setStep(2);
    });
  }, []);

  const busy = async (fn) => {
    screen.setError("");
    pendingRef.current = true;
    setPending(true);
    try {
      await fn();
    } finally {
      pendingRef.current = false;
      setPending(false);
    }
  };

  return (
    <SetupScreen
      step={step}
      pending={pending}
      options={options}
      error={screen.error}
      onDismissError={screen.dismiss}
      onStart={() =>
        busy(async () => {
          setStep(1);
          try {
            setOptions(await bridge.call("setup.recovery", {}));
            setStep(2);
          } catch (err) {
            setStep(0);
            screen.fail(err);
            loadOptions();
          }
        })
      }
      flow={steps.flow}
      flowKeys={keys}
      onFlowStart={() =>
        steps.start(async () => {
          // The first key finishes setup; the one backup offered here is an
          // ordinary add (it meets the rule, which is the first key).
          if (steps.flow.backup) await bridge.call("unlock.add", { kind: "fido2", label: "", paced: true });
          else await bridge.call("setup.finish", { method: steps.flow.kind, paced: true });
          setKeys((n) => n + 1);
        })
      }
      onFlowAnother={() => steps.open("fido2", { backup: true })}
      onFlowBack={async () => {
        if (steps.flow && steps.flow.phase === "running") await steps.cancel();
        steps.close();
      }}
      onFlowCancel={() => steps.cancel()}
      onFlowGo={(step) => steps.go(step)}
      onFlowFinish={() => {
        steps.close();
        setStep(3);
      }}
      onChoose={(method) => {
        // A security key is several steps: show them, and let the person go
        // back to the list or cancel at any point.
        if (method === "fido2") {
          steps.open("fido2");
          return;
        }
        return busy(async () => {
          try {
            await bridge.call("setup.finish", { method });
            setStep(3);
          } catch (err) {
            screen.fail(err);
            const o = await loadOptions();
            // The code expired or was never made: back to the start.
            if (o && !pick(o, "pending", "Pending")) setStep(0);
            // If setup finished anyway, the vault list says so.
            refreshVaults().catch(() => {});
          }
        });
      }}
      onSkip={() =>
        busy(async () => {
          // Test builds only: the recovery code is made and sealed as usual,
          // just not shown or checked.
          setStep(1);
          try {
            setOptions(await bridge.call("setup.skipRecovery", {}));
            setStep(2);
          } catch (err) {
            setStep(0);
            screen.fail(err);
            loadOptions();
          }
        })
      }
      onCheckAgain={loadOptions}
      onOpenVaults={onOpenVaults}
      onRecover={() =>
        screen.run(
          "recover",
          async () => {
            await bridge.call("vault.recover", {});
            await refreshVaults();
          },
          { touchId: false, onTouchId }
        )
      }
    />
  );
}
