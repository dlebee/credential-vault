import { SetupScreen } from "../screens.jsx";
import { useScreenState } from "./state.js";

export function SetupContainer({ bridge, step, setStep, pending, setPending, pendingRef, onOpenVaults, onTouchId, refreshVaults }) {
  const screen = useScreenState();

  return (
    <SetupScreen
      step={step}
      pending={pending}
      error={screen.error}
      onDismissError={screen.dismiss}
      onStart={async () => {
        screen.setError("");
        pendingRef.current = true;
        setPending(true);
        setStep(1);
        try {
          await bridge.call("setup.start", {});
          setStep(3);
        } catch (err) {
          setStep(0);
          screen.fail(err);
          // If setup finished anyway, the vault list says so and the app
          // leaves the wizard instead of offering it again.
          refreshVaults().catch(() => {});
        } finally {
          pendingRef.current = false;
          setPending(false);
        }
      }}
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
