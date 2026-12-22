import { useEffect, useRef, useState } from "preact/hooks";
import { Countdown, plainStepError } from "./stepflow.jsx";

// Adding a security key from Unlock methods. This is its own flow, apart from
// the setup wizard: it has its own steps, its own words and its own state, and
// shares only the small countdown and the plain error text with the other
// flows. The core reports each step as securitykey.step.

const STEPS = ["approve", "plug", "pin", "register", "seal"];

const WORDS = {
  approve: ["Confirm it's you with your current method", "Follow the prompt that opens.", "Adding a key changes who can open your vaults, so Credential Vault checks it's you first."],
  plug: ["Plug in the new security key", "It may already be plugged in. Use a key you have not added yet.", ""],
  pin: ["Enter the PIN of your new security key", "Type it in the window that opened.", ""],
  register: ["Confirm with the new key to register it", "Follow your key: touch it, or hold it near the Mac.", ""],
  seal: ["Confirm with the new key again to link it to your vaults", "Follow your key: touch it, or hold it near the Mac.", "Your key makes a secret that only it can produce; Credential Vault uses it to lock this key's share of your unlock."],
};

// The installation's first key: there is no other key to tell it from.
const FIRST_PLUG = ["Plug in your security key", "Waiting for your key. This goes on by itself once it is plugged in.", ""];

const FRESH = { approve: "wait", "approve-pin": "wait", plug: "wait", pin: "wait", register: "wait", seal: "wait" };

/** useAddKey keeps the state of one add-a-security-key flow. */
export function useAddKey(bridge) {
  const [flow, setFlow] = useState(null);
  const live = useRef(null);
  live.current = flow;
  useEffect(() => {
    if (!bridge || !bridge.on) return undefined;
    return bridge.on("securitykey.step", (d) => {
      setFlow((f) => {
        if (!f || f.phase !== "running") return f;
        if (d.step === "approve-pin") return { ...f, steps: { ...f.steps, "approve-pin": d.state } };
        const state = d.step === "plug" && d.state === "wait" ? "holding" : d.state;
        return { ...f, steps: { ...f.steps, [d.step]: state }, error: d.state === "failed" ? d.error || "" : f.error };
      });
    });
  }, [bridge]);
  return {
    flow,
    open: () => setFlow({ phase: "ready", steps: { ...FRESH }, error: "" }),
    close: () => setFlow(null),
    async start(run) {
      setFlow((f) => ({ ...f, phase: "running", steps: { ...FRESH }, error: "" }));
      try {
        await run();
        setFlow((f) => (f ? { ...f, phase: "done" } : f));
      } catch (err) {
        setFlow((f) => {
          if (!f) return f;
          const msg = (err && err.message) || "That didn't work.";
          if (f.phase !== "running") return { ...f, error: "" }; // a cancel is not an error to show
          let steps = f.steps;
          if (!Object.values(steps).includes("failed")) {
            const at = STEPS.find((k) => ["active", "pace", "holding"].includes(steps[k])) || STEPS.find((k) => steps[k] === "wait") || STEPS[STEPS.length - 1];
            steps = { ...steps, [at]: "failed" };
          }
          return { ...f, phase: "failed", steps, error: f.error || msg };
        });
      }
    },
    async go(step) {
      setFlow((f) => (f ? { ...f, steps: { ...f.steps, [step]: "active" } } : f));
      try {
        await bridge.call("securitykey.go", {});
      } catch {
        /* the flow reports its own failure */
      }
    },
    async cancel() {
      setFlow((f) => (f ? { ...f, phase: "ready", steps: { ...FRESH }, error: "" } : f));
      try {
        await bridge.call("securitykey.cancel", {});
      } catch {
        /* the flow ends on its own */
      }
    },
  };
}

/**
 * AddSecurityKey: confirm with the current method, plug in the new key, its
 * PIN, two confirmations, then Done. Nothing is stored until the last step.
 */
export function AddSecurityKey({ flow, approveLabel, first, alone, onStart, onBack, onCancel, onDone, onGo }) {
  const { phase, steps, error } = flow;
  const running = phase === "running";
  return (
    <section class="um-flow" aria-label="Add a security key" data-phase={phase}>
      <h2 class="um-h">{phase === "done" ? "Security key added" : "Add a security key"}</h2>
      {phase === "ready" ? <p class="mut small">Nothing is saved until the last step. You can go back or cancel at any point.</p> : null}
      <ol class="lg" aria-label="Steps to add a security key">
        {STEPS.map((id, i) => {
          let st = steps[id] || "wait";
          if (id === "pin" && st === "wait" && (steps.register === "done" || steps.seal === "active" || steps.seal === "done")) st = "done";
          let [label, hint, why] = id === "plug" && first ? FIRST_PLUG : WORDS[id];
          if (id === "approve" && approveLabel) label = approveLabel;
          const approvePin = id === "approve" ? steps["approve-pin"] : "";
          const notNeeded = id === "pin" && st === "done" && (steps.pin || "wait") === "wait";
          const cls = st === "pace" || st === "holding" ? "active" : st;
          return (
            <li key={id} class={"lg-row um-step " + cls} aria-current={st === "active" || st === "pace" || st === "holding" ? "step" : undefined}>
              <span class="lg-n" aria-hidden="true">{i + 1}</span>
              <span class="lg-body">
                <span class="lg-label">{label}</span>
                {st === "pace" && onGo ? <Countdown step={id} onGo={onGo} /> : null}
                {why ? <span class="lg-sub">{why}</span> : null}
                {approvePin === "done" ? <span class="lg-sub">PIN accepted ✓</span> : null}
                {approvePin === "active" ? <span class="lg-sub" role="status">Enter the PIN of your current security key in the window that opened.</span> : null}
                {notNeeded ? <span class="lg-sub">Not needed</span> : null}
                {st === "holding" || st === "active" ? <span class="lg-sub" role="status">{hint}</span> : null}
                {st === "failed" ? <span class="lg-sub lg-err">{plainStepError(error)}</span> : null}
              </span>
              <span class="lg-end">
                {st === "done" ? <span class="lg-check" aria-label="Done">✓</span> : null}
                {st === "holding" && onGo ? (
                  <button type="button" class="btn s" onClick={() => onGo(id)}>
                    Continue
                  </button>
                ) : null}
                {st === "failed" ? (
                  <button type="button" class="btn s" onClick={onStart}>
                    Try again
                  </button>
                ) : null}
              </span>
            </li>
          );
        })}
      </ol>
      {phase === "done" ? <p class="small" role="status">The security key is added. {alone ? "With only one key, losing it means using another method." : ""}</p> : null}
      <div class="um-flow-actions">
        {phase === "done" ? (
          <button type="button" class="btn p s" onClick={onDone}>
            Done
          </button>
        ) : (
          <>
            <button type="button" class="btn q s" onClick={onBack}>
              Back
            </button>
            <button type="button" class="btn q s" onClick={onCancel} disabled={!running}>
              Cancel
            </button>
            {phase === "ready" ? (
              <button type="button" class="btn p s" onClick={onStart}>
                Start
              </button>
            ) : null}
          </>
        )}
      </div>
    </section>
  );
}
