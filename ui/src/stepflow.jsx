import { useEffect, useRef, useState } from "preact/hooks";

// Before each touch the screen says why it is coming and counts down, so the
// prompts never arrive back to back.
const PACE_SECONDS = 5;
const PACE_TEXT = {
  register: "Touch your key to register it with Credential Vault.",
  seal: "Touch again to seal your unlock with this key.",
};

function Countdown({ step, onGo }) {
  const [n, setN] = useState(PACE_SECONDS);
  const fired = useRef(false);
  useEffect(() => {
    if (n <= 0) {
      if (!fired.current) {
        fired.current = true;
        onGo(step);
      }
      return undefined;
    }
    const t = setTimeout(() => setN((x) => x - 1), 1000);
    return () => clearTimeout(t);
  }, [n]);
  const now = () => {
    if (!fired.current) {
      fired.current = true;
      onGo(step);
    }
  };
  return (
    <span class="um-pace" role="status">
      <span class="small">{PACE_TEXT[step] || "Touch your key."}</span>
      <span class="small">Asking your key in {Math.max(n, 0)}…</span>
      <button type="button" class="btn q s" onClick={now}>
        Start now
      </button>
    </span>
  );
}

// The steps of adding an unlock method, listed up front. The core reports
// each one (unlock.step); the screen only shows where things are. Labels are
// per kind; a kind without its own uses the generic ones.
const WORDS = {
  fido2: {
    approve: ["Approve with your current method", "Confirm it's you with the way you unlock now."],
    pin: ["Enter the key's PIN (if it has one)", "Type it in the window that opened. It is asked once for this whole step list."],
    register: ["Touch your key to register it", "The key blinks: touch it."],
    seal: ["Touch your key again to finish", "This ties your unlock to the key."],
  },
  generic: {
    approve: ["Approve with your current method", "Confirm it's you with the way you unlock now."],
    register: ["Set it up", "Follow the prompt that opens."],
    seal: ["Confirm it", "One more approval to finish."],
  },
};

export function stepWords(kind) {
  return WORDS[kind] || WORDS.generic;
}

const MARK = { wait: "", active: "…", done: "✓", failed: "!" };

/**
 * StepFlow replaces the method list while one method is being added. It shows
 * every step up front, which one is in progress and what to do now, and always
 * offers Back (pick another method) and Cancel. Nothing is stored until the
 * last step succeeds, so leaving at any point changes nothing.
 */
export function StepFlow({ name, kind, steps, phase, pinAsked, error, heading, intro, offer, onStart, onBack, onCancel, onFinish, onAnother, onGo, note, withApprove = true }) {
  const words = stepWords(kind);
  const base = kind === "fido2" ? ["pin", "register", "seal"] : ["register", "seal"];
  const ids = withApprove ? ["approve", ...base] : base;
  const running = phase === "running";
  return (
    <section class="um-flow" aria-label={heading} data-phase={phase}>
      <h2 class="um-h">{heading}</h2>
      {intro ? <p class="mut small">{intro}</p> : null}
      <ol class="um-steps" aria-label={"Steps to add " + name}>
        {ids.map((id, i) => {
          let st = steps[id] || "wait";
          // The PIN is asked at most once, and only by a key that has one.
          if (id === "pin" && st === "wait" && (steps.register === "done" || steps.seal === "active" || steps.seal === "done")) st = "done";
          const [label, hint] = words[id];
          return (
            <li key={id} class={"um-step " + (st === "pace" ? "active pace" : st)} aria-current={st === "active" || st === "pace" ? "step" : undefined}>
              <span class="um-step-mark" aria-hidden="true">{MARK[st] || i + 1}</span>
              <span class="um-step-body">
                <span class="body-strong">{label}</span>
                {st === "pace" && onGo ? <Countdown step={id} onGo={onGo} /> : null}
                {st === "active" ? (
                  <span class="small" role="status">
                    {hint}
                  </span>
                ) : null}
                {st === "failed" && error ? <span class="small um-step-err">{error}</span> : null}
              </span>
            </li>
          );
        })}
      </ol>
      {phase === "done" ? (
        <>
          <p class="small" role="status">{name} is added. {note || ""}</p>
          {offer ? (
            <p class="small">{offer}</p>
          ) : null}
        </>
      ) : null}
      <div class="um-flow-actions">
        {phase === "done" ? (
          <>
            {onAnother ? (
              <button type="button" class="btn p s" onClick={onAnother}>
                {offer ? "Add a backup key" : "Add another"}
              </button>
            ) : null}
            <button type="button" class={onAnother ? "btn q s" : "btn p s"} onClick={onFinish}>
              {onAnother ? "Not now" : "Finish"}
            </button>
          </>
        ) : (
          <>
            <button type="button" class="btn q s" onClick={onBack}>
              Back
            </button>
            <button type="button" class="btn q s" onClick={onCancel} disabled={!running}>
              Cancel
            </button>
            {!running ? (
              <button type="button" class="btn p s" onClick={onStart}>
                {phase === "failed" ? "Retry" : "Start"}
              </button>
            ) : null}
          </>
        )}
      </div>
    </section>
  );
}

const FRESH = { approve: "wait", pin: "wait", register: "wait", seal: "wait" };

/**
 * useStepFlow keeps the state of one add flow and follows the core's step
 * events. run() does the actual call; cancel ends it in the core too.
 */
export function useStepFlow(bridge) {
  const [flow, setFlow] = useState(null);
  const live = useRef(null);
  live.current = flow;
  useEffect(() => {
    if (!bridge || !bridge.on) return undefined;
    return bridge.on("unlock.step", (d) => {
      setFlow((f) => {
        if (!f || f.phase !== "running") return f;
        return { ...f, steps: { ...f.steps, [d.step]: d.state }, error: d.state === "failed" ? d.error || "" : f.error };
      });
    });
  }, [bridge]);
  return {
    flow,
    open: (kind, extra = {}) => setFlow({ kind, phase: "ready", steps: { ...FRESH }, pinAsked: false, error: "", ...extra }),
    close: () => setFlow(null),
    async start(run) {
      setFlow((f) => ({ ...f, phase: "running", steps: { ...FRESH }, pinAsked: false, error: "" }));
      try {
        await run();
        setFlow((f) => (f ? { ...f, phase: "done", pinAsked: false } : f));
      } catch (err) {
        setFlow((f) => {
          if (!f) return f;
          const msg = (err && err.message) || "That didn't work.";
          // A cancel from the screen is not an error to show.
          const cancelled = f.phase !== "running";
          return { ...f, phase: cancelled ? f.phase : "failed", pinAsked: false, error: cancelled ? "" : f.error || msg, message: msg };
        });
      }
    },
    async go(step) {
      // The countdown ended (or Start now): the key is asked from here.
      setFlow((f) => (f ? { ...f, steps: { ...f.steps, [step]: "active" } } : f));
      try {
        await bridge.call("unlock.go", {});
      } catch {
        /* the flow reports its own failure */
      }
    },
    async cancel() {
      // Mark it not running first, so the failure that comes back is read as a cancel.
      setFlow((f) => (f ? { ...f, phase: "ready", steps: { ...FRESH }, pinAsked: false, error: "" } : f));
      try {
        await bridge.call("unlock.cancel", {});
      } catch {
        /* the flow ends on its own */
      }
    },
  };
}
