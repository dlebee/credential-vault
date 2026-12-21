import { useEffect, useRef, useState } from "preact/hooks";

// Before each confirmation the screen says why it is coming and counts down, so the
// prompts never arrive back to back.
const PACE_SECONDS = 3;
const PACE_TEXT = {
  approve: "Confirm with your current security key.",
  register: "Confirm with your security key to register it with Credential Vault.",
  seal: "Confirm with your security key again to link it to your vault.",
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
  return (
    <span class="lg-pace" role="status">
      <span>{PACE_TEXT[step] || "Confirm with your security key."}</span>
      <span class="lg-count">About to ask your security key in {Math.max(n, 0)}…</span>
    </span>
  );
}

// A plain reason for a failed step: what the person did or what the key did,
// never a raw error.
export function plainStepError(text) {
  const t = String(text || "");
  if (/declined/i.test(t)) return "You declined on your security key.";
  if (/already added/i.test(t)) return "That key is already added. Plug in a different one.";
  if (/cancel/i.test(t)) return "You cancelled it.";
  if (/pin/i.test(t) && /(wrong|invalid|incorrect|blocked)/i.test(t)) return "The key didn't accept that PIN.";
  if (/not approved|timeout|no key|not found|didn't respond|not touched/i.test(t)) return "Your security key didn't respond. Check it is plugged in and confirm with it when asked.";
  return "That didn't work.";
}

// The steps of adding an unlock method, listed up front. The core reports
// each one (unlock.step); the screen only shows where things are. Labels are
// per kind; a kind without its own uses the generic ones.
const WORDS = {
  fido2: {
    approve: ["Confirm it's you with your current method", "Follow the prompt that opens.", "Adding a key changes who can open your vaults, so Credential Vault checks it's you first."],
    swap: ["Plug in the new security key", "It may already be plugged in. Use a different key from the ones you added."],
    pin: ["Enter your key's PIN", "Type it in the window that opened."],
    register: ["Confirm with your security key to register it with Credential Vault", "Follow your key: touch it, or hold it near the Mac."],
    seal: ["Confirm with your security key again to link it to your vault", "Follow your key: touch it, or hold it near the Mac.", "Your key makes a secret that only it can produce; Credential Vault uses it to lock this key's share of your unlock."],
  },
  generic: {
    approve: ["Confirm it's you with your current method", "Follow the prompt that opens.", "Adding a method changes who can open your vaults, so Credential Vault checks it's you first."],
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
export function StepFlow({ name, kind, steps, phase, error, heading, intro, offer, onStart, onBack, onCancel, onFinish, onAnother, onGo, note, withApprove = true, backup = false, wizard = false, finishLabel = "Finish", approveLabel = "" }) {
  const words = stepWords(kind);
  const base = kind === "fido2" ? ["pin", "register", "seal"] : ["register", "seal"];
  // A backup key: after the current key approves, swap it for the backup.
  const ids = [...(withApprove ? ["approve"] : []), ...(kind === "fido2" && backup ? ["swap"] : []), ...base];
  const running = phase === "running";
  return (
    <section class="um-flow" aria-label={heading} data-phase={phase}>
      <h2 class="um-h">{heading}</h2>
      {intro ? <p class="mut small">{intro}</p> : null}
      <ol class="lg" aria-label={"Steps to add " + name}>
        {ids.map((id, i) => {
          let st = steps[id] || "wait";
          // The PIN is asked at most once, and only by a key that has one.
          if (id === "pin" && st === "wait" && (steps.register === "done" || steps.seal === "active" || steps.seal === "done")) st = "done";
          let [label, hint, why] = words[id];
          if (id === "approve" && approveLabel) label = approveLabel;
          // The approving key's PIN, then its confirmation.
          const approvePin = id === "approve" ? steps["approve-pin"] : "";
          // The setup wizard's second key is a backup; later additions are just a new key.
          if (id === "pin" && backup) label = wizard ? "Enter the PIN of your new backup key" : "Enter the PIN of your new security key";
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
                {st === "holding" ? <span class="lg-sub" role="status">{hint}</span> : null}
                {st === "active" ? <span class="lg-sub" role="status">{hint}</span> : null}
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
              {onAnother ? "Not now" : finishLabel}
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

const FRESH = { approve: "wait", "approve-pin": "wait", swap: "wait", pin: "wait", register: "wait", seal: "wait" };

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
        if (d.step === "approve-pin") return { ...f, steps: { ...f.steps, "approve-pin": d.state } }; // shown inside the approve row
        // The swap step holds until the other key is plugged in or Continue.
        const state = d.step === "swap" && d.state === "wait" ? "holding" : d.state;
        return { ...f, steps: { ...f.steps, [d.step]: state }, error: d.state === "failed" ? d.error || "" : f.error };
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
          if (cancelled) return { ...f, pinAsked: false, error: "", message: msg };
          // Always say which step failed: the one in progress, else the first not done.
          let steps = f.steps;
          if (!Object.values(steps).includes("failed")) {
            const order = ["approve", "swap", "pin", "register", "seal"].filter((k) => k !== "swap" || f.backup).filter((k) => (k !== "pin" || f.kind === "fido2") && (k !== "approve" || !f.noApprove));
            const at = order.find((k) => steps[k] === "active" || steps[k] === "pace" || steps[k] === "holding") || order.find((k) => steps[k] === "wait") || order[order.length - 1];
            if (at) steps = { ...steps, [at]: "failed" };
          }
          return { ...f, phase: "failed", steps, pinAsked: false, error: f.error || msg, message: msg };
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

/** approveWords: "Confirm it's you with Touch ID" / "...with your Mac password" /
 * "...with your current security key", from the name of the method that answers. */
export function approveTitle(name) {
  const n = String(name || "").toLowerCase();
  if (!n) return "Confirm it's you with your current method";
  if (n.includes("security key")) return "Confirm it's you with your current security key";
  if (n.includes("password")) return "Confirm it's you with your Mac password";
  return "Confirm it's you with " + name;
}
