import { useEffect, useRef, useState } from "preact/hooks";
import { pick, vaultName, vaultState } from "../format.js";
import { keepOpenAdds } from "../errors.js";
import { BuddyCard } from "../screens.jsx";
import { useScreenState } from "./state.js";
import { shellPost } from "../shell.js";

function postWin(msg) {
  const post = shellPost();
  if (post) post(msg);
}

function openMainWindow() {
  postWin("openMain");
}

/** startDrag moves the frameless buddy panel while the header is held. */
function startDrag(e) {
  if (e.button !== 0 || (e.target && e.target.closest && e.target.closest("button"))) return;
  let x = e.screenX;
  let y = e.screenY;
  const el = e.currentTarget;
  if (el.setPointerCapture && e.pointerId != null) el.setPointerCapture(e.pointerId);
  const move = (ev) => {
    const dx = ev.screenX - x;
    const dy = ev.screenY - y;
    if (!dx && !dy) return;
    x = ev.screenX;
    y = ev.screenY;
    postWin("moveBuddy:" + dx + ":" + dy);
  };
  const up = () => {
    el.removeEventListener("pointermove", move);
    el.removeEventListener("pointerup", up);
    el.removeEventListener("pointercancel", up);
  };
  el.addEventListener("pointermove", move);
  el.addEventListener("pointerup", up);
  el.addEventListener("pointercancel", up);
}

/** fitPanel tells the app the card's size so the panel hugs it. */
function useFitPanel(ref) {
  useEffect(() => {
    const el = ref.current;
    if (!el || typeof ResizeObserver === "undefined") return undefined;
    let last = "";
    const report = () => {
      // With the bubble or the grid out, the app also needs the pill's width so
      // the pill stays where it is and they open toward the room.
      const pill = el.querySelector(".buddy.bud");
      const wide = !!pill && pill.classList.contains("wide");
      const width = wide ? (el.classList.contains("slim") ? 48 : 68) : pill ? pill.offsetWidth : 0;
      const msg = pill && (wide || el.querySelector(".bud-bubble"))
        ? "buddyBubble:" + Math.ceil(el.offsetWidth) + ":" + Math.ceil(el.offsetHeight) + ":" + Math.ceil(width)
        : "buddySize:" + Math.ceil(el.offsetWidth) + ":" + Math.ceil(el.offsetHeight);
      if (msg !== last) {
        last = msg;
        postWin(msg);
      }
    };
    const ro = new ResizeObserver(report);
    ro.observe(el);
    report();
    return () => ro.disconnect();
  }, []);
}

export function BuddyContainer({ vaults, listed, now, settings, reminder, onDismissReminder, approval, bridge, refreshVaults, onTouchId }) {
  const screen = useScreenState();
  const buddy = (settings && settings.buddy) || {};
  const shown = buddy.vaults === "open" ? vaults.filter((v) => vaultState(v) === "open") : vaults;
  const duration = keepOpenAdds(settings);
  const cardRef = useRef(null);
  // working is the vault a button press is acting on. Every row button is
  // disabled until it ends, so a double press cannot start a second unlock.
  const [working, setWorking] = useState("");
  // workingRef holds the press in flight: its vault, the state it is
  // waiting for, and a generation so a finished press cannot clear a newer.
  const workingRef = useRef(null);
  const gen = useRef(0);
  const release = (g) => {
    if (!workingRef.current || workingRef.current.gen !== g) return;
    const w = workingRef.current;
    workingRef.current = null;
    setWorking("");
    if (w.touch && onTouchId) onTouchId(false);
  };
  const once = (name, fn, want, touch) => async () => {
    if (workingRef.current) return;
    const g = ++gen.current;
    workingRef.current = { name, want, gen: g, touch };
    setWorking(name);
    if (touch && onTouchId) onTouchId(true);
    try {
      await fn();
    } finally {
      release(g);
    }
  };
  // The dial follows vault.changed: once the vault reaches the state the
  // press asked for, it shows it at once, without waiting for the call to
  // return (an unlock also starts the vault's plugins before it answers).
  useEffect(() => {
    const w = workingRef.current;
    if (!w || !w.want) return;
    const v = vaults.find((x) => vaultName(x) === w.name);
    if (v && vaultState(v) === w.want) release(w.gen);
  }, [vaults.map((v) => vaultName(v) + "=" + vaultState(v)).join(","), working]);
  useFitPanel(cardRef);
  // The app says which side of the pill has room for the bubble.
  const [side, setSide] = useState("right");
  useEffect(() => {
    if (!window.__cvBuddySide) {
      window.__cvBuddySide = (s) => window.dispatchEvent(new CustomEvent("cv-buddy-side", { detail: s }));
    }
    const on = (e) => setSide(e.detail === "left" ? "left" : "right");
    window.addEventListener("cv-buddy-side", on);
    return () => window.removeEventListener("cv-buddy-side", on);
  }, []);
  // A bubble waved off stays away until that vault's window changes
  // (kept open, or locked and opened again).
  const [hidden, setHidden] = useState({});
  const untilOf = (v) => String(pick(v, "openUntil", "OpenUntil") || "");
  const bubbleHidden = (v) => hidden[vaultName(v)] === untilOf(v);
  const onDismissBubble = (v) => {
    setHidden((h) => ({ ...h, [vaultName(v)]: untilOf(v) }));
    if (onDismissReminder) onDismissReminder();
  };

  // gh.changed: the app says which sign-in gh in Terminal now uses. The
  // note shows for a few seconds, or until waved off.
  const [note, setNote] = useState("");
  useEffect(() => {
    if (!bridge || !bridge.on) return undefined;
    let timer = null;
    const off = bridge.on("gh.changed", (d) => {
      const text = (d && d.text) || "";
      clearTimeout(timer);
      setNote(text);
      if (text) timer = setTimeout(() => setNote(""), 8000);
    });
    return () => {
      clearTimeout(timer);
      if (typeof off === "function") off();
    };
  }, [bridge]);

  const onLock = (name) =>
    once(name, () => screen.run("lock", async () => {
      await bridge.call("vault.lock", { vault: name });
      await refreshVaults();
    }), "locked")();
  // Lock all locks every open vault in one go (no Touch ID needed).
  const onLockAll = () =>
    once("*", () =>
      screen.run("lock", async () => {
        for (const v of shown) {
          if (vaultState(v) === "open") await bridge.call("vault.lock", { vault: vaultName(v) });
        }
        await refreshVaults();
      })
    )();
  const onUnlock = (name) =>
    once(name, () => screen.run(
      "unlock",
      async () => {
        await bridge.call("vault.unlock", { vault: name });
        await refreshVaults();
      }
    ), "open", true)();
  const onKeep = (name) =>
    once(name, () => screen.run(
      "keep",
      async () => {
        await bridge.call("vault.keepOpen", { vault: name });
        await refreshVaults();
        onDismissReminder();
      }
    ), "", true)();

  return (
    <BuddyCard
      vaults={shown}
      none={!listed ? "" : vaults.length ? "None open" : undefined}
      now={now}
      onLock={onLock}
      onLockAll={onLockAll}
      onUnlock={onUnlock}
      onKeep={onKeep}
      reminder={reminder}
      onDismissReminder={onDismissReminder}
      onOpen={openMainWindow}
      onDragStart={startDrag}
      cardRef={cardRef}
      working={working}
      keepOpenAdds={duration}
      side={side}
      slim={buddy.size === "slim"}
      bubbleHidden={bubbleHidden}
      onDismissBubble={onDismissBubble}
      note={note}
      onDismissNote={() => setNote("")}
      approval={approval}
    />
  );
}