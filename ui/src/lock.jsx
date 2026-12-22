import { useEffect, useId, useLayoutEffect, useRef, useState } from "preact/hooks";
import { pick, ringFraction, vaultName, vaultState } from "./format.js";

// The logo, in a 64 by 64 box: the loop, and the round body with C and V
// cut out of it.
const LOOP = "M19 21.92V16a13 13 0 0 1 26 0V21.92A23.5 23.5 0 0 0 39 19.07V16a7 7 0 0 0 -14 0V19.07A23.5 23.5 0 0 0 19 21.92Z";
const BODY =
  "M52.12 35.5H43.96A3.5 3.5 0 0 0 37.455 33.27L32 42.9L26.545 33.27A3.5 3.5 0 0 0 20.455 36.73L28.955 51.73A3.5 3.5 0 0 0 35.045 51.73L38.29 46H52.51A21 21 0 1 1 52.12 35.5Z";
// The water's surface: a wave every 16 units, wide enough to slide by one.
const WAVE = (a) => "M-32 0" + ("q4 " + -a + " 8 0t8 0").repeat(9) + "V70H-32Z";
const EMPTY_Y = 64.5; // below the body
const FULL_Y = 18; // above the body, waves included
const STEP = 0.5; // half a unit: under half a pixel in every lock but the largest

/** lockTone is the lock's color: grey locked, then green, yellow, orange and
 * red as the share of its window that is left runs down. */
export function lockTone(vault, now) {
  if (!vault || vaultState(vault) !== "open") return "locked";
  const left = ringFraction(vault, now);
  if (left > 0.6) return "ok";
  if (left > 0.4) return "mid";
  return left > 0.2 ? "low" : "soon";
}

const TONE_COLOR = { locked: "var(--ink-muted)", ok: "var(--accent)", mid: "var(--mid)", low: "var(--low)", soon: "var(--danger)" };

/** toneColor is the color of the words beside a lock, the same as the lock. */
export function toneColor(vault, now) {
  return TONE_COLOR[lockTone(vault, now)];
}

// What each lock last showed, so every copy of it plays the same moment
// even when a page is drawn anew by the unlock itself.
const shown = new Map();
const MOMENT_MS = 900;

/** useMoment names the change to play: "opening", "closing" or "refused".
 * It only follows open and waiting, which come from the app; nothing waits
 * for it. */
function useMoment(id, open, waiting, calm) {
  const [moment, setMoment] = useState("");
  const was = useRef({ open, waiting: false, asked: false });
  useLayoutEffect(() => {
    const s = shown.get(id);
    const at = Date.now();
    if (!s) shown.set(id, { open, at: 0 });
    else if (s.open !== open) shown.set(id, { open, at });
    if (at - shown.get(id).at >= MOMENT_MS) return undefined;
    setMoment(open ? "opening" : "closing");
    const t = setTimeout(() => setMoment(""), MOMENT_MS);
    return () => clearTimeout(t);
  }, [id, open]);
  useEffect(() => {
    const w = was.current;
    const ended = !calm && w.asked && !waiting && !open;
    was.current = { open, waiting, asked: waiting && !open && (w.asked || !w.open) };
    if (!ended) return undefined;
    // A vault that opens a moment after the question ends was not refused:
    // opening runs this effect again, which clears the timer.
    const t = setTimeout(() => setMoment("refused"), 250);
    const end = setTimeout(() => setMoment(""), 250 + MOMENT_MS);
    return () => {
      clearTimeout(t);
      clearTimeout(end);
    };
  }, [open, waiting]);
  return moment;
}

/**
 * Lock draws the logo as a lock. Open, it holds water up to level (0 to 1).
 * waiting sends rings out while the person is asked; busy runs a light round
 * the edge; intro cuts the letters out of a solid disc, once. calm is for a
 * lock whose question may be about something else, so its end is no refusal.
 * solid is the plain logo, for a lock that stands for no vault.
 */
export function Lock({ id = "", open = false, level = 0, tone = "locked", size = 24, waiting = false, busy = false, intro = false, calm = false, solid = false }) {
  const key = useId();
  const moment = useMoment(id, open, waiting, calm);
  // The clip in styles.css (.lk-tank) is BODY. The drawings (.lk-art) reach 24
  // units past the lock on every side: the app's web view cuts off what moves
  // outside its own svg.
  const cls = ["lk", tone, open ? "open" : "shut", moment, waiting ? "waiting" : "", busy ? "busy" : "", solid ? "solid" : ""].filter(Boolean).join(" ");
  const y = EMPTY_Y - Math.round((Math.max(0, Math.min(1, level)) * (EMPTY_Y - FULL_Y)) / STEP) * STEP;
  const wave = WAVE(size < 40 ? 4.5 : 3.4);
  return (
    <span class={cls} style={{ width: size + "px", height: size + "px" }} aria-hidden="true">
      <span class="lk-all" style={{ transform: "scale(" + size / 64 + ")" }}>
        <span class="lk-move">
          <svg class="lk-art" width="112" height="112" viewBox="0 0 112 112">
            <g transform="translate(24 24)">
              {waiting ? (
                <>
                  <circle class="lk-ring" cx="32" cy="41.5" r="21" />
                  <circle class="lk-ring two" cx="32" cy="41.5" r="21" />
                </>
              ) : null}
              <path class="lk-loop" d={LOOP} />
              <path class="lk-body" d={BODY} />
            </g>
          </svg>
          {open ? (
            <span class="lk-tank">
              <span class="lk-water" style={{ transform: "translateY(" + y + "px)" }}>
                <Wave d={wave} back />
                <Wave d={wave} />
              </span>
            </span>
          ) : null}
          {busy || intro ? (
            <svg class="lk-art" width="112" height="112" viewBox="0 0 112 112">
              <g transform="translate(24 24)">
                {busy ? <circle class="lk-orbit" cx="32" cy="41.5" r="21" pathLength="100" /> : null}
                {intro ? (
                  <>
                    <mask id={key} maskUnits="userSpaceOnUse" x="0" y="0" width="64" height="64">
                      <rect width="64" height="64" fill="#fff" />
                      <path class="lk-cut-v" d="M23.5 35L32 50L40.5 35" pathLength="1" />
                      <path class="lk-cut-c" d="M40 40.75H56" pathLength="1" />
                    </mask>
                    <g class="lk-cut" mask={"url(#" + key + ")"}>
                      <circle cx="32" cy="41.5" r="21" />
                    </g>
                  </>
                ) : null}
              </g>
            </svg>
          ) : null}
        </span>
      </span>
    </span>
  );
}

/** Wave is one sheet of water. It is an element of its own so that it slides
 * as a layer, without the page being drawn again. */
function Wave({ d, back }) {
  return (
    <svg class={"lk-wave" + (back ? " back" : "")} width="112" height="76" viewBox="-32 -6 112 76">
      <path d={d} />
    </svg>
  );
}

/** VaultLock is one vault's lock: closed and empty while locked, open and
 * filled to the time left while open. */
export function VaultLock({ vault, now, ...rest }) {
  const open = vaultState(vault) === "open";
  return <Lock id={vaultName(vault)} open={open} level={open ? ringFraction(vault, now) : 0} tone={lockTone(vault, now)} {...rest} />;
}

/** BrandLock is the logo where it stands for the whole app, in the top bar:
 * it shows the open vault that locks first, the same as
 * the menu bar. With none open it is a closed lock. */
export function BrandLock({ vaults, now, ...rest }) {
  const until = (v) => Date.parse(pick(v, "openUntil", "OpenUntil")) || 0;
  const first = vaults.filter((v) => vaultState(v) === "open").sort((a, b) => until(a) - until(b))[0];
  return <Lock id="*" open={!!first} level={first ? ringFraction(first, now) : 0} tone={lockTone(first, now)} calm intro {...rest} />;
}
