import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render } from "preact";
import { act } from "preact/test-utils";
import { lockTone, toneColor, VaultLock } from "../src/lock.jsx";
import { BuddyCard, MainReminder } from "../src/screens.jsx";

const now = Date.parse("2026-12-22T12:00:00Z");
let n = 0;
const vault = (state, leftMs = 0, name = "v" + n) => ({
  name,
  state,
  unlockFor: "10m0s",
  openUntil: state === "open" ? new Date(now + leftMs).toISOString() : "",
});
const MIN = 60 * 1000;

describe("lock", () => {
  let root;
  const show = (v, props) => act(() => render(<VaultLock vault={v} now={now} {...props} />, root));
  const lock = () => root.querySelector(".lk");
  const level = () => Number(root.querySelector(".lk-water").style.transform.match(/translateY\((.*)px\)/)[1]);

  beforeEach(() => {
    n++;
    vi.useFakeTimers();
    root = document.createElement("div");
  });
  afterEach(() => {
    render(null, root);
    vi.useRealTimers();
  });

  it("goes green, yellow, orange, red with the time left, and grey when locked", () => {
    expect(lockTone(vault("open", 9 * MIN), now)).toBe("ok");
    expect(lockTone(vault("open", 5 * MIN), now)).toBe("mid");
    expect(lockTone(vault("open", 3 * MIN), now)).toBe("low");
    expect(lockTone(vault("open", 1 * MIN), now)).toBe("soon");
    expect(lockTone(vault("locked"), now)).toBe("locked");
    expect(lockTone(undefined, now)).toBe("locked");
  });

  it("colors the reminders like the lock, on a short window too", () => {
    for (const [left, tone] of [[29, "mid"], [20, "low"], [8, "soon"]]) {
      const v = { ...vault("open", left * 1000), unlockFor: "1m0s" };
      expect(lockTone(v, now)).toBe(tone);
      act(() => render(<BuddyCard vaults={[v]} now={now} reminder />, root));
      expect(root.querySelector(".dial .lk").classList.contains(tone)).toBe(true);
      expect(root.querySelector(".bud-bubble").style.getPropertyValue("--tone")).toBe(toneColor(v, now));
      act(() => render(<MainReminder vault={v} now={now} name="x" time="0:20" />, root));
      expect(root.querySelector(".lk").classList.contains(tone)).toBe(true);
      expect(root.querySelector(".reminder-banner").style.getPropertyValue("--tone")).toBe(toneColor(v, now));
      render(null, root);
    }
  });

  it("empties as the time runs out", () => {
    show(vault("open", 10 * MIN));
    const full = level();
    show(vault("open", 5 * MIN));
    const half = level();
    show(vault("open", 0));
    expect(full).toBeLessThan(half);
    expect(half).toBeLessThan(level());
  });

  it("is never drawn shut while the vault is open, nor open while it is locked", () => {
    show(vault("open", 5 * MIN));
    expect(lock().classList.contains("open")).toBe(true);
    // Asking, working or a passed time do not change what is drawn: only the state does.
    show(vault("open", 0), { waiting: true, busy: true });
    expect(lock().classList.contains("open")).toBe(true);
    show(vault("locked"), { waiting: true });
    expect(lock().classList.contains("shut")).toBe(true);
    expect(root.querySelector(".lk-water")).toBeFalsy();
  });

  it("shows the lock shut at once, and plays the closing over it", () => {
    show(vault("open", 5 * MIN));
    show(vault("locked"));
    expect(lock().classList.contains("shut")).toBe(true);
    expect(lock().classList.contains("closing")).toBe(true);
    act(() => vi.advanceTimersByTime(1000));
    expect(lock().classList.contains("closing")).toBe(false);
  });

  it("plays the opening once, also on a lock the unlock drew anew", () => {
    show(vault("locked"));
    show(vault("open", 10 * MIN));
    expect(lock().classList.contains("opening")).toBe(true);
    render(null, root);
    show(vault("open", 10 * MIN));
    expect(lock().classList.contains("opening")).toBe(true);
    act(() => vi.advanceTimersByTime(1000));
    expect(lock().classList.contains("opening")).toBe(false);
  });

  it("shakes red when the unlock was refused, not when it opened or was only locked", () => {
    show(vault("locked"));
    show(vault("locked"), { waiting: true });
    show(vault("locked"), { waiting: false });
    act(() => vi.advanceTimersByTime(300));
    expect(lock().classList.contains("refused")).toBe(true);

    n++;
    show(vault("locked"));
    show(vault("locked"), { waiting: true });
    show(vault("locked"), { waiting: false });
    show(vault("open", 10 * MIN));
    act(() => vi.advanceTimersByTime(300));
    expect(lock().classList.contains("refused")).toBe(false);

    show(vault("locked"), { waiting: true });
    show(vault("locked"), { waiting: false });
    act(() => vi.advanceTimersByTime(300));
    expect(lock().classList.contains("refused")).toBe(false);
  });

  it("has a button on the buddy that opens the app, with or without vaults", () => {
    const onOpen = vi.fn();
    for (const vaults of [[], [vault("open", 9 * MIN)]]) {
      act(() => render(<BuddyCard vaults={vaults} now={now} onOpen={onOpen} />, root));
      root.querySelector('[aria-label="Open Credential Vault"]').click();
    }
    expect(onOpen).toHaveBeenCalledTimes(2);
  });
});
