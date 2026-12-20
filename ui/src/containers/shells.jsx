import { useEffect, useRef, useState } from "preact/hooks";
import * as shellStore from "../shells.js";
import { useScreenState } from "./state.js";

/** ShellsContainer shows a vault's open shells as tabs over one terminal
 * area. Terminals live in the shell store, so leaving the tab and coming
 * back keeps each shell and its scrollback. */
export function ShellsContainer({ bridge, vault }) {
  const screen = useScreenState();
  const [, setTick] = useState(0);
  const [active, setActive] = useState("");
  const host = useRef(null);
  const list = shellStore.list(vault);
  const current = list.find((e) => e.id === active) || list[list.length - 1] || null;

  useEffect(() => {
    shellStore.wire(bridge);
    return shellStore.subscribe(() => setTick((n) => n + 1));
  }, []);

  useEffect(() => {
    if (current && host.current) shellStore.attach(current, host.current);
  }, [current && current.id]);

  useEffect(() => {
    if (!host.current || typeof ResizeObserver === "undefined") return undefined;
    const ro = new ResizeObserver(() => shellStore.refit(current));
    ro.observe(host.current);
    return () => ro.disconnect();
  }, [current && current.id]);

  const onNew = () =>
    screen.run("open", async () => {
      const e = await shellStore.open(bridge, vault);
      setActive(e.id);
    });

  return (
    <div class="shells">
      <div class="shell-bar" role="tablist" aria-label="Shells">
        {list.map((e, i) => (
          <span key={e.id} class={"shell-tab" + (current && current.id === e.id ? " on" : "") + (e.ended ? " ended" : "")}>
            <button type="button" role="tab" aria-selected={current && current.id === e.id ? "true" : "false"} onClick={() => setActive(e.id)}>
              Shell {i + 1}
              {e.ended ? " (ended)" : ""}
            </button>
            <button type="button" class="shell-x" aria-label={"Close shell " + (i + 1)} onClick={() => shellStore.close(bridge, vault, e.id)}>
              ×
            </button>
          </span>
        ))}
        <button type="button" class="btn q s" onClick={onNew} disabled={screen.busy === "open"}>
          {screen.busy === "open" ? "Opening…" : "+ New shell"}
        </button>
      </div>
      {screen.error ? (
        <p class="shell-error" role="alert">
          {screen.error}
        </p>
      ) : null}
      {list.length === 0 ? (
        <div class="shell-empty" role="status">
          No shells are open. The first one in a vault takes a moment: it installs bash and the usual tools there.
        </div>
      ) : null}
      <div class="shell-host" ref={host} hidden={list.length === 0} />
    </div>
  );
}
