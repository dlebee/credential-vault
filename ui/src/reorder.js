import { useEffect, useLayoutEffect, useRef, useState } from "preact/hooks";

/** moved is names with the one at from put at to. */
export function moved(names, from, to) {
  const out = [...names];
  const at = Math.max(0, Math.min(out.length - 1, to));
  out.splice(at, 0, ...out.splice(from, 1));
  return out;
}

/**
 * useReorder lets the person put the rows of a list in another order: by
 * dragging a row's handle, or with the arrow keys on it. names is the order
 * now, and onOrder gets the new one once the row is let go.
 */
export function useReorder(names, onOrder) {
  const list = useRef(null);
  // { name, names }: the row being dragged, and the order it is over.
  const [drag, setDrag] = useState(null);
  const dragRef = useRef(null);
  const set = (d) => {
    dragRef.current = d;
    setDrag(d);
  };

  const over = (y) => {
    const rows = list.current ? [...list.current.children] : [];
    const at = dragRef.current.names.indexOf(dragRef.current.name);
    // A row changes places once the pointer is past the middle of the next.
    let to = at;
    while (to > 0 && y < middle(rows[to - 1])) to--;
    while (to < rows.length - 1 && y > middle(rows[to + 1])) to++;
    return to === at ? null : moved(dragRef.current.names, at, to);
  };

  // A row that changes places is taken out of the page and put back, and loses
  // the focus: the button the person used gets it again.
  const used = useRef(null);
  const shown = (drag ? drag.names : names).join("\n");
  useLayoutEffect(() => {
    const b = used.current;
    used.current = null;
    if (b && b.isConnected) (b.disabled ? b.closest("li").querySelector("button") : b).focus();
  }, [shown]);

  /** step puts name one place up (-1) or down (1). */
  const step = (e, name, by) => {
    const at = names.indexOf(name);
    if (!names[at + by]) return;
    used.current = e.currentTarget;
    onOrder(moved(names, at, at + by));
  };

  // For the same reason the whole window is listened to while a row is dragged,
  // and not its handle.
  const done = useRef(onOrder);
  done.current = onOrder;
  const stop = useRef(() => {});
  useEffect(() => () => stop.current(), []);
  const start = (name) => {
    stop.current();
    const end = (save) => {
      const d = dragRef.current;
      stop.current();
      set(null);
      if (save && d) done.current(d.names);
    };
    const on = {
      pointermove: (e) => {
        const next = over(e.clientY);
        if (next) set({ name, names: next });
      },
      pointerup: () => end(true),
      pointercancel: () => end(false),
      keydown: (e) => {
        if (e.key === "Escape") end(false);
      },
    };
    for (const [k, f] of Object.entries(on)) window.addEventListener(k, f);
    stop.current = () => {
      for (const [k, f] of Object.entries(on)) window.removeEventListener(k, f);
      stop.current = () => {};
    };
    set({ name, names });
  };

  const handle = (name) => ({
    onPointerDown: (e) => {
      if (e.button !== 0) return;
      e.preventDefault();
      e.currentTarget.focus();
      start(name);
    },
    onKeyDown: (e) => {
      const by = { ArrowUp: -1, ArrowDown: 1 }[e.key];
      if (!by || dragRef.current) return;
      e.preventDefault();
      step(e, name, by);
    },
  });

  return { list, handle, step, dragging: drag ? drag.name : "", names: drag ? drag.names : names };
}

function middle(row) {
  const r = row.getBoundingClientRect();
  return r.top + r.height / 2;
}
