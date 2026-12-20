import { describe, expect, it } from "vitest";
import { render } from "preact";
import { act } from "preact/test-utils";
import { ProcessesScreen, ServiceBanner, formatUptime, popPlace } from "../src/processes.jsx";

const vault = { name: "dev", state: "open" };
const now = Date.parse("2026-12-20T12:00:00Z");
const list = {
  vault: "dev",
  open: true,
  problem: "kubernetes's kubed crashed (exit status 2) and is restarting",
  processes: [
    { kind: "service", name: "Vault agent", state: "running", since: "2026-12-20T11:00:00Z", restarts: 0, detail: "answered in 3 ms" },
    { kind: "wasm", name: "kubernetes (plugin.wasm)", plugin: "kubernetes", state: "running", restarts: 0 },
    {
      kind: "daemon",
      name: "kubed",
      plugin: "kubernetes",
      state: "restarting",
      restarts: 2,
      lastExit: "exit status 2",
      problem: "kubernetes's kubed crashed (exit status 2) and is restarting",
      logs: [{ stream: "stderr", text: "panic: boom" }],
    },
  ],
};

function mount(node) {
  const root = document.createElement("div");
  document.body.appendChild(root);
  act(() => render(node, root));
  return root;
}

describe("processes", () => {
  it("formats uptime", () => {
    expect(formatUptime("2026-12-20T11:59:30Z", now)).toBe("30s");
    expect(formatUptime("2026-12-20T11:48:00Z", now)).toBe("12m");
    expect(formatUptime("2026-12-20T08:56:00Z", now)).toBe("3h 4m");
    expect(formatUptime("2026-12-18T11:00:00Z", now)).toBe("2d 1h");
    expect(formatUptime("", now)).toBe("");
  });

  it("lists services, plugin.wasm and daemons, and flags the problem row", () => {
    const root = mount(<ProcessesScreen vault={vault} list={list} now={now} onKeep={() => {}} onLock={() => {}} />);
    const rows = root.querySelectorAll("table.procs tbody tr");
    expect(rows.length).toBe(3);
    expect(rows[0].textContent).toContain("Vault agent");
    expect(rows[0].textContent).toContain("Vault service");
    expect(rows[1].textContent).toContain("Plugin (Mac)");
    expect(rows[1].querySelector("td").textContent).toBe("kubernetes");
    expect(rows[2].className).toBe("proc-problem");
    expect(rows[2].textContent).toContain("kubernetes / kubed");
    expect(rows[2].textContent).toContain("Restarting");
    // Details is a badge with a count; its tooltip holds everything.
    const badges = [...rows].map((r) => r.querySelector(".proc-out"));
    expect(badges[0].textContent).toBe("1"); // "answered in 3 ms"
    expect(badges[1]).toBeNull(); // nothing to say
    const out = badges[2];
    expect(out.textContent).toBe("3"); // problem + last exit + 1 line
    expect(out.querySelector(".proc-out-badge").className).toContain("problem");
    expect(out.querySelector('[role="tooltip"]')).toBeNull();
    act(() => out.dispatchEvent(new FocusEvent("focus")));
    const tip = out.querySelector('[role="tooltip"]');
    expect(tip.querySelector(".proc-pop-problem").textContent).toBe("kubernetes's kubed crashed (exit status 2) and is restarting");
    expect(tip.querySelector(".proc-pop-item").textContent).toBe("Last exit: exit status 2");
    expect(tip.querySelector("pre").textContent).toBe("panic: boom");
    act(() => out.dispatchEvent(new FocusEvent("blur")));
    expect(out.querySelector('[role="tooltip"]')).toBeNull();
    expect(root.querySelector('[role="tab"][aria-selected="true"]').textContent).toBe("Processes");
  });

  it("places the popover under the badge, above it near the bottom, and inside the window", () => {
    const below = popPlace({ right: 800, bottom: 200, top: 184 }, 1000, 700);
    expect(below).toEqual({ left: 440, top: 204, width: 360, maxHeight: 270 });
    const above = popPlace({ right: 800, bottom: 680, top: 664 }, 1000, 700);
    expect(above.bottom).toBe(40);
    expect(above.top).toBeUndefined();
    expect(popPlace({ right: 120, bottom: 200, top: 184 }, 1000, 700).left).toBe(8);
    expect(popPlace({ right: 300, bottom: 200, top: 184 }, 320, 700).width).toBe(304);
  });

  it("says a locked vault runs nothing", () => {
    const root = mount(<ProcessesScreen vault={vault} list={{ vault: "dev", open: false, processes: [] }} now={now} />);
    expect(root.textContent).toContain("dev is locked: nothing runs until you unlock it.");
    expect(root.querySelector("table")).toBeNull();
  });

  it("banner links to the Processes tab, and is absent with no problem", () => {
    const root = mount(<ServiceBanner vault="dev" problem={list.problem} />);
    const banner = root.querySelector('[role="alert"]');
    expect(banner.textContent).toContain("An internal service of dev needs attention: kubernetes's kubed crashed");
    expect(banner.querySelector("a").getAttribute("href")).toBe("#/DProcesses/dev");
    expect(mount(<ServiceBanner vault="dev" problem="" />).innerHTML).toBe("");
  });
});
