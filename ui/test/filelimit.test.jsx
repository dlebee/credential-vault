import { describe, expect, it } from "vitest";
import { render } from "preact";
import { act } from "preact/test-utils";
import { FileLimitSection } from "../src/filelimit.jsx";

function mount(node) {
  const root = document.createElement("div");
  document.body.appendChild(root);
  act(() => render(node, root));
  return root;
}

const base = { soft: 256, hard: "unlimited", always: false, recommended: 10240, default: 256 };

describe("file limit", () => {
  it("recommends raising the default and sends the chosen mode", () => {
    const sent = [];
    const root = mount(<FileLimitSection state={base} onSet={(a) => sent.push(a)} />);
    expect(root.textContent).toContain("macOS lets each new program open 256 files (its default).");
    expect(root.textContent).toContain("recommended at 10,240");
    const buttons = [...root.querySelectorAll("button")].map((b) => b.textContent);
    expect(buttons).toEqual(["Raise to 10,240 always", "Until restart"]);
    act(() => root.querySelectorAll("button")[1].click());
    act(() => root.querySelectorAll("button")[0].click());
    expect(sent).toEqual([
      { mode: "session", value: 10240 },
      { mode: "always", value: 10240 },
    ]);
  });

  it("shows a raised limit and offers to keep it or put it back", () => {
    let root = mount(<FileLimitSection state={{ ...base, soft: 10240 }} onSet={() => {}} />);
    expect(root.textContent).toContain("Raised to 10,240 until the Mac restarts.");
    expect([...root.querySelectorAll("button")].map((b) => b.textContent)).toEqual(["Raise to 10,240 always", "Put back"]);
    root = mount(<FileLimitSection state={{ ...base, soft: 10240, always: true }} onSet={() => {}} />);
    expect(root.textContent).toContain("Raised to 10,240, at every restart.");
    expect([...root.querySelectorAll("button")].map((b) => b.textContent)).toEqual(["Put back"]);
  });

  it("waits for macOS while a change is asked", () => {
    const root = mount(<FileLimitSection state={base} busy="always" onSet={() => {}} />);
    const [always, session] = root.querySelectorAll("button");
    expect(always.textContent).toBe("Waiting for macOS…");
    expect(always.disabled).toBe(true);
    expect(session.disabled).toBe(true);
  });

  it("shows nothing when the app cannot change it", () => {
    expect(mount(<FileLimitSection state={null} onSet={() => {}} />).innerHTML).toBe("");
  });
});
