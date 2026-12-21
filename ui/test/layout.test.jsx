// The wizard is a full-window layout that reflows. happy-dom has no layout
// engine, so this checks the rules the layout depends on in the shipped
// stylesheet and the structure they apply to; the real reflow was measured in
// a browser at narrow widths (see the commit message).
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

const css = readFileSync(process.cwd() + "/src/styles.css", "utf8");

describe("setup layout", () => {
  it("fills the window and scrolls inside it", () => {
    expect(css).toMatch(/main\.page\.setup-page \{[^}]*position: fixed;[^}]*inset: 0;[^}]*overflow-x: hidden;[^}]*overflow-y: auto;/);
    expect(css).toMatch(/main\.page\.setup-page > \.setup-card \{[^}]*max-width: 640px;[^}]*margin: 0 auto;[^}]*background: transparent;[^}]*box-shadow: none;/);
  });
  it("sits under the title bar, and reflows at narrow widths", () => {
    expect(css).toMatch(/\.mac-titlebar:not\(\.fullscreen\) main\.page\.setup-page \{ top: 52px; \}/);
    expect(css).toMatch(/@media \(max-width: 560px\) \{[\s\S]*\.setup-methods \.um-row \{ grid-template-columns: minmax\(0, 1fr\);/);
    expect(css).toMatch(/\.um-flow-actions, \.setup-actions \{ flex-wrap: wrap;/);
  });
});
