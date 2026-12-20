import { describe, expect, it } from "vitest";
import { spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const check = join(process.cwd(), "scripts/check.mjs");

describe("check script", () => {
  it("passes on the real source", () => {
    const r = spawnSync(process.execPath, [check], { encoding: "utf8" });
    expect(r.status).toBe(0);
    expect(r.stdout).toMatch(/check: ok/);
  });

  it("refuses dangerouslySetInnerHTML, eval, remote URLs and inline handlers", () => {
    const dir = mkdtempSync(join(tmpdir(), "cv-ui-check-"));
    mkdirSync(join(dir, "src"));
    mkdirSync(join(dir, "scripts"));
    writeFileSync(join(dir, "scripts/check.mjs"), readFileSync(check));
    writeFileSync(join(dir, "src/bad.js"), "const x = dangerouslySetInnerHTML;\neval('1');\n");
    writeFileSync(join(dir, "src/index.html"), "<html><body onclick=\"x()\"><script>alert(1)</script></body></html>");
    writeFileSync(join(dir, "src/remote.js"), "const u = 'https://example.com/x.js';\n");
    const r = spawnSync(process.execPath, [join(dir, "scripts/check.mjs")], { encoding: "utf8" });
    expect(r.status).not.toBe(0);
    expect(r.stderr).toMatch(/dangerouslySetInnerHTML|eval|remote URL|inline/);
  });
});
