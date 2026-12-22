import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { emptyHome } from "./helpers/server";

const seeds = ["empty", "two-vaults", "all-plugins", "recovery"] as const;

// Builds cv-uitest once, seeds each snapshot once, and records the paths.
// Each test copies its snapshot into a private temp root.
export default function globalSetup() {
  const repo = path.resolve(__dirname, "../..");
  const dir = fs.mkdtempSync(path.join("/tmp", "cv-uitest-"));
  const bin = path.join(dir, "cv-uitest");
  const cache = path.join(dir, "wazero");
  fs.mkdirSync(cache, { recursive: true });
  execFileSync("go", ["build", "-tags", "fakes", "-o", bin, "./cmd/cv-uitest"], {
    cwd: repo,
    stdio: "inherit",
  });
  const snapshots: Record<string, string> = {};
  for (const seed of seeds) {
    const snap = path.join(dir, "seed-" + seed);
    const seedTmp = fs.mkdtempSync(path.join("/tmp", "cvut"));
    execFileSync(bin, ["-seed-to", snap, "-seed", seed], {
      cwd: repo,
      stdio: "inherit",
      env: {
        ...process.env,
        ...emptyHome(seedTmp),
        TMPDIR: seedTmp,
        TMP: seedTmp,
        TEMP: seedTmp,
        CV_UITEST_WAZERO_CACHE: cache,
      },
    });
    fs.rmSync(seedTmp, { recursive: true, force: true });
    snapshots[seed] = snap;
  }
  process.env.CV_UITEST_BIN = bin;
  process.env.CV_UITEST_SNAPSHOTS = JSON.stringify(snapshots);
  process.env.CV_UITEST_WAZERO_CACHE = cache;
  const tag = process.env.CV_UITEST_TAG || `cv-uitest-${process.pid}-${Date.now()}`;
  process.env.CV_UITEST_TAG = tag;
  const outDir = path.resolve(__dirname, "out");
  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(path.join(outDir, "harness.json"), JSON.stringify({ bin, tag, snapshots, cache }));
}
