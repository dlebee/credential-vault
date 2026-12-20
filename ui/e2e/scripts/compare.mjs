import { chromium } from "@playwright/test";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const e2e = path.resolve(here, "..");
const repo = path.resolve(e2e, "../..");
const screensDir = path.join(repo, "docs/rewrite/screens");
const outDir = path.join(e2e, "out");
const approvedDir = path.join(outDir, "approved");

const shotForScreen = {
  "DVaults.dc.html": "DVaults.png",
  "DVault.dc.html": "DVault.png",
  "DActivity.dc.html": "DActivity.png",
  "DRules.dc.html": "DRules.png",
  "DVaultSettings.dc.html": "DVaultSettings.png",
  "DSettings.dc.html": "DSettings.png",
  "DAudit.dc.html": "DAudit.png",
  "DSetBuddy.dc.html": "DSetBuddy.png",
  "DSetPaired.dc.html": "DSetPaired.png",
  "DSetRecovery.dc.html": "DSetRecovery.png",
  "DSetAbout.dc.html": "DSetAbout.png",
  "DCatalog.dc.html": "DCatalog.png",
  "DInstall.dc.html": "DInstall.png",
  "DP_azure.dc.html": "DP_azure.png",
  "DP_gh.dc.html": "DP_gh.png",
  "DP_git.dc.html": "DP_git.png",
  "DP_git_keys.dc.html": "DP_git_keys.png",
  "DP_git_setup.dc.html": "DP_git_setup.png",
  "DP_do.dc.html": "DP_do.png",
  "DP_linode.dc.html": "DP_linode.png",
  "DK8sAdd.dc.html": "DK8sAdd.png",
  "DSecret.dc.html": "DSecret.png",
};

const screens = fs
  .readdirSync(screensDir)
  .filter((name) => name.endsWith(".dc.html"))
  .sort();

fs.mkdirSync(approvedDir, { recursive: true });
fs.mkdirSync(outDir, { recursive: true });

const browser = await chromium.launch({ headless: true });
const page = await browser.newPage({ viewport: { width: 1280, height: 800 } });

const rows = [];
const unpaired = [];
for (const screen of screens) {
  const screenPath = path.join(screensDir, screen);
  const approvedPng = path.join(approvedDir, screen.replace(/\.dc\.html$/, ".png"));
  await page.goto(pathToFileURL(screenPath).href, { waitUntil: "load" });
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.screenshot({ path: approvedPng, fullPage: true });
  const shot = shotForScreen[screen] || "";
  const uiPng = shot ? path.join(outDir, shot) : "";
  const hasUI = Boolean(uiPng && fs.existsSync(uiPng));
  if (!hasUI) unpaired.push(screen);
  rows.push({
    screen,
    shot: shot || "(none)",
    approvedRel: path.relative(outDir, approvedPng),
    uiRel: shot,
    hasApproved: fs.existsSync(approvedPng),
    hasUI,
  });
}

await browser.close();

const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>UI screenshot compare</title>
  <style>
    body { font-family: sans-serif; background: #111; color: #eee; margin: 24px; }
    h1 { font-weight: 500; }
    section { margin: 32px 0; }
    .pair { display: flex; gap: 16px; align-items: flex-start; }
    figure { margin: 0; flex: 1; }
    img { width: 100%; border: 1px solid #333; background: #000; }
    figcaption { margin-bottom: 8px; color: #9aa; }
    .missing { color: #f2b84b; }
  </style>
</head>
<body>
  <h1>Approved screens and UI screenshots</h1>
  <p>Each approved screen is rendered at 1280 px in headless Chromium. UI shots come from ui/e2e/out after a scenario run.</p>
  ${
    unpaired.length
      ? `<p class="missing">Screens with no UI pair: ${unpaired.join(", ")}</p>`
      : `<p>Every approved screen has a UI screenshot pair.</p>`
  }
  ${rows
    .map(
      (r) => `<section>
    <h2>${r.screen}</h2>
    <div class="pair">
      <figure>
        <figcaption>Approved: ${r.screen}</figcaption>
        ${r.hasApproved ? `<img src="${r.approvedRel}" alt="${r.screen}">` : `<p class="missing">approved render missing</p>`}
      </figure>
      <figure>
        <figcaption>UI: ${r.shot}</figcaption>
        ${r.hasUI ? `<img src="${r.uiRel}" alt="${r.shot}">` : `<p class="missing">UI screenshot missing (run the scenario first)</p>`}
      </figure>
    </div>
  </section>`,
    )
    .join("\n")}
</body>
</html>
`;

fs.writeFileSync(path.join(outDir, "compare.html"), html);
console.log("wrote", path.join(outDir, "compare.html"));
if (unpaired.length) {
  console.log("screens with no pair:", unpaired.join(", "));
} else {
  console.log("every approved screen has a pair");
}
