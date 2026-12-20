import path from "node:path";
import type { Locator, Page } from "@playwright/test";
import { test, expect, main, clickTab, openVaultFromTable, waitForEngineClock } from "../helpers/fixtures";
import { shot } from "../helpers/shot";

const out = path.resolve(__dirname, "../out");
const crop = (l: Locator, name: string) => l.screenshot({ path: path.join(out, `${name}.png`) });

// Opens a plugin's tab and waits for its own content, never "Loading plugin…".
async function pluginTab(page: Page, name: RegExp, ready: string | RegExp) {
  await page.getByRole("tabpanel", { name: "Plugins", exact: true }).getByRole("link", { name }).click();
  await expect(main(page).getByText(ready).first()).toBeVisible({ timeout: 30000 });
  await expect(main(page).getByText("Loading plugin…")).toHaveCount(0);
}

// Screens for the public docs that no scenario captures. Names start with
// docs- so the docs site copies them by prefix.

test.describe("first run", () => {
  test.use({ seed: "empty" });
  test("welcome screen", async ({ page }) => {
    await expect(page.getByRole("heading", { name: "Keep your CLI logins sealed", exact: true })).toBeVisible();
    await shot(page, "docs-setup-welcome");
  });
});

test.describe("first vault", () => {
  test.use({ seed: "setup-done" });
  test("new vault dialog, locked, open", async ({ page, control }) => {
    await expect(page.getByRole("heading", { name: "All vaults", exact: true })).toBeVisible();
    await main(page).getByRole("button", { name: "+ New vault", exact: true }).click();
    const dialog = page.getByRole("dialog", { name: "New vault", exact: true });
    await dialog.getByRole("textbox", { name: "Name", exact: true }).fill("work");
    await shot(page, "docs-new-vault");
    await control.touchID("approve");
    await dialog.getByRole("button", { name: "Create with Touch ID", exact: true }).click();
    await expect(page.getByRole("heading", { name: "work", exact: true })).toBeVisible();
    await shot(page, "docs-vault-locked");
    await control.touchID("approve");
    await main(page).getByRole("button", { name: "Unlock with Touch ID", exact: true }).click();
    await expect(main(page).getByText(/open · \d+:\d{2} left/)).toBeVisible();
    await shot(page, "docs-vault-open");
  });
});

test.describe("plugins and everyday screens", () => {
  test.use({ seed: "all-plugins" });
  test("each plugin, rules, activity, settings", async ({ page }) => {
    await waitForEngineClock(page);
    await openVaultFromTable(page, "prod");
    await pluginTab(page, /^GitHub CLI\b/, /Signed in to GitHub as/);
    await shot(page, "docs-gh");
    await pluginTab(page, /^Git\b/, "Signed in with");
    await shot(page, "docs-git-hosts");
    await page.getByRole("tab", { name: "Setup", exact: true }).click();
    await shot(page, "docs-git-setup");
    await pluginTab(page, /^Kubernetes\b/, "Try it");
    await shot(page, "docs-k8s");
    await main(page).getByRole("button", { name: "Add clusters", exact: true }).click();
    await expect(page.getByRole("heading", { name: "Add clusters to prod", exact: true })).toBeVisible();
    await shot(page, "docs-k8s-add");
    await main(page).getByRole("button", { name: "Cancel", exact: true }).click();
    await pluginTab(page, /^Azure CLI\b/, "Subscriptions");
    await shot(page, "docs-azure");
    await pluginTab(page, /^Linode\b/, /Signed in as/);
    await shot(page, "docs-linode");

    await clickTab(page, "Rules");
    await expect(page.getByRole("columnheader", { name: /^Host/ })).toBeVisible();
    await shot(page, "docs-rules");
    await clickTab(page, "Activity");
    await expect(page.getByText("Traffic by rule", { exact: true })).toBeVisible();
    await shot(page, "docs-activity");
    await clickTab(page, "Audit");
    await expect(page.getByRole("columnheader", { name: "What happened", exact: true })).toBeVisible();
    await shot(page, "docs-audit");
    await clickTab(page, "Settings");
    await expect(page.getByText("Unlock for").first()).toBeVisible();
    await shot(page, "docs-vault-settings");

    await page.getByRole("link", { name: "Plugin catalog", exact: true }).click();
    await expect(page.getByRole("heading", { name: "Plugin catalog", exact: true })).toBeVisible();
    await shot(page, "docs-catalog");

    await page.getByRole("link", { name: "Settings", exact: true }).click();
    await clickTab(page, "MCP");
    await page.getByRole("tab", { name: /^Paired apps \(\d+\)$/ }).click();
    await expect(page.getByText("Pair a new app").first()).toBeVisible();
    await shot(page, "docs-mcp");
    await clickTab(page, "Recovery");
    await shot(page, "docs-recovery-settings");
  });
});

test.describe("buddy", () => {
  test.use({ seed: "two-vaults" });
  test("buddy, then the reminder", async ({ page, control }) => {
    await waitForEngineClock(page);
    await page.goto(page.url().split("#")[0] + "#/buddy");
    // The buddy is a frameless panel: shoot it on a transparent page.
    await page.evaluate(() => {
      for (const el of [document.documentElement, document.body]) el.style.setProperty("background", "transparent", "important");
    });
    const buddy = page.getByRole("dialog", { name: "Vault buddy", exact: true });
    await expect(buddy.getByText("prod", { exact: true })).toBeVisible();
    await expect(buddy.getByText(/open · \d+:\d{2} left/)).toBeVisible();
    const box = await buddy.boundingBox();
    if (!box) throw new Error("no buddy box");
    await page.screenshot({ path: path.join(out, "docs-buddy.png"), omitBackground: true, clip: box });
    await control.advance("13m");
    await expect(buddy.getByRole("button", { name: "Keep open", exact: true })).toBeVisible();
    await expect(page.getByRole("alert", { name: "prod locks soon" })).toBeVisible();
    await page.waitForTimeout(600); // it slides in
    // The bubble is translucent: show it over a desktop-like backdrop.
    await page.evaluate(() => {
      for (const el of [document.documentElement, document.body]) el.style.setProperty("background", "linear-gradient(135deg, #5d7391, #3a4a63)", "important");
    });
    await page.screenshot({ path: path.join(out, "docs-buddy-reminder.png"), clip: { x: box.x, y: box.y, width: 280, height: box.height } });
  });
});
