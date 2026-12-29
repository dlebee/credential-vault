import { test, expect, clickTab } from "../helpers/fixtures";
import { shot } from "../helpers/shot";

test.use({ seed: "two-vaults" });

test("general settings tabs", async ({ page }) => {
  await page.getByRole("link", { name: "Settings", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Settings", exact: true })).toBeVisible();
  await expect(page.getByText("For the whole app and every vault. A vault's own settings are on its Settings tab.", { exact: true })).toBeVisible();

  await clickTab(page, "General");
  await expect(page.getByText("Lock every vault when the Mac sleeps", { exact: true })).toBeVisible();
  await shot(page, "settings-general");

  await clickTab(page, "Vault buddy");
  await expect(page.getByText("Show the buddy", { exact: true })).toBeVisible();
  await shot(page, "settings-buddy");

  // The Settings tab is called MCP; it has General and Paired apps sub-tabs.
  await clickTab(page, "MCP");
  await expect(page.getByRole("switch", { name: "MCP", exact: true })).toBeVisible();
  await expect(page.getByText("MCP is off", { exact: true })).toBeVisible();
  await shot(page, "settings-paired");
  await page.getByRole("tab", { name: /^Paired apps \(\d+\)$/ }).click();
  await expect(page.getByText("Pair a new app", { exact: true })).toBeVisible();
  await shot(page, "settings-paired-apps");

  await clickTab(page, "Integrations");
  const onePassword = page.getByRole("switch", { name: "Give secrets to plugins from 1Password", exact: true });
  await expect(onePassword).toHaveAttribute("aria-checked", "false");
  await onePassword.click();
  await expect(onePassword).toHaveAttribute("aria-checked", "true");
  await expect(page.getByLabel("1Password account", { exact: true })).toBeVisible();
  await shot(page, "settings-integrations");

  await clickTab(page, "Recovery");
  await expect(page.getByText("Every vault shares one sign-in, backed by one recovery code. The ways to open them are on Unlock methods.", { exact: true })).toBeVisible();
  await shot(page, "settings-recovery");

  await clickTab(page, "About");
  await expect(page.getByText("Source and licences", { exact: true })).toBeVisible();
  await shot(page, "settings-about");
});
