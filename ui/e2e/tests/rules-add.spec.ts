import { test, expect, clickTab, openVaultFromTable, waitForEngineClock } from "../helpers/fixtures";
import { shot } from "../helpers/shot";

test.use({ seed: "all-plugins" });

test("add a rule for an hour, then remove it", async ({ page, control }) => {
  await waitForEngineClock(page);
  await openVaultFromTable(page, "prod");
  await clickTab(page, "Rules");
  await page.getByRole("button", { name: "Add rule…", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Add a rule" });
  await dialog.getByLabel("Host").fill("10.0.0.1");
  await expect(dialog.getByRole("button", { name: /^Add/ })).toBeDisabled();
  await dialog.getByLabel("Host").fill("myvault.vault.azure.net");
  await shot(page, "rules-add");
  await dialog.getByRole("button", { name: /^Add/ }).click();
  await expect(dialog.getByRole("status")).toContainText("Touch ID");
  await control.touchID("approve");

  const row = page.getByRole("row").filter({ has: page.getByRole("cell", { name: "myvault.vault.azure.net:443", exact: true }) });
  await expect(row).toContainText("yours");
  await expect(row).toContainText(/ends in (1 h|\d+ min)/);
  const reasons = JSON.stringify(await control.touchIDReasons());
  expect(reasons).toContain("Allow vault prod to reach myvault.vault.azure.net:443 for 1 hour");
  await shot(page, "rules-added");
  await row.getByRole("button", { name: "Remove", exact: true }).click();
  await expect(row).toHaveCount(0);
});
