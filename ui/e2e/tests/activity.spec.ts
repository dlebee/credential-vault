import { test, expect, clickTab, openVaultFromTable, waitForEngineClock } from "../helpers/fixtures";
import { shot } from "../helpers/shot";

test.use({ seed: "all-plugins" });

test("Activity network and audit", async ({ page }) => {
  await expect(page.getByRole("heading", { name: "All vaults", exact: true })).toBeVisible();
  await waitForEngineClock(page);
  await openVaultFromTable(page, "prod");
  await clickTab(page, "Activity");
  await clickTab(page, "Network");
  await expect(page.getByText("Traffic by rule", { exact: true })).toBeVisible();
  await expect(page.getByRole("columnheader", { name: "Rule", exact: true })).toBeVisible();
  await shot(page, "activity-network");

  await clickTab(page, "Audit");
  await expect(page.getByRole("columnheader", { name: "What happened", exact: true })).toBeVisible();
  await expect(page.getByText("The audit log is kept on this Mac, outside the vault, and plugins can only add to it.", { exact: true })).toBeVisible();
  await shot(page, "activity-audit");
});
