import { test, expect, clickTab, main } from "../helpers/fixtures";
import { shot } from "../helpers/shot";

test.use({ seed: "two-vaults" });

test("Destroy all vaults", async ({ page, control }) => {
  await page.getByRole("link", { name: "Settings", exact: true }).click();
  await clickTab(page, "Recovery");
  await expect(page.getByRole("tabpanel").getByText("Destroy all vaults", { exact: true })).toBeVisible();
  await shot(page, "destroy-all-settings");

  await control.touchID("approve");
  await main(page).getByRole("button", { name: "Destroy all vaults…", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Keep your CLI logins sealed", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Get started", exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "prod", exact: true })).toHaveCount(0);
  await shot(page, "destroy-all");
});
