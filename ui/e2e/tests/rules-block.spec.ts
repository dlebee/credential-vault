import { test, expect, clickTab, openVaultFromTable, waitForEngineClock } from "../helpers/fixtures";
import { shot } from "../helpers/shot";

test.use({ seed: "all-plugins" });

test("block and unblock a rule; unblock waits for Touch ID", async ({ page, control }) => {
  await waitForEngineClock(page);
  await openVaultFromTable(page, "prod");
  await clickTab(page, "Rules");
  await expect(page.getByText("The only internet hosts prod may reach; their traffic is on the Activity tab. A plugin's rule can't be removed, only blocked.", { exact: true })).toBeVisible();
  await shot(page, "rules");

  const row = page.getByRole("row").filter({
    has: page.getByRole("cell", { name: "github.com:443", exact: true }),
  });
  await row.getByRole("button", { name: "Block", exact: true }).click();
  await expect(row.getByRole("button", { name: "Unblock…", exact: true })).toBeVisible();
  await shot(page, "rules-blocked");

  await row.getByRole("button", { name: "Unblock…", exact: true }).click();
  await expect(row.getByRole("status")).toHaveText("waiting for Touch ID");
  await control.touchID("approve");
  await expect(row.getByRole("button", { name: "Block", exact: true })).toBeVisible();
  const reasons = await control.touchIDReasons();
  expect(reasons.requests.length).toBeGreaterThan(0);
  await shot(page, "rules-unblocked");
});
