import { test, expect, clickTab, openVaultFromTable, waitForEngineClock, main } from "../helpers/fixtures";
import { shot } from "../helpers/shot";

test.use({ seed: "two-vaults" });

test("shells: off by default, on with Touch ID, a terminal that echoes", async ({ page, control }) => {
  await expect(page.getByRole("heading", { name: "All vaults", exact: true })).toBeVisible();
  await waitForEngineClock(page);
  await openVaultFromTable(page, "prod");
  await expect(page.getByRole("tab", { name: "Shells", exact: true })).toHaveCount(0);

  await clickTab(page, "Settings");
  const sw = main(page).getByRole("switch", { name: "Allow shells", exact: true });
  await expect(sw).toHaveAttribute("aria-checked", "false");
  await control.touchID("approve");
  await sw.click();
  await expect(sw).toHaveAttribute("aria-checked", "true");
  await expect(main(page).getByText("Shells are allowed", { exact: true })).toBeVisible();

  await clickTab(page, "Shells");
  await expect(main(page).getByText(/No shells are open/)).toBeVisible();
  await main(page).getByRole("button", { name: "+ New shell", exact: true }).click();
  await expect(main(page).getByRole("tab", { name: "Shell 1", exact: true })).toBeVisible();
  const term = main(page).locator(".shell-host");
  await expect(term).toContainText("prod$");
  await page.keyboard.type("echo from the vault");
  await page.keyboard.press("Enter");
  await expect(term).toContainText("echo from the vault");
  await shot(page, "shells-open");

  // Leaving the tab and coming back keeps the shell and what it printed.
  await clickTab(page, "Rules");
  await clickTab(page, "Shells");
  await expect(main(page).getByRole("tab", { name: "Shell 1", exact: true })).toBeVisible();
  await expect(main(page).locator(".shell-host")).toContainText("echo from the vault");

  // Turning shells off closes them and hides the tab.
  await clickTab(page, "Settings");
  await sw.click();
  await expect(sw).toHaveAttribute("aria-checked", "false");
  await expect(page.getByRole("tab", { name: "Shells", exact: true })).toHaveCount(0);
});
