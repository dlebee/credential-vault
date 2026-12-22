import { test, expect, clickTab, main } from "../helpers/fixtures";
import { shot } from "../helpers/shot";

test.use({ seed: "recovery" });

test("recover vaults with the code from the native prompt", async ({ page, control }) => {
  await expect(page.getByRole("heading", { name: "All vaults", exact: true })).toBeVisible();
  await shot(page, "recover-needed");

  await main(page).getByRole("link", { name: "prod", exact: true }).click();
  await expect(page.getByRole("heading", { name: "prod", exact: true })).toBeVisible();
  if (await main(page).getByRole("button", { name: "Lock", exact: true }).count()) {
    await main(page).getByRole("button", { name: "Lock", exact: true }).click();
  }
  await expect(main(page).getByText("locked", { exact: true })).toBeVisible();
  // The key is dead: this fails without a prompt.
  await main(page).getByRole("button", { name: "Unlock with Touch ID", exact: true }).click();
  await expect(main(page).getByText("locked", { exact: true })).toBeVisible();
  await expect(main(page).getByText(/open · \d+:\d{2} left/)).toHaveCount(0);

  await page.getByRole("link", { name: "Settings", exact: true }).click();
  await clickTab(page, "Recovery");
  await expect(main(page).getByRole("button", { name: "Recover vaults…", exact: true })).toBeVisible();
  await shot(page, "recover-settings");

  const prompt = await control.prompt();
  expect(prompt.recoveryCodes.length).toBeGreaterThan(0);
  await main(page).getByRole("button", { name: "Recover vaults…", exact: true }).click();
  await expect(main(page).getByText("It replaces what opens your vaults now: Touch ID.")).toBeVisible();
  await shot(page, "recover-choose");

  // Cancelled at the last step: nothing changes, and the choice is still there.
  await main(page).getByRole("button", { name: "Use Touch ID", exact: true }).click();
  await control.recovery(prompt.recoveryCodes[0]);
  await control.touchID("cancel");
  await expect(main(page).getByText("Not approved. Nothing was changed.")).toBeVisible();

  await main(page).getByRole("button", { name: "Use Touch ID", exact: true }).click();
  await control.recovery(prompt.recoveryCodes[0]);
  await control.touchID("approve");
  await expect(main(page).getByText(/^Recovered 2 vaults\. Touch ID is now the only way to unlock\./)).toBeVisible();
  await shot(page, "recover-done");
  await expect(page.getByText("The recovery code is shown in a native sheet.", { exact: true })).toHaveCount(0);

  await page.getByRole("navigation", { name: "Vaults", exact: true }).getByRole("link", { name: "prod locked", exact: true }).click();
  await expect(page.getByRole("heading", { name: "prod", exact: true })).toBeVisible();
  await control.touchID("approve");
  await main(page).getByRole("button", { name: "Unlock with Touch ID", exact: true }).click();
  await expect(main(page).getByText(/open · \d+:\d{2} left/)).toBeVisible();
  await shot(page, "recover");
});
