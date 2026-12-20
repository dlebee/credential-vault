import { test, expect, main } from "../helpers/fixtures";
import { shot } from "../helpers/shot";

test.use({ seed: "setup-done" });

test("create a vault and unlock it with Touch ID yes, no, and timeout", async ({ page, control }) => {
  await expect(page.getByRole("heading", { name: "All vaults", exact: true })).toBeVisible();
  await shot(page, "create-unlock-empty");

  await main(page).getByRole("button", { name: "+ New vault", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "New vault", exact: true });
  await dialog.getByRole("textbox", { name: "Name", exact: true }).fill("prod");
  await control.touchID("approve");
  await dialog.getByRole("button", { name: "Create with Touch ID", exact: true }).click();
  await expect(page.getByRole("heading", { name: "prod", exact: true })).toBeVisible();
  await expect(main(page).getByText("locked", { exact: true })).toBeVisible();
  await shot(page, "create-unlock-created");

  const unlock = main(page).getByRole("button", { name: "Unlock with Touch ID", exact: true });

  await control.touchID("cancel");
  await unlock.click();
  await expect(main(page).getByText("locked", { exact: true })).toBeVisible();
  await shot(page, "create-unlock-denied");

  await control.touchID("timeout");
  await unlock.click();
  await expect(main(page).getByText("locked", { exact: true })).toBeVisible();
  await shot(page, "create-unlock-timeout");

  await control.touchID("approve");
  await unlock.click();
  await expect(main(page).getByText(/open · \d+:\d{2} left/)).toBeVisible();
  const reasons = await control.touchIDReasons();
  expect(reasons.requests.some((r) => r.reason.toLowerCase().includes("prod"))).toBeTruthy();
  await shot(page, "create-unlock-unlocked");
});
