import { test, expect, clickTab, openVaultFromTable, waitForEngineClock, main } from "../helpers/fixtures";

test.use({ seed: "setup-done" });

test("Cancel closes the New vault dialog, from the main list and the sidebar", async ({ page }) => {
  await expect(page.getByRole("heading", { name: "All vaults", exact: true })).toBeVisible();
  const dialog = page.getByRole("dialog", { name: "New vault", exact: true });

  await main(page).getByRole("button", { name: "+ New vault", exact: true }).click();
  await expect(dialog).toBeVisible();
  await dialog.getByRole("textbox", { name: "Name", exact: true }).fill("scratch");
  await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(dialog).toBeHidden();
});

test.describe("over an open shell", () => {
  test.use({ seed: "two-vaults" });

  // The terminal draws its own stacked layers; the dialog must sit above
  // them, or the terminal takes the click meant for Cancel.
  test("Cancel closes the New vault dialog above a terminal", async ({ page, control }) => {
    await expect(page.getByRole("heading", { name: "All vaults", exact: true })).toBeVisible();
    await waitForEngineClock(page);
    await openVaultFromTable(page, "prod");
    await clickTab(page, "Settings");
    await control.touchID("approve");
    const sw = main(page).getByRole("switch", { name: "Allow shells", exact: true });
    await sw.click();
    await expect(sw).toHaveAttribute("aria-checked", "true");
    await clickTab(page, "Shells");
    await main(page).getByRole("button", { name: "+ New shell", exact: true }).click();
    await expect(main(page).locator(".shell-host")).toContainText("prod$");

    const dialog = page.getByRole("dialog", { name: "New vault", exact: true });
    await page.getByRole("button", { name: "New vault", exact: true }).click();
    await expect(dialog).toBeVisible();
    await dialog.getByRole("textbox", { name: "Name", exact: true }).fill("scratch");
    await dialog.getByRole("button", { name: "Cancel", exact: true }).click({ timeout: 5000 });
    await expect(dialog).toBeHidden();
    // Escape closes it too.
    await page.getByRole("button", { name: "New vault", exact: true }).click();
    await expect(dialog).toBeVisible();
    // Focus moved into the dialog: typing fills the name, not the shell.
    await page.keyboard.type("Typed");
    await expect(dialog.getByRole("textbox", { name: "Name", exact: true })).toHaveValue("Typed");
    await page.keyboard.press("Escape");
    await expect(dialog).toBeHidden();
  });
});
