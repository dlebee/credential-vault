import { test, expect, catalogAddLink, main } from "../helpers/fixtures";
import { shot } from "../helpers/shot";

test.use({ seed: "setup-done" });

test("add a plugin from the catalog", async ({ page, control }) => {
  await main(page).getByRole("button", { name: "+ New vault", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "New vault", exact: true });
  await dialog.getByRole("textbox", { name: "Name", exact: true }).fill("prod");
  await control.touchID("approve");
  await dialog.getByRole("button", { name: "Create with Touch ID", exact: true }).click();
  await expect(page.getByRole("heading", { name: "prod", exact: true })).toBeVisible();

  await control.touchID("approve");
  await main(page).getByRole("button", { name: "Unlock with Touch ID", exact: true }).click();
  await expect(main(page).getByText(/open · \d+:\d{2} left/)).toBeVisible();

  await page.getByRole("link", { name: "Plugin catalog", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Plugin catalog", exact: true })).toBeVisible();
  await shot(page, "catalog");

  await catalogAddLink(page, "git over HTTPS with tokens only for your hosts, and commit signing").click();
  await expect(page.getByRole("heading", { name: "Add Git", exact: true })).toBeVisible();
  // Git declares no hosts: the plugins that sign in to a git host bring it,
  // and a host added by hand is asked with Touch ID later.
  await main(page).getByRole("button", { name: /^prod\b/ }).click();
  await expect(page.getByText("No fixed hosts.", { exact: true })).toBeVisible();
  await expect(page.getByText("May ask you, with Touch ID, to reach more hosts later.", { exact: true })).toBeVisible();
  await shot(page, "catalog-install");
  await shot(page, "DInstall");

  await control.touchID("approve");
  await main(page).getByRole("button", { name: "Add with Touch ID", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Git", exact: true })).toBeVisible();
  await shot(page, "catalog-added");
});
