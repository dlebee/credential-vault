import { test, expect, catalogCard, main, waitForEngineClock } from "../helpers/fixtures";
import { shot } from "../helpers/shot";

test.use({ seed: "two-vaults" });

test("Kevaso: add it, sign in with an invite, use it in Terminal, sign out", async ({ page, control, wsFrames }) => {
  await waitForEngineClock(page);
  await page.getByRole("link", { name: "Plugin catalog", exact: true }).click();
  await catalogCard(page, "Kevaso").getByRole("link", { name: "Add to a vault…", exact: true }).click();
  await main(page).getByRole("button", { name: /^prod\b/ }).click();
  await control.touchID("approve");
  await main(page).getByRole("button", { name: "Add with Touch ID", exact: true }).click();

  const kevaso = page
    .getByRole("tabpanel", { name: "Plugins", exact: true })
    .locator("section")
    .filter({ has: page.getByRole("heading", { name: "Kevaso", exact: true }) });
  await expect(kevaso.getByText("Not signed in to a Kevaso cluster in this vault.", { exact: true })).toBeVisible();
  await shot(page, "kevaso-signed-out");

  const { line, code } = await control.kevasoInvite();
  await kevaso.getByLabel("The kvo login line").fill(line);
  await kevaso.getByLabel("Name (optional)").fill("home");
  await control.touchID("approve");
  await control.secret(code);
  await kevaso.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(kevaso.getByText("Signed in as dev", { exact: true })).toBeVisible();
  await expect(kevaso.getByText("192.168.7.20:6443", { exact: true })).toBeVisible();

  const toggle = kevaso.getByRole("switch", { name: "Use these sign-ins for kvo in Terminal", exact: true });
  await expect(toggle).not.toBeChecked();
  await shot(page, "kevaso-signed-in");
  await control.touchID("approve");
  await toggle.click();
  await expect(toggle).toBeChecked();
  await expect(kevaso.getByText("prod/home")).toBeVisible();
  await shot(page, "kevaso-terminal-on");

  await kevaso.getByRole("button", { name: "Sign out of home", exact: true }).click();
  await expect(kevaso.getByText("Not signed in to a Kevaso cluster in this vault.", { exact: true })).toBeVisible();

  for (const frame of wsFrames) {
    for (const secret of [code, "kva_", "kvr_"]) expect(frame).not.toContain(secret);
  }
});
