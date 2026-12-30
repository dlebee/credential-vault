import { test, expect, catalogCard, main, waitForEngineClock } from "../helpers/fixtures";
import { shot } from "../helpers/shot";

test.use({ seed: "two-vaults" });

test("Kevaso Admin: add it, sign in as an administrator, choose the folder, sign out", async ({ page, control, wsFrames }) => {
  await waitForEngineClock(page);
  await page.getByRole("link", { name: "Plugin catalog", exact: true }).click();
  await catalogCard(page, "Kevaso Admin").getByRole("link", { name: "Add to a vault…", exact: true }).click();
  await main(page).getByRole("button", { name: /^prod\b/ }).click();
  await control.touchID("approve");
  await main(page).getByRole("button", { name: "Add with Touch ID", exact: true }).click();

  const admin = page
    .getByRole("tabpanel", { name: "Plugins", exact: true })
    .locator("section")
    .filter({ has: page.getByRole("heading", { name: "Kevaso Admin", exact: true }) });
  const signedOut = admin.getByText("Not signed in as an administrator of a Kevaso cluster in this vault.", { exact: true });
  await expect(signedOut).toBeVisible();
  await shot(page, "kevaso-admin-signed-out");

  const signIn = async (invite: { line: string; code: string }) => {
    await admin.getByLabel("The kvo login line").fill(invite.line);
    await admin.getByLabel("Name (optional)").fill("home");
    await control.touchID("approve");
    await control.secret(invite.code);
    await admin.getByRole("button", { name: "Continue", exact: true }).click();
  };
  const plain = await control.kevasoInvite();
  await signIn(plain);
  await expect(admin.getByText(/takes only cluster administrators/)).toBeVisible();
  await expect(signedOut).toBeVisible();

  const invite = await control.kevasoInvite(true);
  await signIn(invite);
  await expect(admin.getByText("Signed in as root, an administrator", { exact: true })).toBeVisible();
  await expect(admin.getByText("~/.kevaso/clusters/home", { exact: true })).toBeVisible();

  const toggle = admin.getByRole("switch", { name: "Use this sign-in for kvoadm in Terminal", exact: true });
  await expect(toggle).not.toBeChecked();
  await shot(page, "kevaso-admin-signed-in");

  // The folder is the person's to say, and one without a cluster.yaml is refused.
  await admin.getByRole("button", { name: "Change folder…", exact: true }).click();
  await admin.getByLabel("The folder with this cluster's cluster.yaml").fill("~/not-there");
  await admin.getByRole("button", { name: "Save", exact: true }).click();
  await expect(admin.getByText("~/not-there", { exact: true })).toBeVisible();
  await toggle.click();
  await expect(admin.getByText(/no cluster\.yaml that can be read in ~\/not-there/)).toBeVisible();
  await expect(toggle).not.toBeChecked();
  await shot(page, "kevaso-admin-no-folder");

  // With Kevaso in the same vault, it signs in with an invite made here.
  await page.getByRole("link", { name: "Plugin catalog", exact: true }).click();
  await catalogCard(page, "Kevaso").getByRole("link", { name: "Add to a vault…", exact: true }).click();
  await main(page).getByRole("button", { name: /^prod\b/ }).click();
  await control.touchID("approve");
  await main(page).getByRole("button", { name: "Add with Touch ID", exact: true }).click();
  const kevaso = page
    .getByRole("tabpanel", { name: "Plugins", exact: true })
    .locator("section")
    .filter({ has: page.getByRole("heading", { name: "Kevaso", exact: true }) });
  await kevaso.getByLabel("User name").fill("ann");
  await kevaso.getByLabel("Role, in every namespace").selectOption("editor");
  await shot(page, "kevaso-link");
  await control.touchID("approve");
  await kevaso.getByRole("button", { name: "Sign in with Kevaso Admin", exact: true }).click();
  await expect(kevaso.getByText("Signed in as ann", { exact: true })).toBeVisible();

  await main(page).getByRole("link", { name: "Kevaso Admin", exact: true }).click();
  await admin.getByRole("button", { name: "Sign out of home", exact: true }).click();
  await expect(signedOut).toBeVisible();

  for (const frame of wsFrames) {
    for (const secret of [plain.code, invite.code, "kvi_", "kva_", "kvr_"]) expect(frame).not.toContain(secret);
  }
});
