import { test, expect, catalogCard, main, waitForEngineClock } from "../helpers/fixtures";
import { shot } from "../helpers/shot";

test.use({ seed: "two-vaults" });

test("Kevaso Admin: add it, sign in over SSH, choose the folder, sign out", async ({ page, control, wsFrames }) => {
  await waitForEngineClock(page);
  const add = async (plugin: string) => {
    await page.getByRole("link", { name: "Plugin catalog", exact: true }).click();
    await catalogCard(page, plugin).getByRole("link", { name: "Add to a vault…", exact: true }).click();
    await main(page).getByRole("button", { name: /^prod\b/ }).click();
    await control.touchID("approve");
    await main(page).getByRole("button", { name: "Add with Touch ID", exact: true }).click();
    return page
      .getByRole("tabpanel", { name: "Plugins", exact: true })
      .locator("section")
      .filter({ has: page.getByRole("heading", { name: plugin, exact: true }) });
  };

  // It signs in over SSH only, with a key of the SSH plugin beside it.
  const admin = await add("Kevaso Admin");
  const signedOut = admin.getByText("Not signed in as an administrator of a Kevaso cluster in this vault.", { exact: true });
  await expect(admin.getByText(/Add the SSH plugin and your key to this vault first/)).toBeVisible();
  await expect(admin.getByRole("button", { name: "Sign in over SSH", exact: true })).toHaveCount(0);
  await shot(page, "kevaso-admin-no-key");
  const ssh = await add("SSH");
  await ssh.getByRole("button", { name: "Make a key…", exact: true }).click();
  await ssh.getByLabel("Name").fill("work");
  await ssh.getByRole("button", { name: "Make key", exact: true }).click();
  await expect(ssh.getByText("made here", { exact: true })).toBeVisible();

  await main(page).getByRole("link", { name: "Kevaso Admin", exact: true }).click();
  await expect(admin.getByLabel("SSH key")).toContainText("work (SHA256:");
  await admin.getByLabel("Control plane").fill("192.168.7.20");
  await shot(page, "kevaso-admin-signed-out");
  const signIn = admin.getByRole("button", { name: "Sign in over SSH", exact: true });
  await control.touchID("cancel");
  await signIn.click();
  await expect(admin.getByText("the login was not approved")).toBeVisible();
  await expect(signedOut).toBeVisible();
  await admin.getByLabel("Control plane").fill("192.168.7.20");
  await control.touchID("approve");
  await signIn.click();
  await expect(admin.getByText(/^Signed in as credential-vault-[a-z0-9]{10}, an administrator$/)).toBeVisible();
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
  const kevaso = await add("Kevaso");
  await expect(kevaso.getByLabel("User name")).toHaveValue("vault-prod");
  await expect(kevaso.getByLabel("Role, in every namespace")).toHaveValue("viewer");
  await shot(page, "kevaso-link");
  await control.touchID("approve");
  await kevaso.getByRole("button", { name: "Sign in to home", exact: true }).click();
  await expect(kevaso.getByText("Signed in as vault-prod", { exact: true })).toBeVisible();

  await main(page).getByRole("link", { name: "Kevaso Admin", exact: true }).click();
  await admin.getByRole("button", { name: "Sign out of home", exact: true }).click();
  await expect(signedOut).toBeVisible();

  for (const frame of wsFrames) {
    for (const secret of ["PRIVATE KEY", "kvi_", "kva_", "kvr_"]) expect(frame).not.toContain(secret);
  }
});
