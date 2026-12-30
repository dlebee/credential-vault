import type { Page } from "@playwright/test";
import type { ControlAPI } from "../helpers/control";
import { test, expect, catalogCard, main, waitForEngineClock } from "../helpers/fixtures";
import { shot } from "../helpers/shot";

test.use({ seed: "two-vaults" });

async function addPlugin(page: Page, control: ControlAPI, plugin: string) {
  await page.getByRole("link", { name: "Plugin catalog", exact: true }).click();
  await catalogCard(page, plugin).getByRole("link", { name: "Add to a vault…", exact: true }).click();
  await main(page).getByRole("button", { name: /^prod\b/ }).click();
  await control.touchID("approve");
  await main(page).getByRole("button", { name: "Add with Touch ID", exact: true }).click();
  return page
    .getByRole("tabpanel", { name: "Plugins", exact: true })
    .locator("section")
    .filter({ has: page.getByRole("heading", { name: plugin, exact: true }) });
}

test("Kevaso Admin: add it, sign in over SSH, choose the folder, sign out", async ({ page, control, wsFrames }) => {
  await waitForEngineClock(page);
  const add = (plugin: string) => addPlugin(page, control, plugin);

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
  // One row says what there is, and the only cluster is selected.
  const row = (name: string) => admin.getByRole("row", { name: new RegExp(`^${name} `) });
  await expect(row("home")).toHaveText("homeroot@192.168.7.20workSigned inOff");
  await expect(row("home")).toHaveAttribute("aria-selected", "true");
  await expect(admin.getByText(/^credential-vault-[a-z0-9]{10}$/)).toBeVisible();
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
  await admin.getByRole("button", { name: "Sign out", exact: true }).click();
  await expect(signedOut).toBeVisible();

  for (const frame of wsFrames) {
    for (const secret of ["PRIVATE KEY", "kvi_", "kva_", "kvr_"]) expect(frame).not.toContain(secret);
  }
});

test("Kevaso Admin: many clusters in one table, a removed key, an ended sign-in", async ({ page, control }) => {
  test.setTimeout(240_000);
  await waitForEngineClock(page);
  const admin = await addPlugin(page, control, "Kevaso Admin");
  const ssh = await addPlugin(page, control, "SSH");
  for (const key of ["work", "laptop-of-the-operations-team"]) {
    await ssh.getByRole("button", { name: "Make a key…", exact: true }).click();
    await ssh.getByLabel("Name").fill(key);
    await ssh.getByRole("button", { name: "Make key", exact: true }).click();
    await expect(ssh.getByRole("row", { name: new RegExp(`^${key} `) })).toBeVisible();
  }
  await main(page).getByRole("link", { name: "Kevaso Admin", exact: true }).click();

  const row = (name: string) => admin.getByRole("row", { name: new RegExp(`^${name.replaceAll(".", "\\.")} `) });
  const out = admin.getByRole("button", { name: "Sign out", exact: true });
  const signIn = async (name: string, address: string, key: string) => {
    await admin.getByLabel("Control plane").fill(address);
    const option = await admin.getByLabel("SSH key").locator("option", { hasText: key }).getAttribute("value");
    await admin.getByLabel("SSH key").selectOption(option);
    await admin.getByLabel("Name (optional)").fill(name);
    await control.touchID("approve");
    await admin.getByRole("button", { name: "Sign in over SSH", exact: true }).click();
    await expect(row(name)).toContainText("Signed in");
    await expect(row(name)).toHaveAttribute("aria-selected", "true");
    await expect(out).toBeVisible();
  };
  const addCluster = async (name: string, address: string, key: string) => {
    await admin.getByRole("button", { name: "Add a cluster…", exact: true }).click();
    await signIn(name, address, key);
  };
  const long = "production-europe-west.kevaso.example-org";
  await signIn("home", "ubuntu@192.168.7.20", "work");
  await expect(admin.getByText("Asking the clusters…")).toHaveCount(0);
  await shot(page, "kevaso-admin-1-dark");
  await admin.getByRole("button", { name: "Add a cluster…", exact: true }).click();
  await expect(out).toHaveCount(0);
  await shot(page, "kevaso-admin-add-dark");
  await admin.getByRole("button", { name: "Cancel", exact: true }).click();
  await addCluster("lab", "192.168.7.20", "work");
  await addCluster(long.slice(0, 40), "ubuntu@192.168.7.20", "laptop");
  await expect(admin.getByRole("row")).toHaveCount(4);

  // Only the selected cluster's things are there.
  await row("home").click();
  await expect(admin.getByRole("heading", { name: "home", exact: true })).toBeVisible();
  await expect(admin.getByRole("switch")).toHaveCount(1);
  await shot(page, "kevaso-admin-3-dark");
  await page.setViewportSize({ width: 640, height: 800 });
  await shot(page, "kevaso-admin-3-narrow");
  await page.setViewportSize({ width: 1280, height: 800 });
  await row("home").click();
  await expect(admin.getByText("Select a cluster to use it with kvoadm or to sign out.")).toBeVisible();
  await expect(admin.getByRole("switch")).toHaveCount(0);
  await row("home").click();

  // A key that is gone is said to be, and a sign-in that ended starts again
  // with what is known.
  await main(page).getByRole("link", { name: "SSH", exact: true }).click();
  await ssh.getByRole("row", { name: /^work / }).click();
  await ssh.getByRole("button", { name: "Remove…", exact: true }).click();
  await ssh.getByRole("button", { name: "Remove work for good", exact: true }).click();
  await expect(ssh.getByRole("row", { name: /^work / })).toHaveCount(0);
  await control.kevasoEnd();
  await main(page).getByRole("link", { name: "Kevaso Admin", exact: true }).click();
  await expect(row("home")).toContainText("removed from SSH");
  await admin.getByRole("button", { name: "Refresh", exact: true }).click();
  await expect(row("home")).toContainText("Sign in again");
  await row(long.slice(0, 40)).click();
  await expect(admin.getByRole("switch")).toHaveCount(0);
  await shot(page, "kevaso-admin-ended-dark");
  await admin.getByRole("button", { name: "Sign in again…", exact: true }).click();
  await expect(admin.getByLabel("Control plane")).toHaveValue("ubuntu@192.168.7.20");
  await expect(admin.getByLabel("SSH key")).toHaveValue("laptop-of-the-operations-team");
  await expect(admin.getByLabel("Name (optional)")).toHaveValue(long.slice(0, 40));
  await shot(page, "kevaso-admin-again-dark");
  await control.touchID("approve");
  await admin.getByRole("button", { name: "Sign in over SSH", exact: true }).click();
  await expect(row(long.slice(0, 40))).toContainText("Signed in");

  for (let i = 1; i <= 9; i++) await addCluster(`site-${i}`, "ubuntu@192.168.7.20", "laptop");
  await expect(admin.getByRole("row")).toHaveCount(13);
  await expect(admin.getByLabel("Search")).toBeVisible();
  await shot(page, "kevaso-admin-12-dark");
  await page.evaluate(() => document.documentElement.setAttribute("data-theme", "light"));
  await shot(page, "kevaso-admin-12-light");
});
