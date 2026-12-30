import { test, expect, addPlugin, catalogCard, main, waitForEngineClock } from "../helpers/fixtures";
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
  await expect(kevaso.getByRole("row", { name: "home 192.168.7.20:6443 dev – Signed in", exact: true })).toHaveAttribute("aria-selected", "true");

  const toggle = kevaso.getByRole("switch", { name: "Use these sign-ins for kvo in Terminal", exact: true });
  await expect(toggle).not.toBeChecked();
  await shot(page, "kevaso-signed-in");
  await control.touchID("approve");
  await toggle.click();
  await expect(toggle).toBeChecked();
  await expect(kevaso.getByText("kvo ctx prod/home", { exact: true })).toBeVisible();
  await shot(page, "kevaso-terminal-on");

  await kevaso.getByRole("button", { name: "Sign out", exact: true }).click();
  await expect(kevaso.getByText("Not signed in to a Kevaso cluster in this vault.", { exact: true })).toBeVisible();

  for (const frame of wsFrames) {
    for (const secret of [code, "kva_", "kvr_"]) expect(frame).not.toContain(secret);
  }
});

test("Kevaso: many clusters in one table, with Kevaso Admin and with an invite", async ({ page, control }) => {
  test.setTimeout(240_000);
  await waitForEngineClock(page);
  const kevaso = await addPlugin(page, control, "Kevaso");
  const ssh = await addPlugin(page, control, "SSH");
  await ssh.getByRole("button", { name: "Make a key…", exact: true }).click();
  await ssh.getByLabel("Name").fill("work");
  await ssh.getByRole("button", { name: "Make key", exact: true }).click();
  await expect(ssh.getByRole("row", { name: /^work / })).toBeVisible();
  const admin = await addPlugin(page, control, "Kevaso Admin");
  await admin.getByLabel("Control plane").fill("192.168.7.20");
  await admin.getByLabel("Name (optional)").pressSequentially("Home Lab");
  await expect(admin.getByLabel("Name (optional)")).toHaveValue("home-lab");
  await control.touchID("approve");
  await admin.getByRole("button", { name: "Sign in over SSH", exact: true }).click();
  await expect(admin.getByRole("row", { name: /^home-lab / })).toContainText("Signed in");

  // Kevaso Admin makes the invite. A name is made valid while it is typed.
  await main(page).getByRole("link", { name: "Kevaso", exact: true }).click();
  const user = kevaso.getByLabel("User name");
  await expect(user).toHaveValue(/^vault-prod-[a-z2-7]{4}$/);
  await shot(page, "kevaso-0-dark");
  await user.fill("");
  await user.pressSequentially("My User");
  await expect(user).toHaveValue("my-user");
  await kevaso.getByLabel("Role, in every namespace").selectOption("cluster-admin");
  await control.touchID("approve");
  await kevaso.getByRole("button", { name: "Add", exact: true }).click();
  const row = (name: string) => kevaso.getByRole("row", { name: new RegExp(`^${name} `) });
  await expect(row("home-lab")).toHaveText("home-lab192.168.7.20:6443my-useradministratorSigned in");
  await expect(row("home-lab")).toHaveAttribute("aria-selected", "true");
  await expect(kevaso.getByText("my-user is an administrator: kvo can do anything in this cluster while the vault is open.", { exact: true })).toBeVisible();
  await expect(kevaso.getByText("Asking the clusters…")).toHaveCount(0);
  await shot(page, "kevaso-1-dark");

  const invite = async (name: string) => {
    await kevaso.getByRole("button", { name: "Add a cluster…", exact: true }).click();
    const { line, code } = await control.kevasoInvite();
    await kevaso.getByLabel("The kvo login line").fill(line);
    await kevaso.getByLabel("Name (optional)").fill(name);
    if (name === "lab") await shot(page, "kevaso-add-invite-dark");
    await control.touchID("approve");
    await control.secret(code);
    await kevaso.getByRole("button", { name: "Continue", exact: true }).click();
    await expect(row(name)).toContainText("Signed in");
    await expect(row(name)).toHaveAttribute("aria-selected", "true");
  };
  await invite("lab");
  await invite("production-europe-west-cluster-1");
  const toggle = kevaso.getByRole("switch", { name: "Use these sign-ins for kvo in Terminal", exact: true });
  await control.touchID("approve");
  await toggle.click();
  await expect(toggle).toBeChecked();
  await row("lab").click();
  await expect(kevaso.getByText("kvo ctx prod/lab", { exact: true })).toBeVisible();
  await expect(kevaso.getByRole("button", { name: "Sign out", exact: true })).toHaveCount(1);
  await page.mouse.move(0, 0);
  await shot(page, "kevaso-3-dark");
  await page.setViewportSize({ width: 640, height: 800 });
  await shot(page, "kevaso-3-narrow");
  await page.setViewportSize({ width: 1280, height: 800 });

  await control.kevasoEnd();
  await kevaso.getByRole("button", { name: "Refresh", exact: true }).click();
  await expect(row("lab")).toContainText("Sign in again");
  await shot(page, "kevaso-ended-dark");
  await kevaso.getByRole("button", { name: "Sign in again…", exact: true }).click();
  await expect(kevaso.getByLabel("Name (optional)")).toHaveCount(0);
  await expect(kevaso.getByRole("combobox", { name: "Name", exact: true })).toHaveValue("lab");
  await shot(page, "kevaso-again-dark");
  await kevaso.getByRole("button", { name: "Cancel", exact: true }).click();

  for (let i = 1; i <= 9; i++) await invite(`site-${i}`);
  await expect(kevaso.getByRole("row")).toHaveCount(13);
  await shot(page, "kevaso-12-dark");
  await page.evaluate(() => document.documentElement.setAttribute("data-theme", "light"));
  await shot(page, "kevaso-12-light");

  // With a cluster that Kevaso does not have, Kevaso Admin is offered first.
  await page.evaluate(() => document.documentElement.setAttribute("data-theme", "dark"));
  await row("home-lab").click();
  await expect(kevaso.getByRole("heading", { name: "home-lab", exact: true })).toBeVisible();
  await kevaso.getByRole("button", { name: "Sign out", exact: true }).click();
  await expect(row("home-lab")).toHaveCount(0);
  await main(page).getByRole("link", { name: "Kevaso Admin", exact: true }).click();
  await admin.getByRole("button", { name: "Refresh", exact: true }).click();
  await admin.getByRole("button", { name: "Sign in again…", exact: true }).click();
  await control.touchID("approve");
  await admin.getByRole("button", { name: "Sign in over SSH", exact: true }).click();
  await expect(admin.getByRole("row", { name: /^home-lab / })).toContainText("Signed in");
  await main(page).getByRole("link", { name: "Kevaso", exact: true }).click();
  await kevaso.getByRole("button", { name: "Add a cluster…", exact: true }).click();
  await kevaso.getByRole("button", { name: "Use an invite instead", exact: true }).scrollIntoViewIfNeeded();
  await shot(page, "kevaso-add-dark");
  await kevaso.getByRole("button", { name: "Use an invite instead", exact: true }).click();
  await expect(kevaso.getByLabel("The kvo login line")).toBeVisible();
});
