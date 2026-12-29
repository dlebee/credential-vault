import { generateKeyPairSync } from "node:crypto";
import { test, expect, catalogCard, main, waitForEngineClock } from "../helpers/fixtures";
import { shot } from "../helpers/shot";

test.use({ seed: "two-vaults" });

test("SSH: add it, bring in and make a key, choose a server, use it in Terminal, remove the key", async ({ page, control, wsFrames }) => {
  await waitForEngineClock(page);
  await page.getByRole("link", { name: "Plugin catalog", exact: true }).click();
  await catalogCard(page, "SSH").getByRole("link", { name: "Add to a vault…", exact: true }).click();
  await main(page).getByRole("button", { name: /^prod\b/ }).click();
  await control.touchID("approve");
  await main(page).getByRole("button", { name: "Add with Touch ID", exact: true }).click();

  const ssh = page
    .getByRole("tabpanel", { name: "Plugins", exact: true })
    .locator("section")
    .filter({ has: page.getByRole("heading", { name: "SSH", exact: true }) })
    .first();
  await expect(ssh.getByText("No key in this vault yet.", { exact: false })).toBeVisible();
  await shot(page, "ssh-empty");

  const pem = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey.export({ type: "pkcs1", format: "pem" }) as string;
  await ssh.getByRole("button", { name: "Bring in a key…", exact: true }).click();
  await ssh.getByLabel("Name").fill("laptop");
  await control.secret(pem);
  await ssh.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(ssh.getByText("brought in", { exact: true })).toBeVisible();

  await ssh.getByRole("button", { name: "Make a key…", exact: true }).click();
  await ssh.getByLabel("Name").fill("work");
  await shot(page, "ssh-make");
  await ssh.getByRole("button", { name: "Make key", exact: true }).click();
  await expect(ssh.getByText("made here", { exact: true })).toBeVisible();
  await expect(ssh.getByText(/^ssh-ed25519 \S+ work$/)).toBeVisible();

  await ssh.getByRole("button", { name: "Add a server…", exact: true }).click();
  await ssh.getByLabel("Server", { exact: true }).fill("git@github.com");
  await ssh.locator('select[data-id="ssh-host-key"]').selectOption("work");
  await shot(page, "ssh-add-server");
  await ssh.getByRole("button", { name: "Add server", exact: true }).click();
  await expect(ssh.getByText("github.com", { exact: true })).toBeVisible();

  const toggle = ssh.getByRole("switch", { name: "Use these keys for ssh in Terminal", exact: true });
  await expect(toggle).not.toBeChecked();
  await control.touchID("approve");
  await toggle.click();
  await expect(toggle).toBeChecked();
  await expect(ssh.getByText(/^SSH_AUTH_SOCK=/)).toBeVisible();
  await shot(page, "ssh-on");

  // The key that was just made is still the chosen one.
  await ssh.getByRole("button", { name: "Remove…", exact: true }).click();
  await expect(ssh.getByText("These servers go with it: github.com.", { exact: false })).toBeVisible();
  await shot(page, "ssh-remove");
  await ssh.getByRole("button", { name: "Remove work for good", exact: true }).click();
  await expect(ssh.getByText("made here", { exact: true })).toHaveCount(0);
  await expect(ssh.getByText("github.com", { exact: true })).toHaveCount(0);

  const inside = pem.split("\n")[3];
  for (const frame of wsFrames) {
    for (const secret of ["PRIVATE KEY", inside]) expect(frame).not.toContain(secret);
  }
});
