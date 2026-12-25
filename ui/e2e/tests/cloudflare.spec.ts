import { test, expect, catalogCard, main, waitForEngineClock } from "../helpers/fixtures";
import { shot } from "../helpers/shot";

test.use({ seed: "two-vaults" });

const TOKEN = "cloudflare-lab-user-token";

test("Cloudflare: add it, sign in, and use it for wrangler in Terminal", async ({ page, control, wsFrames }) => {
  await waitForEngineClock(page);
  await page.getByRole("link", { name: "Plugin catalog", exact: true }).click();
  await catalogCard(page, "Cloudflare").getByRole("link", { name: "Add to a vault…", exact: true }).click();
  await main(page).getByRole("button", { name: /^prod\b/ }).click();
  await control.touchID("approve");
  await main(page).getByRole("button", { name: "Add with Touch ID", exact: true }).click();

  const cloudflare = page
    .getByRole("tabpanel", { name: "Plugins", exact: true })
    .locator("section")
    .filter({ has: page.getByRole("heading", { name: "Cloudflare", exact: true }) });
  await expect(cloudflare.getByText("Not signed in to Cloudflare in this vault.", { exact: true })).toBeVisible();
  await shot(page, "cloudflare-signed-out");

  await cloudflare.getByRole("button", { name: "Sign in with a token…", exact: true }).click();
  await control.secret(TOKEN);
  await expect(cloudflare.getByText("Signed in to Lab", { exact: true })).toBeVisible();
  await expect(cloudflare.getByText("2 Jan 2030", { exact: true })).toBeVisible();

  const wrangler = cloudflare.getByRole("switch", { name: "Use this sign-in for wrangler in Terminal", exact: true });
  await expect(wrangler).not.toBeChecked();
  await shot(page, "cloudflare-signed-in");
  await control.touchID("approve");
  await wrangler.click();
  await expect(wrangler).toBeChecked();
  await shot(page, "cloudflare-wrangler-on");

  for (const frame of wsFrames) {
    expect(frame).not.toContain(TOKEN);
    expect(frame).not.toContain("cv-vault-");
  }
});
