import { test, expect, catalogCard, main, waitForEngineClock } from "../helpers/fixtures";
import { shot } from "../helpers/shot";

test.use({ seed: "two-vaults" });

test("Wrangler: add it, sign in with a code, and use it in Terminal", async ({ page, control, wsFrames }) => {
  await waitForEngineClock(page);
  await page.getByRole("link", { name: "Plugin catalog", exact: true }).click();
  await catalogCard(page, "Wrangler").getByRole("link", { name: "Add to a vault…", exact: true }).click();
  await main(page).getByRole("button", { name: /^prod\b/ }).click();
  await control.touchID("approve");
  await main(page).getByRole("button", { name: "Add with Touch ID", exact: true }).click();

  const wrangler = page
    .getByRole("tabpanel", { name: "Plugins", exact: true })
    .locator("section")
    .filter({ has: page.getByRole("heading", { name: "Wrangler", exact: true }) });
  await expect(wrangler.getByText("wrangler is not signed in in this vault.", { exact: true })).toBeVisible();
  await shot(page, "wrangler-signed-out");

  await wrangler.getByRole("button", { name: "Sign in to Cloudflare", exact: true }).click();
  await expect(wrangler.getByText("eLabCode", { exact: true })).toBeVisible();
  await shot(page, "wrangler-code");
  await control.approveCloudflare();
  await expect(wrangler.getByText("Signed in to Cloudflare", { exact: true })).toBeVisible();
  await expect(wrangler.getByText("lab@example.com", { exact: true })).toBeVisible();

  const toggle = wrangler.getByRole("switch", { name: "Use this sign-in for wrangler in Terminal", exact: true });
  await expect(toggle).not.toBeChecked();
  await shot(page, "wrangler-signed-in");
  await control.touchID("approve");
  await toggle.click();
  await expect(toggle).toBeChecked();
  await shot(page, "wrangler-terminal-on");

  for (const frame of wsFrames) {
    expect(frame).not.toContain("cloudflare-lab-");
    expect(frame).not.toContain("cv-vault-");
  }
});
