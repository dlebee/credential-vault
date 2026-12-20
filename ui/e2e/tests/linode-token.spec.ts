import { test, expect, catalogCard, main, waitForEngineClock } from "../helpers/fixtures";
import { shot } from "../helpers/shot";

test.use({ seed: "two-vaults" });

const TOKEN = "linode-lab";

test("Linode token through the secure prompt never appears in the page or the bridge", async ({ page, control, wsFrames }) => {
  await waitForEngineClock(page);
  await page.getByRole("link", { name: "Plugin catalog", exact: true }).click();
  const catalog = main(page);
  await expect(catalog.getByRole("heading", { name: "Plugin catalog", exact: true })).toBeVisible();
  await catalogCard(page, "Linode").getByRole("link", { name: "Add to a vault…", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Add Linode", exact: true })).toBeVisible();
  await main(page).getByRole("button", { name: /^prod\b/ }).click();
  await control.touchID("approve");
  await main(page).getByRole("button", { name: "Add with Touch ID", exact: true }).click();

  const plugins = page.getByRole("tabpanel", { name: "Plugins", exact: true });
  await expect(plugins.getByRole("heading", { name: "Linode", exact: true })).toBeVisible();
  const linode = plugins.locator("section").filter({
    has: page.getByRole("heading", { name: "Linode", exact: true }),
  });
  await expect(linode.getByText("Needs attention", { exact: true })).toBeVisible();
  await expect(linode.getByText("Not signed in to Linode in this vault", { exact: true })).toBeVisible();
  await shot(page, "linode-signed-out");
  await shot(page, "DP_linode");

  await expect(page.getByText("Waiting for the secure prompt", { exact: true })).toHaveCount(0);
  await linode.getByRole("button", { name: "Sign in with a token…", exact: true }).click();
  await expect(page.getByText("Waiting for the secure prompt", { exact: true })).toBeVisible();
  await shot(page, "linode-waiting");
  await shot(page, "DSecret");

  await control.secret(TOKEN);
  await expect(linode.getByText("Ready", { exact: true })).toBeVisible();
  await expect(linode.getByText(/Signed in as /)).toBeVisible();
  await shot(page, "linode-signed-in");

  const html = await page.content();
  expect(html).not.toContain(TOKEN);
  expect(await page.locator("body").innerText()).not.toContain(TOKEN);
  for (const frame of wsFrames) {
    expect(frame).not.toContain(TOKEN);
  }
});
