import { test, expect, clickTab, main, openVaultFromTable, waitForEngineClock } from "../helpers/fixtures";
import { shot } from "../helpers/shot";

test.use({ seed: "all-plugins" });

test("approved Docker-style and plugin screens have UI screenshots", async ({ page }) => {
  await waitForEngineClock(page);
  await expect(page.getByRole("heading", { name: "All vaults", exact: true })).toBeVisible();
  await shot(page, "DVaults");

  await openVaultFromTable(page, "prod");
  await page.getByRole("tabpanel", { name: "Plugins", exact: true }).getByRole("link", { name: /^Kubernetes\b/ }).click();
  await expect(page.getByRole("heading", { name: "Kubernetes", exact: true })).toBeVisible();
  await shot(page, "DVault");

  // The Shells tab is hidden until shells exist (no DShells screenshot).
  await expect(page.getByRole("tab", { name: "Shells", exact: true })).toHaveCount(0);

  await clickTab(page, "Activity");
  await expect(page.getByText("Traffic by rule", { exact: true })).toBeVisible();
  await shot(page, "DActivity");
  await clickTab(page, "Audit");
  await expect(page.getByRole("columnheader", { name: "What happened", exact: true })).toBeVisible();
  await shot(page, "DAudit");

  await clickTab(page, "Rules");
  await expect(page.getByText("The only internet hosts prod may reach; their traffic is on the Activity tab. A plugin's rule can't be removed, only blocked.", { exact: true })).toBeVisible();
  await shot(page, "DRules");

  await clickTab(page, "Settings");
  await expect(page.getByRole("heading", { name: "prod", exact: true })).toBeVisible();
  await shot(page, "DVaultSettings");

  await page.getByRole("link", { name: "Settings", exact: true }).click();
  await clickTab(page, "General");
  await shot(page, "DSettings");
  await clickTab(page, "Vault buddy");
  await shot(page, "DSetBuddy");
  await clickTab(page, "MCP");
  await shot(page, "DSetPaired");
  await page.getByRole("tab", { name: /^Paired apps \(\d+\)$/ }).click();
  await shot(page, "DSetPairedApps");
  await clickTab(page, "Recovery");
  await shot(page, "DSetRecovery");
  await clickTab(page, "About");
  await shot(page, "DSetAbout");

  await page.getByRole("link", { name: "Plugin catalog", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Plugin catalog", exact: true })).toBeVisible();
  await shot(page, "DCatalog");

  await page.goto(page.url().split("#")[0] + "#/DP_azure/prod");
  await expect(page.getByRole("heading", { name: "Azure CLI", exact: true })).toBeVisible();
  await shot(page, "DP_azure");

  await page.goto(page.url().split("#")[0] + "#/DP_gh/prod");
  await expect(page.getByRole("heading", { name: "GitHub CLI", exact: true })).toBeVisible();
  await shot(page, "DP_gh");

  await page.goto(page.url().split("#")[0] + "#/DP_git/prod");
  await expect(page.getByRole("heading", { name: "Git", exact: true })).toBeVisible();
  await shot(page, "DP_git");
  await page.getByRole("tab", { name: "Signing keys", exact: true }).click();
  await shot(page, "DP_git_keys");
  // Git has no Setup tab: the git-on-this-Mac switch is on the Hosts tab.
  await expect(page.getByRole("tab", { name: "Setup", exact: true })).toHaveCount(0);

  await page.goto(page.url().split("#")[0] + "#/DP_do/prod");
  await expect(page.getByRole("heading", { name: "DigitalOcean", exact: true })).toBeVisible();
  await shot(page, "DP_do");

  await page.goto(page.url().split("#")[0] + "#/DP_linode/prod");
  await expect(page.getByRole("heading", { name: "Linode", exact: true })).toBeVisible();
  await shot(page, "DP_linode");

  await page.goto(page.url().split("#")[0] + "#/DVault/prod/kubernetes");
  await main(page).getByRole("button", { name: "Add clusters", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Add clusters to prod", exact: true })).toBeVisible();
  await shot(page, "DK8sAdd");
});
