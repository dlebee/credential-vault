import { test, expect, clickTab, main, openVaultFromTable, waitForEngineClock } from "../helpers/fixtures";
import { shot } from "../helpers/shot";

test.use({ seed: "all-plugins" });

test("Kubernetes add clusters from the cloud plugins", async ({ page, control }) => {
  await waitForEngineClock(page);
  await openVaultFromTable(page, "prod");
  await clickTab(page, "Plugins");
  await page.getByRole("tabpanel", { name: "Plugins", exact: true }).getByRole("link", { name: /^Kubernetes\b/ }).click();
  await expect(page.getByRole("heading", { name: "Kubernetes", exact: true })).toBeVisible();
  await expect(main(page).getByRole("button", { name: "Add clusters", exact: true })).toBeVisible();
  await shot(page, "k8s-home");

  await main(page).getByRole("button", { name: "Add clusters", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Add clusters to prod", exact: true })).toBeVisible();
  // One chip per plugin that lists clusters, plus All.
  await expect(main(page).getByRole("button", { name: "● All", exact: true })).toBeVisible();
  await expect(main(page).getByRole("button", { name: /^Azure CLI \(\d+\)$/ })).toBeVisible();
  await expect(main(page).getByText(/Azure CLI · Subscription B/).first()).toBeVisible();
  await shot(page, "k8s-picker");

  // Search narrows the table; the header checkbox picks what is shown.
  await main(page).getByRole("searchbox", { name: "Search" }).fill("Subscription B");
  await main(page).getByRole("checkbox", { name: "Select all matching", exact: true }).check();
  await expect(main(page).getByText(/1 selected/)).toBeVisible();
  await shot(page, "k8s-selected");

  await control.touchID("approve");
  await main(page).getByRole("button", { name: "Add selected with Touch ID", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Kubernetes", exact: true })).toBeVisible();
  // Use is the main tab: the count and the copy lines; the list is on Clusters.
  await expect(main(page).getByText("2 clusters in prod's kubeconfig.", { exact: true })).toBeVisible();
  await shot(page, "k8s-added");
  await main(page).getByRole("tab", { name: "Clusters (2)", exact: true }).click();
  await expect(main(page).getByText("aks-staging", { exact: true })).toBeVisible();
  await shot(page, "k8s-clusters");
});
