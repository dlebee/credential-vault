import type { Page } from "@playwright/test";
import { test, expect, catalogCard, main, openVaultFromTable, waitForEngineClock } from "../helpers/fixtures";
import type { ControlAPI } from "../helpers/control";
import { shot } from "../helpers/shot";

test.use({ seed: "two-vaults" });

const list = (page: Page) => main(page).getByRole("list", { name: "Vaults", exact: true });
const grip = (page: Page, vault: string) =>
  main(page).getByRole("button", { name: `Move ${vault}: drag, or use the arrow keys`, exact: true });

async function expectOrder(page: Page, first: string, second: string) {
  await expect(list(page).getByRole("listitem")).toContainText([first, second]);
}

test("the order of the vaults: drag, arrow keys and buttons, kept after a reload", async ({ page }) => {
  await waitForEngineClock(page);
  await expectOrder(page, "prod", "staging");
  await shot(page, "vault-order");

  const from = (await grip(page, "prod").boundingBox())!;
  const to = (await grip(page, "staging").boundingBox())!;
  const x = from.x + from.width / 2;
  await page.mouse.move(x, from.y + from.height / 2);
  await page.mouse.down();
  await page.mouse.move(x, to.y + to.height / 2, { steps: 5 });
  await page.mouse.move(x, to.y + to.height, { steps: 2 });
  await expectOrder(page, "staging", "prod");
  await shot(page, "vault-order-dragging");
  await page.mouse.up();
  await expectOrder(page, "staging", "prod");
  await expect(main(page).getByRole("alert")).toHaveCount(0);

  await page.reload();
  await waitForEngineClock(page);
  await expectOrder(page, "staging", "prod");

  // The handle keeps the focus, so a second key goes on from there.
  await grip(page, "prod").focus();
  await page.keyboard.press("ArrowUp");
  await expectOrder(page, "prod", "staging");
  await expect(grip(page, "prod")).toBeFocused();
  await page.keyboard.press("ArrowDown");
  await expectOrder(page, "staging", "prod");
  await expect(grip(page, "prod")).toBeFocused();

  await main(page).getByRole("button", { name: "Move prod up", exact: true }).click();
  await expectOrder(page, "prod", "staging");
  await page.reload();
  await waitForEngineClock(page);
  await expectOrder(page, "prod", "staging");

  await page.evaluate(() => document.documentElement.setAttribute("data-theme", "light"));
  await shot(page, "vault-order-light");
});

async function wranglerIn(page: Page, control: ControlAPI, vault: string) {
  await page.getByRole("link", { name: "Plugin catalog", exact: true }).click();
  await catalogCard(page, "Wrangler").getByRole("link", { name: "Add to a vault…", exact: true }).click();
  await main(page).getByRole("button", { name: new RegExp(`^${vault}\\b`) }).click();
  await control.touchID("approve");
  await main(page).getByRole("button", { name: "Add with Touch ID", exact: true }).click();
  const tab = wranglerTab(page);
  await tab.getByRole("button", { name: "Sign in to Cloudflare", exact: true }).click();
  await expect(tab.getByText("eLabCode", { exact: true })).toBeVisible();
  await control.approveCloudflare();
  const toggle = tab.getByRole("switch", { name: "Use this sign-in for wrangler in Terminal", exact: true });
  await expect(toggle).not.toBeChecked();
  await control.touchID("approve");
  await toggle.click();
  await expect(toggle).toBeChecked();
}

const wranglerTab = (page: Page) =>
  page
    .getByRole("tabpanel", { name: "Plugins", exact: true })
    .locator("section")
    .filter({ has: page.getByRole("heading", { name: "Wrangler", exact: true }) });

test("two open vaults are on for wrangler: the top one is used", async ({ page, control }) => {
  await waitForEngineClock(page);
  await openVaultFromTable(page, "staging");
  await control.touchID("approve");
  await main(page).getByRole("button", { name: "Unlock with Touch ID", exact: true }).click();
  await expect(main(page).getByText(/open · \d+:\d{2} left/)).toBeVisible();
  await wranglerIn(page, control, "staging");
  await wranglerIn(page, control, "prod");

  await page.getByRole("link", { name: /^All vaults/ }).click();
  await openVaultFromTable(page, "staging");
  await expect(wranglerTab(page).getByRole("note")).toHaveText("wrangler on this Mac uses vault prod now: it is above this one in All vaults.");
  await shot(page, "vault-order-plugin-note");

  await page.getByRole("link", { name: /^All vaults/ }).click();
  await expect(list(page).getByRole("listitem").filter({ hasText: "prod" })).toContainText("used now by wrangler");
  await shot(page, "vault-order-used");
  await main(page).getByRole("button", { name: "Move staging up", exact: true }).click();
  await expect(list(page).getByRole("listitem").filter({ hasText: "staging" })).toContainText("used now by wrangler");
  await expect(list(page).getByRole("listitem").filter({ hasText: "prod" })).not.toContainText("used now by");
});
