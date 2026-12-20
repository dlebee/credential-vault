import { test, expect } from "../helpers/fixtures";
import { shot } from "../helpers/shot";

test.use({ seed: "two-vaults" });

test("buddy reminder and Keep open", async ({ page, control }) => {
  await page.goto(page.url().split("#")[0] + "#/buddy");
  const buddy = page.getByRole("dialog", { name: "Vault buddy", exact: true });
  await expect(buddy.getByText("prod", { exact: true })).toBeVisible();
  await expect(buddy.getByText(/open · \d+:\d{2} left/)).toBeVisible();
  await expect(buddy.getByRole("button", { name: "Keep open", exact: true })).toHaveCount(0);
  await shot(page, "buddy-open");

  await control.advance("13m");
  await expect(buddy.getByText(/locks in \d+:\d{2}/)).toBeVisible();
  const keep = buddy.getByRole("button", { name: "Keep open", exact: true });
  await expect(keep).toBeVisible();
  await shot(page, "buddy-reminder");

  await control.touchID("approve");
  await keep.click();
  await expect(buddy.getByText(/open · \d+:\d{2} left/)).toBeVisible();
  await expect(buddy.getByRole("button", { name: "Keep open", exact: true })).toHaveCount(0);
  await expect(buddy.getByRole("button", { name: "Lock", exact: true })).toBeVisible();
  const left = await buddy.getByText(/open · (\d+):\d{2} left/).textContent();
  const minutes = Number((left || "").match(/open · (\d+):/)?.[1] || "0");
  expect(minutes).toBeGreaterThan(2);
  const reasons = await control.touchIDReasons();
  expect(reasons.requests.some((r) => /keep vault prod open/i.test(r.reason))).toBeTruthy();
  await shot(page, "buddy-kept-open");
});
