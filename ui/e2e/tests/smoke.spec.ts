import { test, expect } from "../helpers/fixtures";
import { shot } from "../helpers/shot";

test.use({ seed: "empty" });

test("smoke vault.list over the bridge", async ({ page }) => {
  await expect(page.getByRole("heading", { name: "cv-uitest smoke" })).toBeVisible();
  await expect(page.getByText("vault.list ok")).toBeVisible();
  await expect(page.locator("#result")).toContainText('"ok":true');
  await shot(page, "smoke");
});
