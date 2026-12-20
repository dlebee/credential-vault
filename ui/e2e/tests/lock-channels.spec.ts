import { test, expect, main, openVaultFromTable, waitForEngineClock } from "../helpers/fixtures";
import { shot } from "../helpers/shot";

test.use({ seed: "all-plugins" });

test("lock and see channels refuse", async ({ page, control }) => {
  await waitForEngineClock(page);
  await openVaultFromTable(page, "prod");
  await expect(page.getByRole("heading", { name: "prod", exact: true })).toBeVisible();
  const ch = await control.channel("prod", "kubernetes", "kubectl");
  await shot(page, "lock-channels-open");

  await main(page).getByRole("button", { name: "Lock", exact: true }).click();
  await expect(main(page).getByText("locked", { exact: true })).toBeVisible();
  await shot(page, "lock-channels");

  const result = await channelGet(ch.address);
  expect(result.timedOut, "channel request timed out").toBeFalsy();
  expect(result.closed, result.error || "channel stayed open").toBeTruthy();
});

async function channelGet(address: string): Promise<{ closed: boolean; timedOut: boolean; error?: string }> {
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), 3000);
  try {
    await fetch("http://" + address + "/", { method: "GET", signal: ac.signal });
    return { closed: false, timedOut: false, error: "channel answered the GET" };
  } catch (err) {
    const name = err instanceof Error ? err.name : "";
    if (name === "AbortError") {
      return { closed: false, timedOut: true, error: "timed out" };
    }
    return { closed: true, timedOut: false, error: String(err) };
  } finally {
    clearTimeout(timer);
  }
}
