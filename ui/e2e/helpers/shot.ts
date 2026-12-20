import fs from "node:fs";
import path from "node:path";
import type { Page } from "@playwright/test";

const outDir = path.resolve(__dirname, "../out");

export async function shot(page: Page, name: string): Promise<void> {
  fs.mkdirSync(outDir, { recursive: true });
  await page.screenshot({ path: path.join(outDir, `${name}.png`), fullPage: true });
}
