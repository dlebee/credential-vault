import { defineConfig } from "@playwright/test";
import os from "node:os";
import path from "node:path";

const viewport = { width: 1280, height: 800 };
const workers = Math.min(6, Math.max(4, os.cpus().length - 2));

export default defineConfig({
  testDir: "./tests",
  fullyParallel: true,
  workers,
  timeout: 120_000,
  expect: { timeout: 15_000 },
  forbidOnly: !!process.env.CI,
  retries: 0,
  reporter: [["list"]],
  outputDir: "./out/playwright",
  globalSetup: "./global-setup.ts",
  use: {
    headless: true,
    viewport,
    screenshot: "off",
    video: "off",
    trace: "off",
    ignoreHTTPSErrors: true,
  },
  projects: [
    {
      name: "webkit",
      use: { browserName: "webkit", headless: true, viewport },
    },
    {
      name: "chromium",
      use: { browserName: "chromium", headless: true, viewport },
    },
  ],
  metadata: {
    screensDir: path.resolve(__dirname, "../../docs/rewrite/screens"),
  },
});
