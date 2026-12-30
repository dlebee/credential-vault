import { test as base, expect, type Page } from "@playwright/test";
import { ControlAPI } from "./control";
import { Seed, startUitest, UitestServer } from "./server";

type Fixtures = {
  seed: Seed;
  server: UitestServer;
  control: ControlAPI;
  wsFrames: string[];
};

const framesByPage = new WeakMap<Page, string[]>();

export const test = base.extend<Fixtures>({
  seed: ["empty", { option: true }],
  server: async ({ seed }, use, testInfo) => {
    const server = await startUitest(seed, testInfo.file);
    await use(server);
    await server.kill();
  },
  control: async ({ server }, use) => {
    await use(new ControlAPI(server.url));
  },
  page: async ({ page, server }, use) => {
    const frames: string[] = [];
    framesByPage.set(page, frames);
    page.on("websocket", (ws) => {
      ws.on("framereceived", (frame) => {
        frames.push(String(frame.payload));
      });
      ws.on("framesent", (frame) => {
        frames.push(String(frame.payload));
      });
    });
    await page.goto(server.url + "/");
    await use(page);
  },
  wsFrames: async ({ page }, use) => {
    await use(framesByPage.get(page) ?? []);
  },
});

export { expect };

export function vaultsNav(page: Page) {
  return page.getByRole("navigation", { name: "Vaults", exact: true });
}

export function main(page: Page) {
  return page.getByRole("main");
}

export async function openVaultFromTable(page: Page, name: string): Promise<void> {
  await main(page).getByRole("link", { name, exact: true }).click();
  await expect(page.getByRole("heading", { name, exact: true })).toBeVisible();
}

export async function clickTab(page: Page, name: string): Promise<void> {
  await page.getByRole("tab", { name, exact: true }).click();
}

const catalogNameByDescription: Record<string, string> = {
  "kubectl with your clusters from every cloud plugin in the vault, one kubeconfig on your Mac": "Kubernetes",
  "az signed in inside the vault; kubelogin optional for AKS": "Azure CLI",
  "gh signed in with a device code; the token stays in the vault": "GitHub CLI",
  "git over HTTPS with tokens only for your hosts, and commit signing": "Git",
  "doctl, your account and DOKS clusters": "DigitalOcean",
  "linode-cli, your account and LKE clusters": "Linode",
  "Cloudflare's wrangler on your computer; its login stays in the vault": "Wrangler",
  "SSH keys that stay in the vault, for ssh, git and scp on your computer": "SSH",
  "kvo on your computer and in the vault's shell; its sign-ins stay in the vault": "Kevaso",
  "kvoadm on your computer and in the vault's shell; its administrator sign-ins stay in the vault": "Kevaso Admin",
};

/** Catalog card named by the plugin, matching DCatalog. */
export function catalogCard(page: Page, name: string) {
  return main(page).getByRole("article", { name, exact: true });
}

export function catalogAddLink(page: Page, description: string) {
  const name = catalogNameByDescription[description];
  if (name) {
    return catalogCard(page, name).getByRole("link", { name: "Add to a vault…", exact: true });
  }
  return main(page).getByRole("link", { name: "Add to a vault…", exact: true });
}

export async function waitForEngineClock(page: Page): Promise<void> {
  const nav = vaultsNav(page);
  await expect(page.getByRole("heading", { name: "All vaults", exact: true })).toBeVisible();
  const open = nav.getByText(/\d+:\d{2} left|locks in \d+:\d{2}/);
  if (await open.count()) {
    await expect(nav.getByText("0:00 left", { exact: true })).toHaveCount(0);
  }
}

// addPlugin adds a plugin to vault prod and returns its tab.
export async function addPlugin(page: Page, control: ControlAPI, plugin: string) {
  await page.getByRole("link", { name: "Plugin catalog", exact: true }).click();
  await catalogCard(page, plugin).getByRole("link", { name: "Add to a vault…", exact: true }).click();
  await main(page).getByRole("button", { name: /^prod\b/ }).click();
  await control.touchID("approve");
  await main(page).getByRole("button", { name: "Add with Touch ID", exact: true }).click();
  const tab = page
    .getByRole("tabpanel", { name: "Plugins", exact: true })
    .locator("section")
    .filter({ has: page.getByRole("heading", { name: plugin, exact: true }) });
  await expect(tab).toBeVisible(); // the app opens it when the install is done
  return tab;
}
