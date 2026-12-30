import { endsIn, ruleHost } from "../src/format.js";
import { setAuthName } from "../src/authname.js";
import { describe, expect, it, beforeEach } from "vitest";
import { mount, text, waitFor } from "./helpers.jsx";
import { createFakeBridge } from "./fake-bridge.js";
import { resetEngineClock } from "../src/format.js";
import { body } from "./shell.js";

beforeEach(() => {
  document.body.innerHTML = "";
  location.hash = "";
  resetEngineClock();
});

describe("screens", () => {
  it("renders All vaults with sidebar, roles and version", async () => {
    const { root } = await mount("#/DVaults");
    expect(text(root)).toContain("All vaults");
    expect(text(root)).toContain("+ New vault");
    expect(text(root)).toContain("prod");
    expect(text(root)).toContain("dev");
    expect(root.querySelector("nav[aria-label='Vaults']")).toBeTruthy();
    expect(root.querySelector("a.top-settings")?.textContent).toContain("Settings");
    expect(root.querySelector("ul.vlist")).toBeTruthy();
    expect(root.querySelector("[aria-label='Filter vaults']")).toBeFalsy();
  });

  it("renders empty vault list", async () => {
    const bridge = createFakeBridge();
    bridge.state.vaults = [];
    const { root } = await mount("#/DVaults", bridge);
    expect(text(root)).toContain("No vaults yet");
    expect(text(root)).toContain("Create your first vault");
  });

  it("shows only loading until the first vault.list", async () => {
    const bridge = createFakeBridge();
    bridge.state.delay = 200;
    bridge.state.vaults = [];
    const pending = mount("#/DVaults", bridge);
    expect(document.body.textContent || "").toMatch(/Loading/);
    expect(document.body.querySelector("nav[aria-label='Vaults']")).toBeFalsy();
    expect(document.body.textContent || "").not.toContain("Keep your CLI logins sealed");
    const { root } = await pending;
    await waitFor(() => text(root).includes("All vaults") && !text(root).includes("Loading"));
    expect(text(root)).toContain("All vaults");
    expect(root.querySelector("nav[aria-label='Vaults']")).toBeTruthy();
  });

  it("shows the setup flow when setup is not done", async () => {
    const bridge = createFakeBridge();
    bridge.state.setup = false;
    bridge.state.vaults = [];
    const { root } = await mount("#/DVaults", bridge);
    expect(text(root)).toContain("Keep your CLI logins sealed");
    expect(text(root)).toContain("Takes about two minutes");
    expect(text(root)).toContain("Get started");
    expect(text(root)).toContain("Recover vaults");
    expect(root.querySelector(".setup-card")).toBeTruthy();
    expect(root.querySelector(".setup-body .lk")).toBeTruthy();
    expect(root.querySelector(".setup-actions")).toBeTruthy();
    expect(root.querySelector("nav[aria-label='Vaults']")).toBeFalsy();
    expect(text(root)).not.toContain("+ New vault");
    const start = [...root.querySelectorAll("button")].find((b) => b.textContent.includes("Get started"));
    start.click();
    await waitFor(() => text(root).includes("Choose how to unlock"));
    [...root.querySelectorAll("button")].find((b) => b.textContent.includes("Use Touch ID")).click();
    await waitFor(() => text(root).includes("You're set up"));
    expect(text(root)).toContain("Create vaults whenever you need them");
    const open = [...root.querySelectorAll("button")].find((b) => b.textContent.includes("Open Vaults"));
    open.click();
    await waitFor(() => text(root).includes("Create your first vault"));
    expect(text(root)).toContain("All vaults");
  });

  it("shows continue in the native window while setup is running", async () => {
    const bridge = createFakeBridge();
    bridge.state.setup = false;
    bridge.state.vaults = [];
    const inner = bridge.call.bind(bridge);
    bridge.call = async (cmd, args = {}) => {
      if (cmd === "setup.recovery") await new Promise((r) => setTimeout(r, 250));
      return inner(cmd, args);
    };
    const { root } = await mount("#/DVaults", bridge);
    const start = [...root.querySelectorAll("button")].find((b) => b.textContent.includes("Get started"));
    start.click();
    await waitFor(() => text(root).includes("Continue in the window that opened"));
    expect(text(root)).toContain("Write down your recovery code");
    await waitFor(() => text(root).includes("Choose how to unlock"));
  });

  it("renders vault plugins tab from the plugin tree", async () => {
    const { root } = await mount("#/DVault/prod");
    await waitFor(() => text(root).includes("kubectl"));
    expect(text(root)).toContain("Plugins");
    expect(text(root)).not.toContain("Shells");
    expect(text(root)).toContain("Activity");
    expect(text(root)).toContain("Rules");
    expect(root.querySelector("[role=tablist][aria-label='prod']")).toBeTruthy();
    expect(text(root)).toContain("Add clusters");
  });

  it("renders locked vault unlock card", async () => {
    const { root } = await mount("#/DVault/research");
    expect(text(root)).toContain("research is locked");
    expect(text(root)).toContain("Unlock with Touch ID");
  });

  it("shows waiting for Touch ID while unlocking", async () => {
    const { root, bridge } = await mount("#/DVault/research");
    bridge.state.delay = 200;
    const btn = [...root.querySelectorAll("button")].find((b) => b.textContent.includes("Unlock with Touch ID"));
    btn.click();
    await waitFor(() => text(root).includes("Waiting for Touch ID"));
    expect(text(root)).toContain("Waiting for Touch ID");
  });

  it("renders plugin screens", async () => {
    for (const [hash, needle] of [
      ["#/DP_azure/prod", "Signed in to Azure"],
      ["#/DP_gh/prod", "Signed in to GitHub"],
      ["#/DP_git/prod", "git config is missing"],
      ["#/DP_do/prod", "Signed in to DigitalOcean"],
      ["#/DP_linode/prod", "Not signed in to Linode"],
    ]) {
      document.body.innerHTML = "";
      const { root } = await mount(hash);
      await waitFor(() => text(root).includes(needle));
      expect(text(root)).toContain(needle);
    }
  });

  it("renders Kubernetes add clusters picker from the plugin tree", async () => {
    const { root } = await mount("#/DK8sAdd/prod");
    await waitFor(() => text(root).includes("Add clusters to prod"));
    expect(text(root)).toContain("Add clusters to prod");
    expect(text(root)).toContain("Azure · Subscription A");
  });

  it("hides the Shells tab until shells exist", async () => {
    const { root } = await mount("#/DVault/prod");
    await waitFor(() => text(root).includes("kubectl"));
    expect(root.querySelector("[role=tablist][aria-label='prod']")?.textContent || "").not.toContain("Shells");
    expect(text(root)).not.toContain("cv shell prod");
  });

  it("renders activity network and audit", async () => {
    const { root } = await mount("#/DActivity/prod");
    await waitFor(() => text(root).includes("Traffic by rule"));
    expect(root.querySelector("[role=tablist][aria-label='Activity']")).toBeTruthy();
    expect(text(root)).toContain("Network");
    expect(text(root)).toContain("Audit");
    document.body.innerHTML = "";
    const again = await mount("#/DAudit/prod");
    await waitFor(() => text(again.root).includes("What happened") || text(again.root).includes("audit log"));
    expect(text(again.root)).toContain("The audit log is kept on this Mac");
  });

  it("shows a damaged activity log with one button that starts a new one", async () => {
    const { root, bridge } = await mount("#/DAudit/prod");
    await waitFor(() => text(root).includes("vault.unlock"));
    expect(text(root)).not.toContain("Start a new activity log");
    bridge.state.logDamaged = "head is not valid JSON";
    bridge.emit("activity.tick", { vault: "prod" });
    await waitFor(() => text(root).includes("Start a new activity log"));
    expect(text(root)).toContain("takes no new entries");
    const button = [...root.querySelectorAll("button")].find((b) => b.textContent.includes("Start a new activity log"));
    button.click();
    await waitFor(() => text(root).includes("log.started-over"));
    await waitFor(() => !text(root).includes("Start a new activity log"));
    expect(bridge.state.logDamaged).toBe("");
  });

  it("says in the vault's header when another program holds one of its ports", async () => {
    const first = await mount("#/DVault/prod");
    await waitFor(() => text(first.root).includes("kubectl"));
    expect(text(first.root)).not.toContain("is held by another program");
    document.body.innerHTML = "";
    const withWarning = createFakeBridge();
    withWarning.state.vaults[0].portWarnings = ["Port 12345 (Kubernetes) is held by another program. Tools using it are not talking to this vault."];
    const { root, bridge } = await mount("#/DVault/prod", withWarning);
    await waitFor(() => text(root).includes("Port 12345 (Kubernetes) is held by another program. Tools using it are not talking to this vault."));
    expect(bridge.state.vaults[0].portWarnings.length).toBe(1);
  });

  it("renders rules with Block and Unblock", async () => {
    const { root, bridge } = await mount("#/DRules/prod");
    await waitFor(() => text(root).includes("rule can't be removed"));
    expect(text(root)).toContain("Block");
    expect(text(root)).toContain("Unblock");
    bridge.state.delay = 200;
    const unblock = [...root.querySelectorAll("button")].find((b) => b.textContent.includes("Unblock"));
    unblock.click();
    await waitFor(() => text(root).includes("waiting for Touch ID") || text(root).includes("Waiting for Touch ID"));
  });

  it("adds a rule for a while and removes it", async () => {
    const { root, bridge } = await mount("#/DRules/prod");
    const button = (label) => [...root.querySelectorAll("button")].find((b) => b.textContent.trim().startsWith(label));
    await waitFor(() => button("Add rule"));
    button("Add rule").click();
    await waitFor(() => root.querySelector("[role=dialog]"));
    const dialog = root.querySelector("[role=dialog]");
    const input = dialog.querySelector("input");
    const add = () => [...dialog.querySelectorAll("button")].find((b) => b.textContent.startsWith("Add"));
    const type = (v) => {
      input.value = v;
      input.dispatchEvent(new Event("input", { bubbles: true }));
    };
    type("10.0.0.1");
    await waitFor(() => text(dialog).includes("IP addresses are not allowed"));
    expect(add().disabled).toBe(true);
    type("https://KV.example.com/secrets");
    await waitFor(() => !add().disabled);
    add().click();
    await waitFor(() => !root.querySelector("[role=dialog]") && text(root).includes("kv.example.com:443"));
    expect(bridge.state.rules.prod.at(-1).host).toBe("kv.example.com:443");
    const row = [...root.querySelectorAll("tr")].find((r) => r.textContent.includes("kv.example.com"));
    expect(row.textContent).toContain("yours");
    expect(row.textContent).toMatch(/ends in (1 h|\d+ min)/);
    [...row.querySelectorAll("button")].find((b) => b.textContent.includes("Remove")).click();
    await waitFor(() => !text(root).includes("kv.example.com"));
  });

  it("reads a typed host", () => {
    expect(ruleHost("a.example.com")).toBe("a.example.com:443");
    expect(ruleHost(" *.Example.com:8443 ")).toBe("*.example.com:8443");
    for (const bad of ["", "localhost", "*", "1.2.3.4", "a.example.com:0", "a.example.com:70000", "a b.com", "*.*.com"]) expect(ruleHost(bad)).toBe("");
    expect(endsIn("2026-12-24T12:00:00Z", Date.parse("2026-12-24T10:30:00Z"))).toBe("ends in 1 h 30 min");
  });

  it("renders vault settings", async () => {
    const { root } = await mount("#/DVaultSettings/prod");
    expect(text(root)).toContain("Unlock for");
    expect(text(root)).toContain("Destroy prod");
    expect(text(root)).not.toContain("Open when a tool needs it");
  });

  it("offers each optional tool at install, unticked, and adds the ticked ones in the same install", async () => {
    const bridge = createFakeBridge();
    bridge.state.planOptional = [{ Name: "kubelogin", Range: ">=0.2.22 <0.3", Description: "Lets kubectl sign in to AKS clusters with your az login" }];
    const calls = [];
    const call = bridge.call.bind(bridge);
    bridge.call = (cmd, args) => {
      calls.push({ cmd, args });
      return call(cmd, args);
    };
    const { root } = await mount("#/DInstall/git", bridge);
    const box = () => root.querySelector("input[type=checkbox][aria-label='Also add kubelogin']");
    await waitFor(() => !!box());
    expect(box()).toBeTruthy();
    expect(box().checked).toBe(false);
    expect(text(root)).toContain("newest within >=0.2.22 <0.3");
    box().click();
    await waitFor(() => box().checked);
    expect(box().checked).toBe(true);
    const add = [...root.querySelectorAll("button")].find((b) => /^(Add with|Unlock .+ and add with)/.test(b.textContent.trim()));
    expect(add).toBeTruthy();
    add.click();
    await waitFor(() => calls.some((c) => c.cmd === "plugin.install"));
    const install = calls.find((c) => c.cmd === "plugin.install");
    expect(install && install.args.optional).toEqual({ kubelogin: true });
  });

  it("leaves optional tools out when none is ticked", async () => {
    const bridge = createFakeBridge();
    bridge.state.planOptional = [{ Name: "kubelogin", Range: ">=0.2.22 <0.3", Description: "x" }];
    const calls = [];
    const call = bridge.call.bind(bridge);
    bridge.call = (cmd, args) => {
      calls.push({ cmd, args });
      return call(cmd, args);
    };
    const { root } = await mount("#/DInstall/git", bridge);
    await waitFor(() => !!root.querySelector("input[aria-label='Also add kubelogin']"));
    const add = [...root.querySelectorAll("button")].find((b) => /^(Add with|Unlock .+ and add with)/.test(b.textContent.trim()));
    add.click();
    await waitFor(() => calls.some((c) => c.cmd === "plugin.install"));
    expect(calls.find((c) => c.cmd === "plugin.install").args.optional).toBeUndefined();
  });

  it("renders catalog and install", async () => {
    const { root } = await mount("#/DCatalog");
    await waitFor(() => text(root).includes("Plugin catalog"));
    expect(text(root)).toContain("Kubernetes");
    expect(text(root)).toContain("Load plugins from a folder");
    document.body.innerHTML = "";
    const empty = createFakeBridge();
    empty.state.catalog = [];
    const emptyMount = await mount("#/DCatalog", empty);
    await waitFor(() => text(emptyMount.root).includes("No plugins in the catalog"));
    expect(text(emptyMount.root)).toContain("No plugins in the catalog");
    document.body.innerHTML = "";
    const failing = createFakeBridge();
    failing.state.fail["plugin.catalog"] = "catalog unavailable";
    const errMount = await mount("#/DCatalog", failing);
    await waitFor(() => text(errMount.root).includes("catalog unavailable"));
    expect(errMount.root.querySelector("[role=alert]")).toBeTruthy();
    document.body.innerHTML = "";
    const inst = await mount("#/DInstall/git");
    await waitFor(() => text(inst.root).includes("Add Git") || text(inst.root).includes("Which vault"));
    expect(text(inst.root)).toContain("Which vault");
    // The button names the method that will be asked (Touch ID here).
    expect([...inst.root.querySelectorAll("button")].some((b) => /^(Add with Touch ID|Unlock .+ and add with Touch ID)$/.test(b.textContent.trim()))).toBe(true);
    document.body.innerHTML = "";
    const needsHosts = createFakeBridge();
    const inner = needsHosts.call.bind(needsHosts);
    needsHosts.call = async (cmd, args = {}) => {
      if (cmd === "plugin.plan" && (!args.variables || !args.variables.hosts)) {
        throw new Error('installer: rules: manifest: variable "hosts" has no value');
      }
      return inner(cmd, args);
    };
    const planned = await mount("#/DInstall/git", needsHosts);
    await waitFor(() => text(planned.root).includes("Add Git") || text(planned.root).includes("Which vault"));
    expect(text(planned.root)).toContain("Git hosts this vault serves");
  });

  it("adds a plugin from a vault's page into that vault, without picking it again", async () => {
    // The vault page's Add plugin carries the vault into the catalog.
    const page = await mount("#/DVault/research");
    await waitFor(() => !!page.root.querySelector("a[href='#/DCatalog/research']"));
    document.body.innerHTML = "";
    // The catalog then adds into that vault.
    const cat = await mount("#/DCatalog/research");
    await waitFor(() => !!cat.root.querySelector("a[href='#/DInstall/git/research']"));
    expect(cat.root.querySelector("a[href='#/DInstall/git/research']").textContent).toContain("Add to research");
    document.body.innerHTML = "";
    // The install page uses it: no picker, the plan is for that vault.
    const bridge = createFakeBridge();
    const planned = [];
    const inner = bridge.call.bind(bridge);
    bridge.call = (cmd, args = {}) => {
      if (cmd === "plugin.plan") planned.push(args.vault);
      return inner(cmd, args);
    };
    const inst = await mount("#/DInstall/git/research", bridge);
    await waitFor(() => !!inst.root.querySelector("[aria-label='Into vault']"));
    expect(text(inst.root)).not.toContain("Which vault");
    expect(inst.root.querySelector("[aria-label='Into vault']").textContent).toContain("research");
    expect(inst.root.querySelector("[aria-label='Into vault']").textContent).toContain("locked · unlocking it adds it");
    expect(planned.length).toBeGreaterThan(0);
    expect(planned.every((v) => v === "research")).toBe(true);
    expect([...inst.root.querySelectorAll("button")].some((b) => /^Unlock research and add with /.test(b.textContent.trim()))).toBe(true);
    document.body.innerHTML = "";
    // From the catalog alone, the picker stays.
    const plain = await mount("#/DInstall/git");
    await waitFor(() => text(plain.root).includes("Which vault"));
    expect(plain.root.querySelector("[aria-label='Into vault']")).toBeNull();
  });

  it("renders general settings tabs", async () => {
    const { root } = await mount("#/DSettings");
    expect(text(root)).toContain("Lock every vault when the Mac sleeps");
    expect(text(root)).not.toContain("Lock every vault when you quit");
    expect(root.querySelector("[role=tablist][aria-label='Settings']")).toBeTruthy();
    document.body.innerHTML = "";
    const buddy = await mount("#/DSetBuddy");
    expect(text(buddy.root)).toContain("Show the buddy");
    expect(text(buddy.root)).toContain("Keep open");
    document.body.innerHTML = "";
    const paired = await mount("#/DSetPaired");
    expect(paired.root.querySelector("[role=switch][aria-label='MCP']")).toBeTruthy();
    expect(text(paired.root)).toContain("MCP is on");
    document.body.innerHTML = "";
    const rec = await mount("#/DSetRecovery");
    expect(text(rec.root)).toContain("Destroy all vaults");
    expect(text(rec.root)).toContain("Recover vaults");
    document.body.innerHTML = "";
    const unset = createFakeBridge();
    unset.state.setup = false;
    unset.state.vaults = [];
    const unsetMount = await mount("#/DSetRecovery", unset);
    expect(text(unsetMount.root)).toContain("Keep your CLI logins sealed");
    document.body.innerHTML = "";
    const about = await mount("#/DSetAbout");
    expect(text(about.root)).toContain("dev · macOS");
    expect(text(about.root)).not.toContain("Check now");
  });

  it("disables Destroy all while setup is not done", async () => {
    const { SettingsRecovery } = await import("../src/screens.jsx");
    const { h, render } = await import("preact");
    const root = document.createElement("div");
    document.body.appendChild(root);
    render(
      h(SettingsRecovery, {
        pending: "",
        shown: false,
        setup: false,
        onRecover() {},
        onNewCode() {},
        onDestroyAll() {},
      }),
      root
    );
    expect(text(root)).toContain("Nothing to destroy yet");
    const btn = [...root.querySelectorAll("button")].find((b) => b.textContent.includes("Destroy all vaults"));
    expect(btn.disabled).toBe(true);
  });

  it("renders recovery native sheet notice", async () => {
    const { root } = await mount("#/DSetRecovery");
    const btn = [...root.querySelectorAll("button")].find((b) => b.textContent.includes("Make a new code"));
    btn.click();
    await waitFor(() => text(root).includes("native sheet"));
    expect(text(root)).toContain("shown in a native sheet");
  });

  it("trusts changed files from the recovery settings", async () => {
    const bridge = createFakeBridge();
    const calls = [];
    const inner = bridge.call.bind(bridge);
    bridge.call = async (cmd, args = {}) => {
      calls.push(cmd);
      return inner(cmd, args);
    };
    const { root } = await mount("#/DSetRecovery", bridge);
    const btn = [...root.querySelectorAll("button")].find((b) => b.textContent.includes("Trust changed files"));
    expect(btn).toBeTruthy();
    btn.click();
    // The files come first; Touch ID only after the person confirms.
    await waitFor(() => text(root).includes("rules/prod.json"));
    expect(calls).not.toContain("state.trust");
    [...root.querySelectorAll("button")].find((b) => b.textContent.includes("Trust these files")).click();
    await waitFor(() => text(root).includes("Trusted 3 files"));
    expect(calls).toContain("state.trust");
  });

  it("does not offer to trust when no file was refused", async () => {
    const bridge = createFakeBridge();
    bridge.state.refused = [];
    const { root } = await mount("#/DSetRecovery", bridge);
    [...root.querySelectorAll("button")].find((b) => b.textContent.includes("Trust changed files")).click();
    await waitFor(() => text(root).includes("No file has been refused"));
    const confirm = [...root.querySelectorAll("button")].find((b) => b.textContent.includes("Trust these files"));
    expect(confirm.disabled).toBe(true);
  });

  it("renders secure prompt wait without a token field", async () => {
    const { root } = await mount("#/DSecret/prod");
    await waitFor(() => text(root).includes("Waiting for the secure prompt") || text(root).includes("Linode"));
    expect(text(root)).toContain("Waiting for the secure prompt");
    expect(root.querySelector("input[type=password]")).toBeFalsy();
  });

  it("shows waiting for the secure prompt after Sign in with a token", async () => {
    const bridge = createFakeBridge();
    const inner = bridge.call.bind(bridge);
    bridge.call = async (cmd, args = {}) => {
      if (cmd === "plugin.event" && args.event && args.event.id === "linode-signin") {
        await new Promise((r) => setTimeout(r, 400));
      }
      return inner(cmd, args);
    };
    const { root } = await mount("#/DP_linode/prod", bridge);
    await waitFor(() => text(root).includes("Sign in with a token"));
    expect(text(root)).not.toContain("Waiting for the secure prompt");
    const btn = [...root.querySelectorAll("button")].find((b) => b.textContent.includes("Sign in with a token"));
    btn.click();
    await waitFor(() => text(root).includes("Waiting for the secure prompt"));
    expect(text(root)).toContain("Waiting for the secure prompt");
    expect(root.querySelector("input[type=password]")).toBeFalsy();
  });

  it("renders the buddy route", async () => {
    const { root } = await mount("#/buddy");
    // One dial per vault, its name and time below, plus Lock all.
    expect(root.querySelectorAll(".dial").length).toBeGreaterThan(1);
    expect(root.querySelector('[aria-label="Lock all"]')).toBeTruthy();
    expect(root.querySelector('[aria-label="Open the app"]')).toBeNull();
    expect(text(root)).toContain("prod");
    expect(root.querySelector(".buddy-x")).toBeFalsy();
  });

  it("shows a clear error when the bridge is gone", async () => {
    const bridge = createFakeBridge();
    const { root } = await mount("#/DVaults", bridge);
    bridge.close();
    await waitFor(() => text(root).includes("The bridge is gone"));
    expect(text(root)).toContain("The bridge is gone");
  });

  it("redraws a plugin.view push after navigation", async () => {
    const { root, bridge } = await mount("#/DVaults");
    location.hash = "#/DVault/prod/azure-cli";
    window.dispatchEvent(new HashChangeEvent("hashchange"));
    await waitFor(() => text(root).includes("Signed in to Azure"));
    bridge.state.views["azure-cli"] = { stack: [{ status: { level: "ready", text: "PUSHED-NEW" } }] };
    bridge.emit("plugin.view", { vault: "prod", plugin: "azure-cli" });
    await waitFor(() => text(root).includes("PUSHED-NEW"));
    expect(text(root)).toContain("PUSHED-NEW");
  });

  it("sorts rules by kind, and by any column on click", async () => {
    const { root } = await mount("#/DRules/prod");
    await waitFor(() => root.querySelectorAll(".rules-table tbody tr").length === 5);
    const hosts = () => [...root.querySelectorAll(".rules-table tbody tr td:first-child")].map((td) => td.textContent.trim());
    // Default: fixed, your value, asked, blocked; host breaks ties.
    expect(hosts()).toEqual([
      "github.com:443",
      "login.microsoftonline.com:443",
      "gitlab.example.com:443",
      "aks-prod-dns-1a2b.hcp.eastus.azmk8s.io:443",
      "lke-dev-7c1e.us-east.linodelke.net:443",
    ]);
    // Added by and Provided by are separate columns: the AKS cluster rule
    // was added by kubernetes and provided by azure-cli.
    const row = [...root.querySelectorAll(".rules-table tbody tr")].find((tr) => tr.textContent.includes("aks-prod-dns"));
    const cells = [...row.querySelectorAll("td")].map((td) => td.textContent.trim());
    expect(cells[1]).toBe("kubernetes");
    expect(cells[2]).toBe("azure-cli");
    const own = [...root.querySelectorAll(".rules-table tbody tr")].find((tr) => tr.textContent.includes("login.microsoftonline.com"));
    expect([...own.querySelectorAll("td")][2].textContent.trim()).toBe("—");
    const header0 = (label) => [...root.querySelectorAll(".rules-table th button")].find((b) => b.textContent.includes(label));
    expect(header0("Added by")).toBeTruthy();
    header0("Provided by").click();
    await waitFor(() => header0("Provided by").closest("th").getAttribute("aria-sort") === "ascending");
    const header = (label) => [...root.querySelectorAll(".rules-table th button")].find((b) => b.textContent.includes(label));
    header("Host").click();
    await waitFor(() => hosts()[0] === "aks-prod-dns-1a2b.hcp.eastus.azmk8s.io:443");
    expect(hosts()[4]).toBe("login.microsoftonline.com:443");
    expect(header("Host").closest("th").getAttribute("aria-sort")).toBe("ascending");
    header("Host").click();
    await waitFor(() => hosts()[0] === "login.microsoftonline.com:443");
    expect(header("Host").closest("th").getAttribute("aria-sort")).toBe("descending");
  });

  it("refreshes Audit on ticks without a loading line or redraw", async () => {
    const { root, bridge } = await mount("#/DAudit/prod");
    await waitFor(() => text(root).includes("vault.unlock"));
    const firstRow = root.querySelector(".tw tbody tr");
    let loadingSeen = false;
    const obs = new MutationObserver(() => {
      if (text(root).includes("Loading…")) loadingSeen = true;
    });
    obs.observe(root, { childList: true, subtree: true, characterData: true });
    for (let i = 0; i < 3; i++) bridge.emit("activity.tick", { vault: "prod" });
    await new Promise((r) => setTimeout(r, 50));
    expect(root.querySelector(".tw tbody tr")).toBe(firstRow);
    bridge.state.audit.unshift({ Time: new Date().toISOString(), Vault: "prod", Plugin: "linode", Kind: "egress.allowed", Fields: { what: "TICK-NEW" } });
    bridge.emit("activity.tick", { vault: "prod" });
    await waitFor(() => text(root).includes("TICK-NEW"));
    obs.disconnect();
    expect(loadingSeen).toBe(false);
    // The older rows are the same elements, moved down, not redrawn.
    expect([...root.querySelectorAll(".tw tbody tr")]).toContain(firstRow);
  });

  it("reloads activity.tick after navigating to Activity", async () => {
    const { root, bridge } = await mount("#/DVaults");
    location.hash = "#/DActivity/prod";
    window.dispatchEvent(new HashChangeEvent("hashchange"));
    await waitFor(() => text(root).includes("Traffic by rule"));
    bridge.state.activity.rules[0].rule = "TICKED-RULE.example:443";
    bridge.emit("activity.tick", { vault: "prod" });
    await waitFor(() => text(root).includes("TICKED-RULE.example:443"));
    expect(text(root)).toContain("TICKED-RULE.example:443");
  });

  it("says when an app asks to keep an open vault open, not to unlock it", async () => {
    const reason = "keep vault “git” open for 5 minutes from now because Claude Code asked: “push the branch”";
    const { root, bridge } = await mount("#/buddy");
    await waitFor(() => !!root.querySelector(".dial"));
    bridge.emit("approval.pending", { vault: "git", app: "Claude Code", reason });
    await waitFor(() => !!root.querySelector(".bud-ask"));
    const bubble = root.querySelector(".bud-ask");
    expect(bubble.textContent).toContain("Claude Code asks to keep git open for 5 minutes");
    expect(bubble.textContent).toContain("“push the branch”");
    expect(bubble.textContent).not.toContain("unlock");
    location.hash = "#/DVaults";
    window.dispatchEvent(new HashChangeEvent("hashchange"));
    await waitFor(() => text(root).includes("Claude Code is asking to keep git open:"));
    bridge.emit("approval.done", { vault: "git" });
  });

  it("shows an app asking to unlock as a bubble, with a question mark on the dial", async () => {
    const { root, bridge } = await mount("#/buddy");
    await waitFor(() => !!root.querySelector(".dial"));
    bridge.emit("approval.pending", {
      vault: "git",
      app: "Claude Code",
      reason: "unlock vault “git” for 7 minutes because Claude Code asked: “push the branch”",
    });
    await waitFor(() => !!root.querySelector(".bud-ask"));
    const bubble = root.querySelector(".bud-ask");
    expect(bubble.textContent).toContain("Claude Code asks to unlock git for 7 minutes");
    expect(bubble.textContent).toContain("“push the branch”");
    // No toast banner inside the buddy window.
    expect(root.querySelector(".toasts .banner")).toBeFalsy();
    const dial = [...root.querySelectorAll(".dial")].find((d) => d.textContent.includes("git"));
    expect(dial.querySelector('.dial-in.ask[aria-label="Asking to unlock git"]')).toBeTruthy();
    expect(dial.querySelector('button[aria-label="Lock"], button[aria-label="Unlock"]')).toBeFalsy();
    bridge.emit("approval.done", { vault: "git" });
    await waitFor(() => !root.querySelector(".bud-ask"));
    expect(root.querySelector(".dial-in.ask")).toBeFalsy();
  });

  it("shows a vault.reminder inside the buddy row, with no separate card", async () => {
    const { root, bridge } = await mount("#/buddy");
    bridge.emit("vault.reminder", { vault: "git" });
    await waitFor(() => !!root.querySelector(".dial.soon"));
    const row = root.querySelector(".dial.soon");
    expect(row?.textContent).toContain("git");
    expect(row?.textContent).toContain("locks in");
    // Locking soon adds Keep open beside the lock, which still locks.
    expect(row?.querySelector('.dial-keep[aria-label="Keep open"]')).toBeTruthy();
    expect(row?.querySelector('.dial-in[aria-label="Lock"]')).toBeTruthy();
    expect(row?.querySelector(".lk.open.soon")).toBeTruthy();
    expect(text(root)).not.toContain("Let it lock");
    expect(text(root)).not.toContain("NaN");
    // The reminder ends when the vault locks.
    const git = bridge.state.vaults.find((v) => v.name === "git");
    git.state = "locked";
    git.openUntil = "";
    bridge.emit("vault.changed", { vault: "git", state: "locked" });
    await waitFor(() => !root.querySelector(".dial.soon"));
    expect(root.querySelector(".dial.soon")).toBeFalsy();
    expect(text(root)).not.toContain("NaN");
  });

  it("defaults #/DVault/git to an installed plugin, not Kubernetes", async () => {
    const { root } = await mount("#/DVault/git");
    await waitFor(() => text(root).includes("GitHub CLI") || text(root).includes("Signed in to GitHub"));
    expect(text(root)).not.toContain("kubectl");
  });

  it("keeps plugin tabs to a name, with the status in the icon's popover", async () => {
    const bridge = createFakeBridge();
    const call = bridge.call.bind(bridge);
    let release;
    const held = new Promise((r) => (release = r));
    bridge.call = async (cmd, args) => {
      if (cmd === "plugin.view" && args.plugin === "azure-cli") await held;
      const res = await call(cmd, args);
      return cmd === "plugin.view" && args.plugin === "linode" ? { view: { status: { level: "error", text: "plugin is not running" } } } : res;
    };
    const { root } = await mount("#/DVault/prod/kubernetes", bridge);
    const wrap = (name) => [...root.querySelectorAll(".plugin-tab-wrap")].find((w) => w.querySelector(".tab-name").textContent === name);
    const said = (name) => root.querySelector("#" + wrap(name).querySelector("a").getAttribute("aria-describedby")).textContent;
    await waitFor(() => wrap("Azure CLI"));
    const icon = () => wrap("Azure CLI").querySelector(".tab-info");
    const pop = () => wrap("Azure CLI").querySelector(".tab-pop");
    const names = () => [...root.querySelectorAll(".plugin-tab")].map((a) => a.querySelector(".tab-name").textContent);
    const before = names();
    expect(icon().className).toContain("loading");
    expect(pop()).toBeNull();
    icon().dispatchEvent(new MouseEvent("mouseenter"));
    await waitFor(pop);
    expect(pop().textContent).toBe("Loading…");
    release();
    await waitFor(() => pop() && pop().textContent.includes("Signed in to Azure"));
    expect(pop().textContent).toBe("ReadySigned in to Azure");
    expect(icon().className).toContain("ready");
    icon().dispatchEvent(new MouseEvent("mouseleave"));
    await waitFor(() => !pop());
    expect(pop()).toBeNull();
    expect(names()).toEqual(before);
    await waitFor(() => said("Linode").includes("not running"));
    expect(said("Linode")).toBe("Error: plugin is not running");
  });

  it("shows a lock in the buddy at once, and no older list after it", async () => {
    const bridge = createFakeBridge();
    const call = bridge.call.bind(bridge);
    const waiting = [];
    let hold = false;
    bridge.call = async (cmd, args) => {
      const res = await call(cmd, args);
      if (hold && cmd === "vault.list") {
        const old = JSON.parse(JSON.stringify(res));
        return new Promise((resolve) => waiting.push(() => resolve(old)));
      }
      return res;
    };
    const { root } = await mount("#/buddy", bridge);
    const open = () => root.querySelectorAll(".dial:not(.locked)").length;
    await waitFor(() => open() > 0);
    const before = open();
    const name = bridge.state.vaults.find((v) => v.state === "open").name;
    hold = true;
    window.dispatchEvent(new Event("focus")); // asks for a list, answered late
    await waitFor(() => waiting.length === 1);
    bridge.emit("vault.changed", { vault: name, state: "locked" });
    await waitFor(() => open() === before - 1);
    waiting[0](); // still says open
    await new Promise((r) => setTimeout(r, 30));
    expect(open()).toBe(before - 1);
  });

  it("shows the DSetBuddy reminder sample", async () => {
    const { root } = await mount("#/DSetBuddy");
    expect(text(root)).toContain("git locks in");
    expect(text(root)).toContain("1:58");
    // The reminder is a bubble beside the buddy, not a separate card.
    const bubble = root.querySelector(".buddy-preview .bud-bubble");
    expect(bubble?.textContent).toContain("git locks in");
    expect(bubble?.textContent).toContain("Keep open");
    expect(text(root)).toContain("a bubble pops out beside the buddy with Keep open");
    expect(text(root)).not.toContain("Keep open adds");
  });

  it("saves the slim size, and the sample and the buddy both follow it", async () => {
    const { root, bridge } = await mount("#/DSetBuddy");
    expect(root.querySelector(".buddy-preview .buddy-wrap.slim")).toBeNull();
    const size = root.querySelector("#buddy-size");
    size.value = "slim";
    size.dispatchEvent(new Event("change", { bubbles: true }));
    await waitFor(() => root.querySelector(".buddy-preview .buddy-wrap.slim"));
    expect(bridge.state.settings.buddy).toMatchObject({ size: "slim", show: "always", remindBefore: "2m" });
    document.body.innerHTML = "";
    const buddy = await mount("#/buddy", bridge);
    await waitFor(() => buddy.root.querySelector(".buddy-wrap.slim"));
  });

  it("turns on 1Password and keeps its account", async () => {
    const { root, bridge } = await mount("#/DSetIntegrations");
    const sw = () => root.querySelector("[role=switch][aria-label='Give secrets to plugins from 1Password']");
    expect(sw().getAttribute("aria-checked")).toBe("false");
    expect(root.querySelector("[aria-label='1Password account']")).toBeNull();
    sw().click();
    await waitFor(() => root.querySelector("[aria-label='1Password account']"));
    const input = root.querySelector("[aria-label='1Password account']");
    input.value = " my-team.1password.com ";
    input.dispatchEvent(new Event("input", { bubbles: true }));
    await waitFor(() => !root.querySelector("form button[type=submit]").disabled);
    root.querySelector("form button[type=submit]").click();
    await waitFor(() => bridge.state.settings.integrations.onePassword.account !== "");
    expect(bridge.state.settings.integrations).toEqual({ onePassword: { on: true, account: "my-team.1password.com" } });
  });

  it("changes the size of a buddy that is already showing", async () => {
    const { root, bridge } = await mount("#/buddy");
    await waitFor(() => root.querySelector(".buddy-wrap"));
    expect(root.querySelector(".buddy-wrap.slim")).toBeNull();
    // The main window saves; the buddy only hears the event.
    await bridge.call("settings.buddy", { ...bridge.state.settings.buddy, size: "slim" });
    await waitFor(() => root.querySelector(".buddy-wrap.slim"));
    await bridge.call("settings.buddy", { ...bridge.state.settings.buddy, size: "normal" });
    await waitFor(() => !root.querySelector(".buddy-wrap.slim"));
  });

  it("shows 12:40 left from the engine clock on the sidebar and the buddy", async () => {
    const bridge = createFakeBridge();
    const openUntil = "2026-12-18T15:12:40.000Z";
    bridge.state.vaults = [
      { name: "prod", created: "2026-12-18T14:00:00.000Z", memoryMB: 2048, cpus: 2, unlockFor: "15m", state: "open", openUntil },
    ];
    const { root } = await mount("#/DVaults", bridge);
    bridge.emit("activity.tick", { vault: "prod", time: "2026-12-18T15:00:00.000Z" });
    await waitFor(() => text(root).includes("12:40 left"));
    const sidebar = root.querySelector("nav[aria-label='Vaults']");
    expect(sidebar?.textContent || "").toContain("12:40 left");
    document.body.innerHTML = "";
    const buddy = await mount("#/buddy", bridge);
    buddy.bridge.emit("activity.tick", { vault: "prod", time: "2026-12-18T15:00:00.000Z" });
    await waitFor(() => text(buddy.root).includes("12:40 left"));
    expect(text(buddy.root)).toContain("prod");
    expect(text(buddy.root)).toContain("12:40 left");
  });

  it("shows locks in 1:58 from the engine clock", async () => {
    const bridge = createFakeBridge();
    const openUntil = "2026-12-18T15:01:58.000Z";
    bridge.state.vaults = [
      { name: "prod", created: "2026-12-18T14:00:00.000Z", memoryMB: 2048, cpus: 2, unlockFor: "15m", state: "open", openUntil },
    ];
    const { root } = await mount("#/DVaults", bridge);
    bridge.emit("activity.tick", { vault: "prod", time: "2026-12-18T15:00:00.000Z" });
    await waitFor(() => text(root).includes("locks in 1:58"));
    const sidebar = root.querySelector("nav[aria-label='Vaults']");
    expect(sidebar?.textContent || "").toContain("locks in 1:58");
    expect(text(root)).toContain("locks in 1:58");
  });

  it("wraps vault and settings content in a tabpanel", async () => {
    const { root } = await mount("#/DVault/prod");
    await waitFor(() => root.querySelector("[role=tabpanel]"));
    const vaultPanel = root.querySelector("[role=tabpanel]");
    expect(vaultPanel).toBeTruthy();
    expect(vaultPanel.getAttribute("aria-labelledby")).toBe("vault-tab-prod-DVault");
    document.body.innerHTML = "";
    const settings = await mount("#/DSettings");
    const panel = settings.root.querySelector("[role=tabpanel]");
    expect(panel).toBeTruthy();
    expect(panel.getAttribute("aria-labelledby")).toBe("settings-tab-DSettings");
  });

  it("does not leak an error from one screen onto another", async () => {
    const bridge = createFakeBridge();
    bridge.state.fail["activity.network"] = "activity failed on prod";
    const { root } = await mount("#/DActivity/prod", bridge);
    await waitFor(() => text(root).includes("activity failed on prod"));
    expect(text(root)).toContain("activity failed on prod");
    location.hash = "#/DCatalog";
    window.dispatchEvent(new HashChangeEvent("hashchange"));
    await waitFor(() => text(root).includes("Plugin catalog"));
    expect(text(root)).not.toContain("activity failed on prod");
  });

  it("does not show the Touch ID indicator when saving settings", async () => {
    const { root, bridge } = await mount("#/DSettings");
    bridge.state.delay = 200;
    const appearance = root.querySelector("#appearance");
    appearance.value = "light";
    appearance.dispatchEvent(new Event("change", { bubbles: true }));
    await waitFor(() => document.documentElement.dataset.theme === "light" || bridge.state.settings.general.appearance === "light");
    expect(text(root)).not.toContain("Waiting for Touch ID");
    const foot = root.querySelector("footer.app-foot");
    expect(foot?.textContent || "").not.toContain("Waiting for Touch ID");
  });

  it("shows No such vault instead of falling back to another vault", async () => {
    const { root } = await mount("#/DVaultSettings/missing");
    await waitFor(() => text(root).includes("No such vault"));
    expect(text(root)).toContain("No such vault");
    expect(text(root)).toContain("All vaults");
    expect(text(root)).not.toContain("Destroy prod");
  });

  it("asks before destroying a vault and then goes to All vaults", async () => {
    const { root, bridge } = await mount("#/DVaultSettings/prod");
    const destroy = [...root.querySelectorAll("button")].find((b) => b.textContent.includes("Destroy"));
    destroy.click();
    await waitFor(() => text(root).includes("Destroy vault prod"));
    expect(bridge.state.vaults.some((v) => v.name === "prod")).toBe(true);
    const confirm = [...root.querySelectorAll("button")].find((b) => b.textContent === "Destroy prod");
    confirm.click();
    await waitFor(() => root.querySelector("h1")?.textContent === "All vaults" && !bridge.state.vaults.some((v) => v.name === "prod"));
    expect(location.hash).toBe("#/DVaults");
  });

  it("calls vault.configure from vault settings selects", async () => {
    const { root, bridge } = await mount("#/DVaultSettings/git");
    const unlock = root.querySelector("#unlock-for");
    expect(unlock.value).toBe("15m");
    const memory = root.querySelector("#memory");
    expect(memory.value).toBe("1024");
    unlock.value = "1h";
    unlock.dispatchEvent(new Event("change", { bubbles: true }));
    await waitFor(() => bridge.state.vaults.find((v) => v.name === "git").unlockFor === "1h");
    memory.value = "2048";
    memory.dispatchEvent(new Event("change", { bubbles: true }));
    await waitFor(() => bridge.state.vaults.find((v) => v.name === "git").memoryMB === 2048);
  });

  it("shows a Go duration unlockFor as the matching select option", async () => {
    const bridge = createFakeBridge();
    const prod = bridge.state.vaults.find((v) => v.name === "prod");
    prod.unlockFor = "1h0m0s";
    prod.memoryMB = 3072;
    prod.cpus = 8;
    const { root } = await mount("#/DVaultSettings/prod", bridge);
    const unlock = root.querySelector("#unlock-for");
    expect(unlock.value).toBe("1h");
    expect(unlock.selectedOptions[0]?.textContent).toContain("1 hour");
    expect(root.querySelector("#memory").value).toBe("3072");
    expect(root.querySelector("#cpus").value).toBe("8");
  });

  it("shows the fingerprint and recovery-code sentences", async () => {
    const bridge = createFakeBridge();
    bridge.state.fail["vault.unlock"] = "sealer: key invalidated because biometric enrolment changed";
    const { root } = await mount("#/DVault/research", bridge);
    const btn = [...root.querySelectorAll("button")].find((b) => b.textContent.includes("Unlock with Touch ID"));
    btn.click();
    await waitFor(() => text(root).includes("Your fingerprints changed"));
    expect(text(root)).toContain("Use Recover vaults with your recovery code");
    expect(root.querySelector("a[href='#/DSetRecovery']")).toBeTruthy();
    document.body.innerHTML = "";
    const wrong = createFakeBridge();
    wrong.state.fail["vault.recover"] = "recovery code is not the one for this Mac";
    const rec = await mount("#/DSetRecovery", wrong);
    const recover = [...rec.root.querySelectorAll("button")].find((b) => b.textContent.includes("Recover vaults"));
    recover.click();
    await waitFor(() => text(rec.root).includes("Choose a new way to unlock"));
    [...rec.root.querySelectorAll("button")].find((b) => b.textContent === "Use Touch ID").click();
    await waitFor(() => text(rec.root).includes("That recovery code does not match this Mac."));
    expect(text(rec.root)).toContain("That recovery code does not match this Mac.");
  });

  const buttonOf = (root, label) => [...root.querySelectorAll("button")].find((b) => b.textContent.trim() === label);

  it("recovers with the method the person picks, after saying what it replaces", async () => {
    const bridge = createFakeBridge({ macPassword: "available" });
    bridge.state.unlock.slots = [["touchid", "fido2"]];
    bridge.state.unlock.methods.push({ id: "fido2", kind: "fido2", label: "Blue key", inRule: true, usable: true });
    const asked = [];
    const inner = bridge.call.bind(bridge);
    bridge.call = (cmd, args) => {
      if (cmd === "vault.recover") asked.push(args);
      return inner(cmd, args);
    };
    const { root } = await mount("#/DSetRecovery", bridge);
    buttonOf(root, "Recover vaults…").click();
    await waitFor(() => text(root).includes("Choose a new way to unlock"));
    expect(text(root)).toContain("It replaces what opens your vaults now: Touch ID, Blue key.");
    expect(asked).toEqual([]);
    // The Mac password warns first, as in setup.
    buttonOf(root, "Use Mac password").click();
    await waitFor(() => text(root).includes("Anyone who knows this Mac's login password"));
    expect(asked).toEqual([]);
    buttonOf(root, "Use Mac password").click();
    await waitFor(() => text(root).includes("Recovered 3 vaults"));
    expect(asked).toEqual([{ method: "macpassword", paced: false }]);
    expect(text(root)).toContain("Mac password is now the only way to unlock.");
    expect(text(root)).not.toContain("Choose a new way to unlock");
  });

  it("recovers with a security key step by step, and says why a step failed", async () => {
    const bridge = createFakeBridge({ securityKey: "available" });
    const { root } = await mount("#/DSetRecovery", bridge);
    buttonOf(root, "Recover vaults…").click();
    await waitFor(() => buttonOf(root, "Use security key"));
    buttonOf(root, "Use security key").click();
    await waitFor(() => text(root).includes("Recover with a security key"));
    const steps = [...root.querySelectorAll("ol li")].map((li) => li.querySelector(".lg-label").textContent);
    expect(steps[0]).toBe("Enter your 12 recovery words");
    expect(steps[1]).toBe("Plug in your security key");
    bridge.state.fail["vault.recover"] = "That recovery code does not match this Mac.";
    buttonOf(root, "Start").click();
    await waitFor(() => buttonOf(root, "Try again"));
    expect(text(root)).toContain("That recovery code does not match this Mac.");
    delete bridge.state.fail["vault.recover"];
    buttonOf(root, "Try again").click();
    await waitFor(() => text(root).includes("Vaults recovered"));
    expect(text(root)).toContain("Recovered 3 vaults. Security key is now the only way to unlock.");
    buttonOf(root, "Finish").click();
    await waitFor(() => !root.querySelector(".um-flow"));
    expect(text(root)).toContain("Recovered 3 vaults");
  });

  it("says on first run that there is nothing to recover yet", async () => {
    const bridge = createFakeBridge({ setup: false, vaults: [] });
    const { root } = await mount("#/DVaults", bridge);
    buttonOf(root, "Recover vaults…").click();
    await waitFor(() => text(root).includes("Nothing to recover on this Mac yet"));
    expect(text(root)).toContain("Copy the .cv folder from your old Mac's home folder first, then open the app again.");
  });

  it("pairs and unpairs an MCP app", async () => {
    const { root, bridge } = await mount("#/DSetPairedApps");
    await waitFor(() => text(root).includes("Claude Code"));
    const pair = [...root.querySelectorAll("button")].find((b) => b.textContent.includes("Pair an app"));
    pair.click();
    await waitFor(() => root.querySelector("[role=dialog][aria-label='Pair an app']"));
    const input = root.querySelector("[role=dialog] input");
    expect(input).toBeTruthy();
    input.value = "Zed";
    input.dispatchEvent(new Event("input", { bubbles: true }));
    input.dispatchEvent(new Event("change", { bubbles: true }));
    const confirm = [...root.querySelectorAll("[role=dialog] button")].find((b) => b.textContent.trim() === "Pair with Touch ID");
    confirm.click();
    await waitFor(() => text(root).includes("native window") && bridge.state.mcp.apps.some((a) => a.name === "Zed"));
    expect(text(root)).toContain("The pairing code is shown in a native window.");
    expect(bridge.state.mcp.apps.some((a) => a.name === "Zed")).toBe(true);
    const row = [...root.querySelectorAll(".mcp-app")].find((r) => r.textContent.includes("Zed"));
    const unpair = [...row.querySelectorAll("button")].find((b) => b.textContent.includes("Unpair"));
    unpair.click();
    await waitFor(() => text(root).includes("Unpair Zed"));
    const go = [...root.querySelectorAll("[role=dialog] button")].find((b) => b.textContent === "Unpair");
    bridge.state.delay = 200;
    go.click();
    await waitFor(() => text(root).includes("Working"));
    expect(text(root)).not.toContain("Waiting for Touch ID");
    await waitFor(() => !bridge.state.mcp.apps.some((a) => a.name === "Zed"));
  });

  it("shows an approval.pending banner until approval.done", async () => {
    const { root, bridge } = await mount("#/DVaults");
    bridge.emit("approval.pending", { vault: "prod", app: "Cursor", reason: "kubectl get pods" });
    await waitFor(() => text(root).includes("Cursor is asking to unlock prod: kubectl get pods"));
    expect(text(root)).toContain("Waiting for Touch ID");
    bridge.emit("approval.done", { vault: "prod" });
    await waitFor(() => !text(root).includes("Cursor is asking to unlock prod"));
    expect(text(root)).not.toContain("Cursor is asking to unlock prod");
  });

  it("shows a vault.reminder banner in the main window", async () => {
    const { root, bridge } = await mount("#/DVaults");
    bridge.emit("vault.reminder", { vault: "git" });
    await waitFor(() => text(root).includes("Lock now"));
    expect(text(root)).toContain("git locks in");
    expect(text(root)).toContain("Keep open");
    const lock = [...root.querySelectorAll("button")].find((b) => b.textContent.includes("Lock now"));
    lock.click();
    await waitFor(() => !text(root).includes("Lock now"));
  });

  it("keeps a vault open for its own window, with no duration from the buddy", async () => {
    const bridge = createFakeBridge();
    bridge.state.settings.buddy.keepOpenAdds = "1h";
    const orig = bridge.call.bind(bridge);
    const sent = [];
    bridge.call = (cmd, args) => {
      if (cmd === "vault.keepOpen") sent.push(args);
      return orig(cmd, args);
    };
    const { root } = await mount("#/buddy", bridge);
    bridge.emit("vault.reminder", { vault: "git" });
    await waitFor(() => !!root.querySelector(".dial.soon"));
    const keep = root.querySelector('.dial.soon [aria-label="Keep open"]');
    expect(keep).toBeTruthy();
    keep.click();
    await waitFor(() => sent.length === 1);
    expect(sent[0]).toEqual({ vault: "git" });
  });

  it("filters the buddy to open vaults when Which vaults says so", async () => {
    const bridge = createFakeBridge();
    bridge.state.settings.buddy.vaults = "open";
    const { root } = await mount("#/buddy", bridge);
    expect(text(root)).toContain("prod");
    expect(text(root)).not.toContain("research");
  });

  it("applies the light appearance", async () => {
    const bridge = createFakeBridge();
    bridge.state.settings.general.appearance = "light";
    await mount("#/DVaults", bridge);
    expect(document.documentElement.dataset.theme).toBe("light");
  });

  it("follows prefers-color-scheme while appearance is system", async () => {
    const listeners = [];
    let light = false;
    const original = window.matchMedia;
    window.matchMedia = (query) => ({
      matches: String(query).includes("prefers-color-scheme: light") ? light : false,
      media: query,
      addEventListener(type, fn) {
        if (type === "change") listeners.push(fn);
      },
      removeEventListener(type, fn) {
        const i = listeners.indexOf(fn);
        if (i >= 0) listeners.splice(i, 1);
      },
    });
    try {
      const bridge = createFakeBridge();
      bridge.state.settings.general.appearance = "system";
      await mount("#/DVaults", bridge);
      expect(document.documentElement.dataset.theme).toBe("dark");
      light = true;
      for (const fn of listeners) fn({ matches: true });
      expect(document.documentElement.dataset.theme).toBe("light");
    } finally {
      window.matchMedia = original;
    }
  });

  it("asks before removing a plugin and shows update hosts before confirming", async () => {
    const bridge = createFakeBridge();
    bridge.state.newerRelease = true;
    const { root } = await mount("#/DVault/prod", bridge);
    await waitFor(() => text(root).includes("Remove"));
    const remove = [...root.querySelectorAll("button")].find((b) => b.textContent === "Remove");
    remove.click();
    await waitFor(() => text(root).includes("Remove kubernetes from prod"));
    const cancel = [...root.querySelectorAll("[role=dialog] button")].find((b) => b.textContent === "Cancel");
    cancel.click();
    await waitFor(() => !text(root).includes("Remove kubernetes from prod"));
    bridge.state.updateAsks = { newHosts: ["new.example.com:443"], newTools: ["stern"] };
    const update = [...root.querySelectorAll("button")].find((b) => b.textContent === "Update");
    update.click();
    await waitFor(() => text(root).includes("new.example.com:443"));
    expect(text(root)).toContain("stern");
    expect(text(root)).toContain("Update kubernetes?");
    expect(text(root)).not.toContain("Updated kubernetes");
    expect(bridge.state.updated || []).toHaveLength(0);
  });

  it.each([
    ["a daemon", { newDaemons: ["relay"] }, "New daemons, which run in the vault: relay"],
    ["a file", { newExports: ["prod/config"] }, "New files it makes on your Mac: ~/.cv/exports/kubernetes/prod/config"],
    ["a channel", { newChannels: ["kubed/raw"] }, "New local ports or sockets: kubed/raw"],
    ["a channel of a new daemon", { newDaemons: ["relay"], newChannels: ["relay/api (TCP port without TLS)"] }, "New local ports or sockets: relay/api (TCP port without TLS)"],
    ["a port that stops using TLS", { openedChannels: ["kubed/api (TCP port without TLS)"] }, "Local ports or sockets made easier to reach: kubed/api (TCP port without TLS)"],
    ["a runtime", { newRuntimes: ["python", "shell"] }, "New runtimes, shared by the tools in the vault: python, shell"],
    ["a call other plugins may answer", { newAccepts: ["cv/kubernetes/v1/clusters"] }, "New calls other plugins may answer for it: cv/kubernetes/v1/clusters"],
    ["a call it answers for another plugin", { newProvides: ["git: cv/git/v1/git-hosts"] }, "New calls it answers for other plugins: git: cv/git/v1/git-hosts"],
    [
      "a tool, with where it comes from",
      { newTools: ["stern", "jq"], newToolSources: [{ name: "stern", source: "pin", url: "https://files.example.com/stern" }, { name: "jq", source: "github:jqlang/jq" }] },
      "New tools: stern from pin (https://files.example.com/stern), jq from github:jqlang/jq",
    ],
    ["a name with something written out", { newExports: ["config<U+202E>fnoc"] }, "New files it makes on your Mac: ~/.cv/exports/kubernetes/config<U+202E>fnoc"],
    ["asking for hosts later", { dynamic: true }, "May ask for your approval to reach more hosts later."],
    [
      "a tool from another source",
      { newSources: [{ name: "kubectl", source: "pin", url: "https://files.example.com/kubectl" }, { name: "k9s", source: "github:acme/k9s" }] },
      "Tools from another source: kubectl from pin (https://files.example.com/kubectl), k9s from github:acme/k9s",
    ],
  ])("shows an update that adds only %s before anything is applied", async (_what, asks, want) => {
    const bridge = createFakeBridge();
    bridge.state.newerRelease = true;
    bridge.state.updateAsks = asks;
    const { root } = await mount("#/DVault/prod", bridge);
    const button = (where) => [...root.querySelectorAll(where + "button")].find((b) => b.textContent.startsWith("Update"));
    await waitFor(() => button(".plugin-box "));
    button(".plugin-box ").click();
    await waitFor(() => text(root).includes("This update asks for:"));
    expect(text(root.querySelector("[role=dialog]"))).toContain(want);
    expect(bridge.state.updated || []).toHaveLength(0);
    button("[role=dialog] ").click();
    await waitFor(() => (bridge.state.updated || []).length);
    expect(bridge.state.updated).toEqual(["prod/kubernetes"]);
  });

  it("shows an app notice on a plugin that needs an update, with an Update button", async () => {
    const bridge = createFakeBridge();
    const msg = "Update Git: this version of Credential Vault needs Git 0.2.0 or newer to set up git on this Mac.";
    bridge.state.plugins.git.find((p) => p.ID === "git").Notice = msg;
    const { root } = await mount("#/DVault/git/git", bridge);
    await waitFor(() => text(root).includes(msg));
    const tab = [...root.querySelectorAll(".plugin-tab")].find((a) => a.textContent.includes("Git") && !a.textContent.includes("GitHub"));
    expect(root.querySelector("#" + tab.getAttribute("aria-describedby")).textContent).toBe("Update needed: " + msg);
    expect(tab?.querySelector(".tab-info.warning")).toBeTruthy();
    const update = [...root.querySelectorAll(".banner button")].find((b) => b.textContent === "Update Git");
    update.click();
    await waitFor(() => !text(root).includes(msg));
    expect(bridge.state.updated).toContain("git/git");
    expect(text(root)).not.toContain("Update needed");
  });

  it("hides catalog Check for updates and Add a repository", async () => {
    const { root } = await mount("#/DCatalog");
    await waitFor(() => text(root).includes("Plugin catalog"));
    expect(text(root)).not.toContain("Check for updates");
    expect(text(root)).not.toContain("Add a repository");
  });
});

describe("all vaults launcher", () => {
  it("opens a vault as soon as it is unlocked", async () => {
    const { root } = await mount("#/DVaults");
    const row = [...root.querySelectorAll("li.vrow")].find((r) => r.textContent.includes("research"));
    expect(row).toBeTruthy();
    const unlock = [...row.querySelectorAll("button")].find((b) => b.textContent.trim() === "Unlock with Touch ID");
    unlock.click();
    await waitFor(() => location.hash.includes("DVault/research"));
    expect(location.hash).toContain("DVault/research");
  });

  it("goes to the vault when Touch ID approves, before the VM has started", async () => {
    const bridge = createFakeBridge();
    const orig = bridge.call.bind(bridge);
    let release;
    bridge.call = (cmd, args) => {
      if (cmd === "vault.unlock") {
        // The engine reports the vault open, then keeps starting it.
        bridge.emit("vault.changed", { vault: args.vault, state: "open" });
        return new Promise((r) => (release = r)).then(() => orig(cmd, args));
      }
      return orig(cmd, args);
    };
    const { root } = await mount("#/DVaults", bridge);
    const row = [...root.querySelectorAll("li.vrow")].find((r) => r.textContent.includes("research"));
    [...row.querySelectorAll("button")].find((b) => b.textContent.trim() === "Unlock with Touch ID").click();
    await waitFor(() => location.hash.includes("DVault/research"));
    expect(location.hash).toContain("DVault/research");
    release();
  });

  it("shows an unlock that fails after Touch ID on the vault page", async () => {
    const bridge = createFakeBridge();
    const orig = bridge.call.bind(bridge);
    let fail;
    bridge.call = (cmd, args) => {
      if (cmd === "vault.unlock") {
        bridge.emit("vault.changed", { vault: args.vault, state: "open" });
        return new Promise((_, rej) => (fail = rej));
      }
      return orig(cmd, args);
    };
    const { root } = await mount("#/DVaults", bridge);
    const row = [...root.querySelectorAll("li.vrow")].find((r) => r.textContent.includes("research"));
    [...row.querySelectorAll("button")].find((b) => b.textContent.trim() === "Unlock with Touch ID").click();
    await waitFor(() => location.hash.includes("DVault/research"));
    fail(new Error("rules/research.json was changed outside Credential Vault, so it is not used"));
    await waitFor(() => text(root).includes("rules/research.json was changed outside Credential Vault"));
  });

  it("offers Open and Lock on an open vault", async () => {
    const { root } = await mount("#/DVaults");
    const row = [...root.querySelectorAll("li.vrow")].find((r) => r.textContent.includes("prod"));
    const labels = [...row.querySelectorAll("a.btn, button")].map((el) => el.textContent.trim());
    expect(labels).toContain("Open");
    expect(labels).toContain("Lock");
  });
});

describe("new vault name", () => {
  it("turns typed text into a vault name", async () => {
    const { vaultSlug } = await import("../src/format.js");
    const { validVaultName } = await import("../src/screens.jsx");
    expect(vaultSlug("Dev")).toBe("dev");
    expect(vaultSlug("My Prod_EU!")).toBe("my-prod-eu");
    expect(vaultSlug("a".repeat(40)).length).toBe(32);
    expect(validVaultName("dev")).toBe(true);
    expect(validVaultName("prod-eu")).toBe(true);
    expect(validVaultName("")).toBe(false);
    expect(validVaultName("1dev")).toBe(false);
    expect(validVaultName("dev-")).toBe(false);
  });

  it("maps engine errors to plain sentences", async () => {
    const { plainError } = await import("../src/errors.js");
    expect(plainError("invalid vault name")).toMatch(/lowercase letters/);
    expect(plainError("vaults: setup: vault already exists")).toBe("Setup is already done on this Mac.");
    expect(plainError("vaults: create: vault already exists")).toBe("A vault with that name already exists.");
  });
});

describe("unlock window choices", () => {
  it("offers 1 minute to 2 hours", async () => {
    const { UNLOCK_FOR_OPTIONS } = await import("../src/screens.jsx");
    const { normalizeDuration } = await import("../src/errors.js");
    expect(UNLOCK_FOR_OPTIONS.map((o) => o.value)).toEqual([
      "1m", "2m", "3m", "4m", "5m", "7m", "10m", "15m", "20m", "25m", "30m", "1h", "90m", "2h",
    ]);
    expect(normalizeDuration("1h30m0s")).toBe("90m");
    expect(normalizeDuration("2h0m0s")).toBe("2h");
  });
});

describe("buddy double press", () => {
  it("sends one unlock and disables the buttons while it runs", async () => {
    const bridge = createFakeBridge();
    const orig = bridge.call.bind(bridge);
    let unlocks = 0;
    let release;
    const gate = new Promise((r) => (release = r));
    bridge.call = (cmd, args) => {
      if (cmd === "vault.unlock") {
        unlocks++;
        return gate.then(() => orig(cmd, args));
      }
      return orig(cmd, args);
    };
    const { root } = await mount("#/buddy", bridge);
    const unlock = root.querySelector('.dial [aria-label="Unlock"]');
    expect(unlock).toBeTruthy();
    unlock.click();
    unlock.click();
    await waitFor(() => !!root.querySelector(".dial-in.wait"));
    expect(root.querySelector(".dial-in.wait")).toBeTruthy();
    const live = [...root.querySelectorAll(".dial button")];
    expect(live.length).toBeGreaterThan(0);
    expect(live.every((b) => b.disabled)).toBe(true);
    release();
    await waitFor(() => !root.querySelector(".dial-in.wait"));
    expect(unlocks).toBe(1);
  });
});

describe("install progress", () => {
  it("does not say it waits for a person while it downloads", async () => {
    const { render, h } = await import("preact");
    const { Shell } = await import("../src/ui.jsx");
    const root = document.createElement("div");
    render(h(Shell, { route: { screen: "DVaults" }, vaults: [], now: 0, doing: "Downloading…" }), root);
    expect(text(root.querySelector(".app-foot"))).toContain("Downloading…");
    expect(root.querySelector(".touch-wait")).toBeNull();
  });

  it("shows the download bar, then Touch ID, then the copy into the vault", async () => {
    const { render, h } = await import("preact");
    const { InstallProgress } = await import("../src/screens.jsx");
    const root = document.createElement("div");
    document.body.appendChild(root);
    render(h(InstallProgress, { progress: { phase: "download", item: "azure-cli.rpm", done: 26214400, total: 52428800 } }), root);
    expect(text(root)).toContain("Downloading azure-cli.rpm · 25.0 MB of 50.0 MB");
    expect(text(root)).not.toContain("Touch ID");
    const bar = root.querySelector("progress");
    expect(bar.max).toBe(52428800);
    expect(bar.value).toBe(26214400);
    // No method known (the name is reset): the neutral word.
    setAuthName("");
    render(h(InstallProgress, { progress: { phase: "approve" } }), root);
    expect(text(root)).toContain("Downloads done and checked. Waiting for authentication");
    render(h(InstallProgress, { progress: { phase: "transfer" } }), root);
    expect(text(root)).toContain("Installing in the vault");
    render(h(InstallProgress, { progress: null, fallback: "Preparing the install…" }), root);
    expect(text(root)).toContain("Preparing the install");
  });
});

describe("audit detail", () => {
  it("writes one short line, never raw JSON", async () => {
    const { auditDetail } = await import("../src/screens.jsx");
    expect(auditDetail({ for: "5m0s" })).toBe("for 5m0s");
    expect(auditDetail({ what: "Unlocked prod", through: "Touch ID" })).toBe("Unlocked prod · through Touch ID");
    expect(auditDetail({ name: "kube/config", size: "75" })).toBe("name kube/config · size 75");
    expect(auditDetail({})).toBe("");
    expect(auditDetail(null)).toBe("");
    expect(auditDetail({ cause: "user" })).not.toContain("{");
  });
});

describe("vault display name", () => {
  it("derives a key from a display name", async () => {
    const { vaultKey, vaultLabel } = await import("../src/format.js");
    expect(vaultKey("Work vault")).toBe("work-vault");
    expect(vaultKey("Prod (EU) 2")).toBe("prod-eu-2");
    expect(vaultKey("Équipe ça")).toBe("equipe-ca");
    expect(vaultKey("42 things")).toBe("things");
    expect(vaultLabel({ name: "dev", label: "My dev" })).toBe("My dev");
    expect(vaultLabel({ name: "dev" })).toBe("dev");
  });

  it("shows the display name and saves a new one from Settings without Touch ID", async () => {
    const bridge = createFakeBridge();
    bridge.state.vaults.find((v) => v.name === "prod").label = "Production";
    const sent = [];
    const orig = bridge.call.bind(bridge);
    bridge.call = (cmd, args) => {
      sent.push([cmd, args]);
      return orig(cmd, args);
    };
    const { root } = await mount("#/DVaultSettings/prod", bridge);
    const sidebar = root.querySelector("nav[aria-label='Vaults']");
    expect(sidebar?.textContent || "").toContain("Production");
    expect(root.querySelector("h1")?.textContent).toContain("Production");
    expect(root.querySelector(".vault-key")?.textContent).toBe("prod");
    const input = [...root.querySelectorAll("input")].find((i) => i.value === "Production");
    expect(input).toBeTruthy();
    input.value = "Work vault";
    input.dispatchEvent(new Event("input", { bubbles: true }));
    await waitFor(() => [...root.querySelectorAll("button")].some((b) => b.textContent === "Save" && !b.disabled));
    [...root.querySelectorAll("button")].find((b) => b.textContent === "Save").click();
    await waitFor(() => sent.some(([c, a]) => c === "vault.configure" && a.label === "Work vault"));
    const call = sent.find(([c, a]) => c === "vault.configure" && a.label === "Work vault");
    expect(call[1]).toEqual({ vault: "prod", label: "Work vault" });
    await waitFor(() => (root.querySelector("h1")?.textContent || "").includes("Work vault"));
    expect(root.querySelector("h1")?.textContent).toContain("Work vault");
    expect(text(root)).not.toContain("Waiting for Touch ID");
  });
});

describe("vault ring", () => {
  it("fills against the vault's own unlock window", async () => {
    const { ringFraction, durationMs } = await import("../src/format.js");
    const now = Date.parse("2026-12-20T08:00:00Z");
    const at = (ms) => new Date(now + ms).toISOString();
    expect(durationMs("5m0s")).toBe(300000);
    expect(durationMs("1h30m0s")).toBe(5400000);
    // A fresh 5-minute unlock is a full ring, not a third of one.
    expect(ringFraction({ state: "open", unlockFor: "5m0s", openUntil: at(293000) }, now)).toBeGreaterThan(0.97);
    expect(ringFraction({ state: "open", unlockFor: "5m0s", openUntil: at(150000) }, now)).toBeCloseTo(0.5, 2);
    expect(ringFraction({ state: "open", unlockFor: "1m0s", openUntil: at(3600000) }, now)).toBe(1);
    expect(ringFraction({ state: "locked", unlockFor: "5m0s" }, now)).toBe(0);
  });
});

describe("locking soon", () => {
  it("starts at 20% of the window left, never under 30 seconds", async () => {
    const { vaultLockingSoon } = await import("../src/format.js");
    const now = Date.parse("2026-12-20T08:00:00Z");
    const v = (window, leftMs) => ({ state: "open", unlockFor: window, openUntil: new Date(now + leftMs).toISOString() });
    expect(vaultLockingSoon(v("5m0s", 61000), now)).toBe(false);
    expect(vaultLockingSoon(v("5m0s", 59000), now)).toBe(true);
    expect(vaultLockingSoon(v("1m0s", 31000), now)).toBe(false);
    expect(vaultLockingSoon(v("1m0s", 29000), now)).toBe(true);
    expect(vaultLockingSoon(v("1h0m0s", 11 * 60000), now)).toBe(true);
    expect(vaultLockingSoon({ state: "locked", unlockFor: "5m0s" }, now)).toBe(false);
  });
});

describe("plugin box", () => {
  it("keeps its screen while it reloads, with no loading flash", async () => {
    const bridge = createFakeBridge();
    const { root } = await mount("#/DVault/prod", bridge);
    await waitFor(() => text(root).includes("kubectl"));
    const before = text(root);
    expect(before).toContain("kubectl");
    bridge.state.delay = 150;
    bridge.emit("plugin.view", { vault: "prod", plugin: "kubernetes" });
    bridge.emit("plugin.view", { vault: "prod", plugin: "azure-cli" });
    for (let i = 0; i < 5; i++) {
      await new Promise((r) => setTimeout(r, 25));
      expect(text(root)).toContain("kubectl");
      expect(text(root)).not.toMatch(/Loading/);
    }
  });
});

describe("device code countdown", () => {
  it("shows the next check and the expiry, and rolls the check forward", async () => {
    const { render, h } = await import("preact");
    const { WaitCountdown } = await import("../src/components/components.jsx");
    const { validateTree } = await import("../src/validate.js");
    const root = document.createElement("div");
    document.body.appendChild(root);
    const t0 = Date.parse("2026-12-20T08:00:00Z");
    const props = { expiresAt: "2026-12-20T08:15:00Z", nextCheckAt: "2026-12-20T08:00:05Z", every: 5 };
    render(h(WaitCountdown, { ...props, now: t0 + 1000 }), root);
    expect(text(root)).toContain("next check in 4s");
    expect(text(root)).toContain("expires in 14:59");
    // A due check rolls forward by the interval.
    render(h(WaitCountdown, { ...props, now: t0 + 7000 }), root);
    expect(text(root)).toContain("next check in 3s");
    render(h(WaitCountdown, { ...props, now: t0 + 16 * 60 * 1000 }), root);
    expect(text(root)).toContain("The code expired");
    expect(validateTree({ deviceCode: { url: "https://github.com/login/device", code: "AB12-CD34", ...props } }).ok).toBe(true);
    expect(validateTree({ deviceCode: { url: "https://github.com/login/device", code: "X", every: 0 } }).ok).toBe(false);
    expect(validateTree({ deviceCode: { url: "https://github.com/login/device", code: "X", expiresAt: "soon" } }).ok).toBe(false);
  });
});

describe("wait timers by default", () => {
  it("a device code with no timing still counts down; the token wait shows its expiry", async () => {
    const { render, h } = await import("preact");
    const { DeviceCode, SecretWait } = await import("../src/components/components.jsx");
    const root = document.createElement("div");
    document.body.appendChild(root);
    render(h(DeviceCode, { url: "https://microsoft.com/devicelogin", code: "ABCD1234" }), root);
    expect(text(root)).toMatch(/next check in [1-5]s/);
    expect(text(root)).toMatch(/expires in 1[45]:\d\d/);
    render(h(SecretWait, {}), root);
    expect(text(root)).toContain("Waiting for the secure prompt");
    expect(text(root)).toMatch(/expires in (10|9):\d\d/);
  });
});


describe("buddy dials", () => {
  it("clears the main window's reminder once the vault is kept open elsewhere", async () => {
    const { root, bridge } = await mount("#/DVault/git");
    bridge.emit("vault.reminder", { vault: "git" });
    await waitFor(() => text(root.querySelector(".toasts")).includes("git"));
    expect(text(root.querySelector(".toasts"))).toContain("git");
    // Kept open from the buddy: the engine reports a new lock time.
    const git = bridge.state.vaults.find((v) => v.name === "git");
    git.openUntil = new Date(Date.now() + 15 * 60 * 1000).toISOString();
    bridge.emit("vault.changed", { vault: "git", state: "open" });
    await waitFor(() => !text(root.querySelector(".toasts")).includes("git"));
    expect(text(root.querySelector(".toasts"))).not.toContain("git");
  });

  it("pops a bubble with Keep open for the vault about to lock, and × waves it off", async () => {
    const posted = [];
    window.webkit = { messageHandlers: { external: { postMessage: (m) => posted.push(body(m)) } } };
    try {
      const { root, bridge } = await mount("#/buddy");
      bridge.emit("vault.reminder", { vault: "git" });
      await waitFor(() => !!root.querySelector(".bud-bubble"));
      const bubble = root.querySelector(".bud-bubble");
      expect(bubble.textContent).toContain("git locks in");
      expect(bubble.textContent).toContain("Keep open");
      // The app opens it toward the side with room.
      window.__cvBuddySide("left");
      await waitFor(() => !!root.querySelector(".buddy-wrap.side-left"));
      expect(root.querySelector(".buddy-wrap.side-left .bud-bubble.to-right")).toBeTruthy();
      root.querySelector('.bud-bubble [aria-label="Let it lock"]').click();
      await waitFor(() => !root.querySelector(".bud-bubble"));
      expect(root.querySelector(".bud-bubble")).toBeFalsy();
      // The dial still offers Keep open.
      expect(root.querySelector('.dial.soon [aria-label="Keep open"]')).toBeTruthy();
    } finally {
      delete window.webkit;
    }
  });

  it("does nothing on right-click: no menu, and it does not hide", async () => {
    const posted = [];
    window.webkit = { messageHandlers: { external: { postMessage: (m) => posted.push(body(m)) } } };
    try {
      const { root } = await mount("#/buddy");
      const card = root.querySelector(".buddy.bud");
      const ev = new MouseEvent("contextmenu", { bubbles: true, cancelable: true });
      card.dispatchEvent(ev);
      expect(ev.defaultPrevented).toBe(true);
      expect(posted).not.toContain("hideBuddy");
    } finally {
      delete window.webkit;
    }
  });


  it("shows a vault open as soon as vault.changed says so, before unlock returns", async () => {
    const bridge = createFakeBridge();
    const orig = bridge.call.bind(bridge);
    let release;
    const gate = new Promise((r) => (release = r));
    bridge.call = (cmd, args) => (cmd === "vault.unlock" ? gate.then(() => orig(cmd, args)) : orig(cmd, args));
    const { root } = await mount("#/buddy", bridge);
    const dial = [...root.querySelectorAll(".dial")].find((d) => d.querySelector('[aria-label="Unlock"]'));
    const name = dial.querySelector(".dial-name").textContent.trim();
    dial.querySelector('[aria-label="Unlock"]').click();
    await waitFor(() => !!root.querySelector(".dial-in.wait"));
    // Touch ID passed: the engine reports the vault open while the call is still running.
    const v = bridge.state.vaults.find((x) => x.name === name);
    v.state = "open";
    v.openUntil = new Date(Date.now() + 10 * 60 * 1000).toISOString();
    bridge.emit("vault.changed", { vault: name, state: "open" });
    await waitFor(() => !root.querySelector(".dial-in.wait"));
    const now = [...root.querySelectorAll(".dial")].find((d) => d.querySelector(".dial-name").textContent.trim() === name);
    expect(now.classList.contains("locked")).toBe(false);
    expect(now.querySelector('[aria-label="Lock"]').disabled).toBe(false);
    release();
  });

  it("locks every open vault from the key button", async () => {
    const bridge = createFakeBridge();
    const orig = bridge.call.bind(bridge);
    const locked = [];
    bridge.call = (cmd, args) => {
      if (cmd === "vault.lock") locked.push(args.vault);
      return orig(cmd, args);
    };
    bridge.state.vaults.forEach((v) => {
      v.state = "open";
      v.openUntil = new Date(Date.now() + 10 * 60 * 1000).toISOString();
    });
    const { root } = await mount("#/buddy", bridge);
    const open = bridge.state.vaults.map((v) => v.name);
    expect(open.length).toBeGreaterThan(1);
    root.querySelector('[aria-label="Lock all"]').click();
    await waitFor(() => locked.length >= open.length);
    expect([...locked].sort()).toEqual([...open].sort());
  });
});

describe("new vault dialog", () => {
  const openDialog = async (root) => {
    const btn = [...root.querySelectorAll("button")].find((b) => b.textContent.trim() === "+ New vault");
    btn.click();
    await waitFor(() => !!root.querySelector('[role="dialog"][aria-label="New vault"]'));
    return root.querySelector('[role="dialog"][aria-label="New vault"]');
  };
  const typeName = (dialog, value) => {
    const input = dialog.querySelector("input");
    input.value = value;
    input.dispatchEvent(new Event("input", { bubbles: true }));
  };

  it("closes on Cancel and on Escape, creates nothing, and reopens clean", async () => {
    const bridge = createFakeBridge();
    const orig = bridge.call.bind(bridge);
    const creates = [];
    bridge.call = (cmd, args) => {
      if (cmd === "vault.create") creates.push(args);
      return orig(cmd, args);
    };
    const { root } = await mount("#/DVaults", bridge);

    let dialog = await openDialog(root);
    typeName(dialog, "Scratch Vault");
    await waitFor(() => dialog.querySelectorAll("input")[1].value === "scratch-vault");
    [...dialog.querySelectorAll("button")].find((b) => b.textContent.trim() === "Cancel").click();
    await waitFor(() => !root.querySelector('[aria-label="New vault"][role="dialog"]'));
    expect(root.querySelector('[aria-label="New vault"][role="dialog"]')).toBeFalsy();

    dialog = await openDialog(root);
    // Reopened clean: no name left from the cancelled attempt.
    expect(dialog.querySelectorAll("input")[0].value).toBe("");
    expect(dialog.querySelectorAll("input")[1].value).toBe("");
    window.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape" }));
    await waitFor(() => !root.querySelector('[aria-label="New vault"][role="dialog"]'));
    expect(root.querySelector('[aria-label="New vault"][role="dialog"]')).toBeFalsy();
    expect(creates).toHaveLength(0);
  });
});
