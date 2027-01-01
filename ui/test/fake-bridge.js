/** In-memory cv.ui.v1 bridge with example data for unit tests. */

function nowMs() {
  return Date.now();
}

function iso(ms) {
  return new Date(ms).toISOString();
}

export const KUBERNETES_VIEW = {
  stack: [
    { status: { level: "ready", text: "kubectl 1.39.2 · kubelogin 0.2.4 · 4 clusters in prod" } },
    {
      table: {
        id: "clusters",
        columns: [
          { id: "cluster", label: "Cluster" },
          { id: "where", label: "Where" },
          { id: "version", label: "Version" },
          { id: "used", label: "Last used" },
        ],
        rows: [
          { id: "aks-prod", cells: { cluster: "aks-prod", where: "Azure · Subscription A · eastus", version: "1.38", used: "2 min ago" } },
          { id: "aks-prod-eu", cells: { cluster: "aks-prod-eu", where: "Azure · Subscription A · westeurope", version: "1.38", used: "1 hour ago" } },
        ],
        select: "many",
        sortable: true,
        searchable: true,
        empty: "No clusters in this vault yet.",
      },
    },
    {
      row: [
        { button: { id: "add-clusters", label: "Add clusters…" } },
        { filePick: { id: "import", label: "Import kubeconfig…", accept: ".yaml" } },
        { button: { id: "remove", label: "Remove", needs: "clusters" } },
      ],
    },
    { copyLine: { value: "export KUBECONFIG=~/.kube/config:~/.cv/exports/kubernetes/kube/config" } },
  ],
};

export const K8S_ADD_VIEW = {
  stack: [
    { heading: { value: "Add clusters to prod", level: 2 } },
    { text: { value: "From the Azure CLI, DigitalOcean and Linode plugins in prod", tone: "muted" } },
    {
      pick: {
        id: "clusters",
        mode: "grouped",
        label: "Clusters",
        groups: [
          {
            label: "Azure · Subscription A",
            options: [
              { value: "aks-staging", label: "aks-staging · eastus · 1.39" },
              { value: "aks-batch", label: "aks-batch · eastus2 · 1.37" },
            ],
          },
        ],
      },
    },
    { button: { id: "cancel-add", label: "Cancel" } },
  ],
};

export const AZURE_VIEW = {
  stack: [
    { status: { level: "ready", text: "Signed in to Azure" } },
    { keyValue: { items: [{ key: "Account", value: "dev@example.com" }, { key: "Tenant", value: "Lab Tenant" }] } },
    { button: { id: "azure-refresh", label: "Sign in again…" } },
  ],
};

export const GH_VIEW = {
  stack: [
    { status: { level: "ready", text: "Signed in to GitHub" } },
    { keyValue: { items: [{ key: "Account", value: "octo-a" }] } },
    { button: { id: "gh-out", label: "Sign out" } },
  ],
};

export const GIT_VIEW = {
  stack: [
    { status: { level: "warning", text: "git config is missing the vault include line", fixId: "git-fix" } },
    {
      tabs: {
        id: "git",
        selected: "hosts",
        tabs: [
          { id: "hosts", label: "Hosts", children: [{ text: { value: "5 hosts · each is a network rule for prod" } }] },
          { id: "keys", label: "Signing keys", children: [{ text: { value: "Keys made in prod." } }] },
          { id: "setup", label: "Setup", children: [{ copyLine: { value: "[include] path = ~/.cv/exports/git/config" } }] },
        ],
      },
    },
  ],
};

export const DO_VIEW = {
  stack: [
    { status: { level: "ready", text: "Signed in to DigitalOcean" } },
    { keyValue: { items: [{ key: "Account", value: "lab@example.com" }] } },
    { button: { id: "do-refresh", label: "Refresh" } },
  ],
};

export const LINODE_VIEW = {
  stack: [
    { status: { level: "warning", text: "Not signed in to Linode in this vault" } },
    { text: { value: "Linode signs in with an API token. Create one in Linode (Profile → API Tokens), then paste it here. It goes straight into prod." } },
    { button: { id: "linode-signin", label: "Sign in with a token…" } },
    { button: { id: "linode-check", label: "Check again" } },
  ],
};

const VIEWS = {
  kubernetes: KUBERNETES_VIEW,
  "azure-cli": AZURE_VIEW,
  "github-cli": GH_VIEW,
  git: GIT_VIEW,
  digitalocean: DO_VIEW,
  linode: LINODE_VIEW,
};

function defaultState() {
  return {
    vaults: [
      { name: "prod", created: iso(nowMs() - 86400000), memoryMB: 2048, cpus: 2, unlockFor: "15m", state: "open", openUntil: iso(nowMs() + 12 * 60 * 1000 + 40 * 1000) },
      { name: "git", created: iso(nowMs() - 86400000), memoryMB: 1024, cpus: 1, unlockFor: "15m", state: "open", openUntil: iso(nowMs() + 118 * 1000) },
      { name: "research", created: iso(nowMs() - 86400000), memoryMB: 2048, cpus: 2, unlockFor: "15m", state: "locked" },
    ],
    plugins: {
      prod: [
        { ID: "kubernetes", Name: "Kubernetes", Version: "0.1.0", Repository: "github.com/dlebee/credential-vault", Path: "plugins/kubernetes" },
        { ID: "azure-cli", Name: "Azure CLI", Version: "0.1.0", Repository: "github.com/dlebee/credential-vault", Path: "plugins/azure-cli" },
        { ID: "github-cli", Name: "GitHub CLI", Version: "0.1.0", Repository: "github.com/dlebee/credential-vault", Path: "plugins/github-cli" },
        { ID: "git", Name: "Git", Version: "0.1.0", Repository: "github.com/dlebee/credential-vault", Path: "plugins/git" },
        { ID: "digitalocean", Name: "DigitalOcean", Version: "0.1.0", Repository: "github.com/dlebee/credential-vault", Path: "plugins/digitalocean" },
        { ID: "linode", Name: "Linode", Version: "0.1.0", Repository: "github.com/dlebee/credential-vault", Path: "plugins/linode" },
      ],
      git: [
        { ID: "github-cli", Name: "GitHub CLI", Version: "0.1.0", Repository: "github.com/dlebee/credential-vault" },
        { ID: "git", Name: "Git", Version: "0.1.0", Repository: "github.com/dlebee/credential-vault" },
      ],
      research: [
        { ID: "azure-cli", Name: "Azure CLI", Version: "0.1.0", Repository: "github.com/dlebee/credential-vault" },
        { ID: "kubernetes", Name: "Kubernetes", Version: "0.1.0", Repository: "github.com/dlebee/credential-vault" },
      ],
    },
    rules: {
      prod: [
        { host: "login.microsoftonline.com:443", vault: "prod", plugins: ["azure-cli"], kind: "fixed", blocked: false, how: "At install" },
        { host: "github.com:443", vault: "prod", plugins: ["github-cli", "git"], kind: "fixed", blocked: false, how: "At install" },
        { host: "gitlab.example.com:443", vault: "prod", plugins: ["git"], kind: "variable", blocked: false, how: "Your value: Git hosts" },
        { host: "aks-prod-dns-1a2b.hcp.eastus.azmk8s.io:443", vault: "prod", plugins: ["kubernetes"], via: ["azure-cli"], kind: "asked", blocked: false, how: "Touch ID, 19 Dec 00:51" },
        { host: "lke-dev-7c1e.us-east.linodelke.net:443", vault: "prod", plugins: ["kubernetes"], kind: "asked", blocked: true, how: "You blocked it, 18 Dec" },
      ],
      git: [],
      research: [],
    },
    setup: true,
    catalog: [
      { id: "kubernetes", name: "Kubernetes", description: "kubectl with your clusters from every cloud plugin in the vault, one kubeconfig on your Mac", repository: "github.com/dlebee/credential-vault", path: "plugins/kubernetes", official: true },
      { id: "azure-cli", name: "Azure CLI", description: "az signed in inside the vault; kubelogin optional for AKS", repository: "github.com/dlebee/credential-vault", path: "plugins/azure-cli", official: true },
      { id: "github-cli", name: "GitHub CLI", description: "gh signed in with a device code; the token stays in the vault", repository: "github.com/dlebee/credential-vault", path: "plugins/github-cli", official: true },
      { id: "git", name: "Git", description: "git over HTTPS with tokens only for your hosts, and commit signing", repository: "github.com/dlebee/credential-vault", path: "plugins/git", official: true },
      { id: "digitalocean", name: "DigitalOcean", description: "doctl, your account and DOKS clusters", repository: "github.com/dlebee/credential-vault", path: "plugins/digitalocean", official: true },
      { id: "linode", name: "Linode", description: "linode-cli, your account and LKE clusters", repository: "github.com/dlebee/credential-vault", path: "plugins/linode", official: true },
    ],
    settings: {
      general: { lockOnSleep: true, maxUnlock: "8h", startAtLogin: true, appearance: "dark", menuBar: true },
      buddy: { show: "always", vaults: "all", size: "normal", keepOpenAdds: "15m", remindBefore: "2m", notify: false },
      catalog: { checkUpdates: "daily", installUpdates: "ask", developerFolder: false },
      integrations: { onePassword: { on: false, account: "" } },
    },
    activity: {
      vault: "prod",
      rules: [
        {
          rule: "aks-prod-dns-1a2b.hcp.eastus.azmk8s.io:443",
          connections: 612,
          bytesIn: 41800000,
          bytesOut: 2900000,
          lastUsed: iso(nowMs()),
          records: [],
        },
      ],
      refused: [{ time: iso(nowMs()), host: "unknown-host.example.net:443", plugin: "kubernetes", daemon: "kubed", count: 1 }],
    },
    audit: [
      { Time: iso(nowMs()), Vault: "prod", Plugin: "", Kind: "vault.unlock", Fields: { what: "Approved: keep prod open 15 more minutes", through: "Touch ID · Mac" } },
      { Time: iso(nowMs() - 60000), Vault: "prod", Plugin: "kubed", Kind: "refused", Fields: { what: "unknown-host.example.net is not in prod's rules", through: "Network" } },
    ],
    views: { ...VIEWS },
    mcp: {
      enabled: true,
      showVaultNames: true,
      apps: [
        { name: "Claude Code", created: iso(nowMs() - 86400000), lastUsed: iso(nowMs() - 120000) },
        { name: "Cursor", created: iso(nowMs() - 7 * 86400000), lastUsed: "" },
      ],
    },
    updateAsks: { newHosts: [], newTools: [] },
    unlock: { ruleFormat: true, moveOffered: false, moveDisabled: false, k: 1, slots: [["touchid"]], methods: [{ id: "touchid", kind: "touchid", inRule: true, usable: true }], otherMethods: false },
    fail: {},
    delay: 0,
  };
}

export function createFakeBridge(overrides = {}) {
  const state = { ...defaultState(), ...overrides };
  const listeners = new Map();
  let gone = false;

  function emit(event, data) {
    for (const fn of listeners.get(event) || []) fn(data);
  }

  const NO_TOUCH =
    "Touch ID isn't available on this Mac: there is no sensor, none is paired, or no fingerprint is set up. Nothing was changed. Choose another unlock method on this page, or set up Touch ID and try again. Your recovery code stays valid.";
  // state.macPassword: undefined is a build without the Mac password
  // method; "available" or "not-available" mirrors the core's check.
  // state.securityKey / state.passkey: undefined is a build without the
  // method; "available", or the reason it cannot be set up now.
  function extraMethod(kind, st) {
    // As the engine: a kind this build has no port for is not listed.
    if (st === undefined) return null;
    if (st === "available") return { kind, built: true, availability: "available" };
    // As the engine: a reason that says this build cannot offer the kind
    // makes it "not built" ("Coming soon"), with the reason as the detail.
    if (/in this build|no relying party/.test(st)) return { kind, built: false, detail: st };
    return { kind, built: true, availability: "not-available", reason: st };
  }
  // The core names every method (from the method itself); the fake does the
  // same, and says which one a request asks by default.
  const KIND_NAMES = { touchid: "Touch ID", macpassword: "Mac password", fido2: "security key", passkey: "iPhone passkey" };
  function withNames(u) {
    if (!u) return u;
    const methods = (u.methods || []).map((m) => ({ ...m, name: m.name || KIND_NAMES[m.kind] || m.kind }));
    let asks = "";
    if ((u.k || 1) === 1) {
      const first = u.primary || ((u.slots || [])[0] || [])[0] || "";
      const m = methods.find((x) => x.id === first);
      asks = m ? m.name : "";
    }
    return { ...u, methods, asks: u.asks !== undefined ? u.asks : asks, kindNames: { ...KIND_NAMES } };
  }
  function setupOptions() {
    const t = state.touchID || "available";
    const pw = state.macPassword ? { kind: "macpassword", built: true, availability: state.macPassword } : { kind: "macpassword", built: false };
    return {
      methods: [{ kind: "touchid", built: true, availability: t }, pw, extraMethod("fido2", state.securityKey), extraMethod("passkey", state.passkey)].filter(Boolean).map((m) => ({ ...m, name: KIND_NAMES[m.kind] })),
      canFinish: t !== "not-available" || state.macPassword === "available" || state.securityKey === "available" || state.passkey === "available",
      pending: !!state.setupPending,
    };
  }

  async function call(cmd, args = {}) {
    if (gone) throw new Error("The bridge is gone");
    if (state.delay) await new Promise((r) => setTimeout(r, state.delay));
    if (state.fail[cmd]) throw new Error(state.fail[cmd]);
    switch (cmd) {
      case "vault.list":
        return { vaults: state.vaults, setup: state.setup !== false, uses: state.uses || [] };
      case "vault.order":
        state.orders = [...(state.orders || []), args.vaults];
        state.vaults = args.vaults.map((n) => state.vaults.find((v) => v.name === n));
        return {};
      case "setup.start":
        state.setup = true;
        return { done: true };
      case "setup.methods":
        return setupOptions();
      case "setup.recovery":
        if (!setupOptions().canFinish) throw new Error(NO_TOUCH);
        state.setupPending = true;
        return setupOptions();
      case "setup.finish":
        if (args.method === "fido2" || args.method === "passkey") {
          const st = args.method === "fido2" ? state.securityKey : state.passkey;
          if (st !== "available") throw new Error("That unlock method isn't available here.");
          if (!state.setupPending) throw new Error("The recovery code waited too long or was not made. Start setup again; it shows a new code.");
          state.setupPending = false;
          state.setup = true;
          return { done: true };
        }
        if (args.method !== "touchid" && !(args.method === "macpassword" && state.macPassword))
          throw new Error("That unlock method isn't available yet. Touch ID is the only one for now.");
        if (!state.setupPending) throw new Error("The recovery code waited too long or was not made. Start setup again; it shows a new code.");
        if (args.method === "touchid" && state.touchID === "not-available") throw new Error(NO_TOUCH);
        if (args.method === "macpassword" && state.macPassword !== "available")
          throw new Error("This Mac has no login password. Set one in System Settings to use the Mac password.");
        state.setupPending = false;
        state.setup = true;
        return { done: true };
      case "vault.create": {
        if (state.setup === false) throw new Error("Finish setup first");
        const name = args.name;
        state.vaults.push({ name, label: args.label || "", created: iso(Date.now()), memoryMB: 2048, cpus: 2, unlockFor: "15m", state: "locked" });
        state.plugins[name] = [];
        state.rules[name] = [];
        emit("vault.changed", { vault: name, state: "locked" });
        return { name, shown: true };
      }
      case "vault.unlock": {
        const v = state.vaults.find((x) => x.name === args.vault);
        if (v) {
          v.state = "open";
          v.openUntil = iso(Date.now() + 15 * 60 * 1000);
        }
        emit("vault.changed", { vault: args.vault, state: "open" });
        return { vault: args.vault, state: "open" };
      }
      case "vault.lock": {
        const v = state.vaults.find((x) => x.name === args.vault);
        if (v) v.state = "locked";
        emit("vault.changed", { vault: args.vault, state: "locked" });
        return { vault: args.vault, state: "locked" };
      }
      case "vault.keepOpen":
        return { vault: args.vault };
      case "vault.configure": {
        const v = state.vaults.find((x) => x.name === args.vault);
        if (!v) throw new Error("no such vault");
        if (args.unlockFor) v.unlockFor = args.unlockFor;
        if (args.memoryMB) v.memoryMB = args.memoryMB;
        if (args.cpus) v.cpus = args.cpus;
        if (typeof args.label === "string") v.label = args.label;
        return {};
      }
      case "vault.destroy":
        state.vaults = state.vaults.filter((x) => x.name !== args.vault);
        emit("vault.changed", { vault: args.vault, state: "destroyed" });
        return { vault: args.vault };
      case "vault.destroyAll":
        state.vaults = [];
        state.setup = false;
        return {};
      case "vault.recover": {
        // Mirrors the core: the new method replaces every other one.
        const m = setupOptions().methods.find((x) => x.kind === args.method);
        if (!m || m.availability !== "available") throw new Error("That unlock method isn't available in this build. Nothing was changed.");
        state.unlock = { ...state.unlock, k: 1, primary: "", slots: [[m.kind]], methods: [{ id: m.kind, kind: m.kind, inRule: true, usable: true }] };
        return { recovered: true, vaults: state.vaults.length };
      }
      case "vault.newRecoveryCode":
        return { shown: true };
      case "unlock.settings":
        return withNames(state.unlock);
      case "unlock.add": {
        // Mirrors the core: refused with its reason, else registered and put
        // in the rule's first slot.
        const why = (state.unlock.enrollable || {})[args.kind];
        if (why === undefined) throw new Error("engine: " + args.kind + " cannot be registered here");
        if (why) throw new Error(args.kind + " cannot be set up on this Mac: " + why);
        const id = args.kind;
        state.unlock = {
          ...state.unlock,
          methods: [...state.unlock.methods, { id, kind: args.kind, inRule: true, usable: true }],
          slots: [[...state.unlock.slots[0], id], ...state.unlock.slots.slice(1)],
        };
        return withNames(state.unlock);
      }
      case "securitykey.add": {
        const n = state.unlock.methods.filter((m) => m.kind === "fido2").length;
        const id = n ? "fido2-" + (n + 1) : "fido2";
        state.unlock = {
          ...state.unlock,
          methods: [...state.unlock.methods, { id, kind: "fido2", inRule: true, usable: true }],
          slots: [[...state.unlock.slots[0], id], ...state.unlock.slots.slice(1)],
        };
        return withNames(state.unlock);
      }
      case "unlock.preferred":
        state.unlock = { ...state.unlock, preferredKey: args.id };
        return withNames(state.unlock);
      case "unlock.remove":
        state.unlock = {
          ...state.unlock,
          methods: state.unlock.methods.filter((m) => m.id !== args.id),
          slots: state.unlock.slots.map((sl) => sl.filter((x) => x !== args.id)),
        };
        return withNames(state.unlock);
      case "unlock.primary":
        state.unlock = { ...state.unlock, primary: args.id || "" };
        return withNames(state.unlock);
      case "unlock.adopt":
        state.unlock = { ...state.unlock, ruleFormat: true, moveOffered: false };
        return withNames(state.unlock);
      case "state.refused":
        return { files: state.refused || ["rules/prod.json"] };
      case "state.trust":
        return { files: 3 };
      case "plugin.catalog":
        return { plugins: state.catalog };
      case "plugin.installed":
        return { plugins: state.plugins[args.vault] || [] };
      case "plugin.plan":
        return {
          planId: "plan-1",
          vault: args.vault,
          id: args.path ? args.path.split("/").pop() : "git",
          name: args.path && args.path.includes("git") && !args.path.includes("github") ? "Git" : args.path ? args.path.split("/").pop() : "Git",
          version: "0.1.0",
          author: "Example",
          repository: "github.com/" + args.owner + "/" + args.repo,
          path: args.path,
          tag: (args.path || "plugins/git") + "/v0.1.0",
          tools: [{ Name: "git", Version: "2.47.1", Range: ">=2.45 <3", Source: "rpm" }],
          optional: state.planOptional || [],
          daemons: [{ Name: "proxy" }, { Name: "agent" }],
          hosts: ["github.com:443", "dev.azure.com:443"],
          dynamic: false,
          variables: [
            {
              Name: "hosts",
              Description: "Git hosts this vault serves",
              Type: "host",
              List: true,
              Choices: ["github.com", "gitlab.com", "bitbucket.org", "dev.azure.com", "*.visualstudio.com"],
              Custom: true,
              Values: ["github.com", "dev.azure.com"],
            },
          ],
          exports: ["config", args.vault + ".gitconfig"],
        };
      case "plugin.install":
        return { vault: args.vault || "research", plugin: "git" };
      case "plugin.remove":
        return { vault: args.vault, plugin: args.plugin };
      case "plugin.checkUpdate":
        if (args.now && state.checkError) throw new Error(state.checkError);
        return { update: !!state.newerRelease };
      case "plugin.update": {
        // As the bridge: an update that asks for anything new changes nothing
        // on the first call and answers with a planId; the second call,
        // with that planId, applies it.
        const asks = {
          newHosts: [],
          newTools: [],
          newToolSources: [],
          newDaemons: [],
          newExports: [],
          newChannels: [],
          openedChannels: [],
          newRuntimes: [],
          newAccepts: [],
          newProvides: [],
          newSources: [],
          dynamic: false,
          ...state.updateAsks,
        };
        const adds = asks.dynamic || Object.values(asks).some((v) => Array.isArray(v) && v.length > 0);
        if (args.planId) {
          if (args.planId !== state.updatePlan) throw new Error("unknown plan");
          state.updatePlan = "";
        } else if (adds) {
          state.updatePlan = "plan-" + args.vault + "-" + args.plugin;
          return { ...asks, updated: false, planId: state.updatePlan, version: "9.9.9" };
        }
        state.updated = (state.updated || []).concat(args.vault + "/" + args.plugin);
        for (const p of state.plugins[args.vault] || []) {
          if (p.ID === args.plugin) delete p.Notice;
        }
        return { ...asks, updated: true };
      }
      case "plugin.updateAll": {
        // As the bridge: the first call shows a list, the second applies it.
        const plugs = (state.plugins[args.vault] || []).filter((p) => (state.newer || []).includes(p.ID));
        const list = (updated) =>
          plugs.map((p) => ({ plugin: p.ID, name: p.Name, from: p.Version, version: "9.9.9", updated, ...(state.batchAsks || {})[p.ID] }));
        if (!args.planId) {
          state.batchPlan = plugs.length ? "batch-1" : "";
          return { planId: state.batchPlan, updates: list(false), failed: [] };
        }
        if (args.planId !== state.batchPlan) throw new Error("unknown plan");
        state.batchPlan = "";
        const bad = state.batchFails || {};
        const res = {
          planId: "",
          updates: list(true).filter((u) => !bad[u.plugin]),
          failed: plugs.filter((p) => bad[p.ID]).map((p) => ({ plugin: p.ID, name: p.Name, error: bad[p.ID] })),
        };
        state.newer = Object.keys(bad);
        return res;
      }
      case "plugin.view":
        return { view: state.views[args.plugin] || { stack: [{ text: { value: "plugin is not running" } }] } };
      case "plugin.event": {
        if (args.plugin === "kubernetes" && args.event && args.event.id === "add-clusters") {
          return { view: K8S_ADD_VIEW };
        }
        if (args.plugin === "linode" && args.event && args.event.id === "linode-signin") {
          return { view: LINODE_VIEW };
        }
        return { view: state.views[args.plugin] };
      }
      case "rules.list":
        return { rules: state.rules[args.vault] || [] };
      case "rules.block": {
        const list = state.rules[args.vault] || [];
        const r = list.find((x) => x.host === args.host);
        if (r) {
          r.blocked = true;
          r.how = "You blocked it";
        }
        return { vault: args.vault, host: args.host };
      }
      case "rules.add": {
        const rule = { host: args.host, vault: args.vault, plugins: [], kind: "manual", manual: true, blocked: false, how: "Touch ID, 24 Dec" };
        if (args.minutes) rule.expiresAt = new Date(Date.now() + args.minutes * 60000).toISOString();
        (state.rules[args.vault] ||= []).push(rule);
        return { rule };
      }
      case "rules.remove":
        state.rules[args.vault] = (state.rules[args.vault] || []).filter((x) => x.host !== args.host);
        return { vault: args.vault, host: args.host };
      case "rules.unblock": {
        const list = state.rules[args.vault] || [];
        const r = list.find((x) => x.host === args.host);
        if (r) r.blocked = false;
        return { vault: args.vault, host: args.host };
      }
      case "activity.network":
        return state.activity;
      case "activity.audit":
        return state.logDamaged ? { entries: state.audit, damaged: state.logDamaged } : { entries: state.audit };
      case "activity.restartLog":
        if (!state.logDamaged) throw new Error("this log is not damaged");
        state.logDamaged = "";
        state.audit = [{ Time: new Date().toISOString(), Vault: args.vault, Plugin: "", Kind: "log.started-over", Fields: {} }];
        return { restarted: true, setAside: "/set-aside" };
      case "settings.get":
        return state.settings;
      case "settings.general":
        state.settings.general = args;
        emit("settings.changed", structuredClone(state.settings));
        return state.settings.general;
      case "settings.buddy":
        state.settings.buddy = args;
        emit("settings.changed", structuredClone(state.settings));
        return state.settings.buddy;
      case "mcp.state":
        return state.mcp;
      case "mcp.setEnabled":
        state.mcp.enabled = !!args.enabled;
        return {};
      case "mcp.setShowVaultNames":
        state.mcp.showVaultNames = !!args.show;
        return {};
      case "mcp.pair": {
        const name = args.name;
        if (!state.mcp.apps.some((a) => a.name === name)) {
          state.mcp.apps.push({ name, created: iso(Date.now()), lastUsed: "" });
        }
        return { shown: true };
      }
      case "mcp.unpair":
        state.mcp.apps = state.mcp.apps.filter((a) => a.name !== args.name);
        return {};
      case "settings.integrations":
        state.settings.integrations = args;
        return state.settings.integrations;
      case "settings.catalog":
        state.settings.catalog = args;
        return state.settings.catalog;
      default:
        throw new Error("unknown command");
    }
  }

  function on(event, fn) {
    if (!listeners.has(event)) listeners.set(event, []);
    listeners.get(event).push(fn);
    return () => {
      listeners.set(
        event,
        (listeners.get(event) || []).filter((x) => x !== fn)
      );
    };
  }

  return {
    call,
    on,
    ready: async () => {},
    close() {
      gone = true;
      emit("bridge.gone", { reason: "The bridge is gone" });
    },
    emit,
    state,
    get gone() {
      return gone;
    },
  };
}
