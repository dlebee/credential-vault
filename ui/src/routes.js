export const PLUGIN_SCREENS = {
  DP_azure: "azure-cli",
  DP_gh: "github-cli",
  DP_git: "git",
  DP_git_keys: "git",
  DP_git_setup: "git",
  DP_do: "digitalocean",
  DP_linode: "linode",
  DK8sAdd: "kubernetes",
  DSecret: "linode",
};

export function parseRoute(hash) {
  const raw = String(hash || "").replace(/^#/, "") || "/DVaults";
  const parts = raw.split("/").filter(Boolean);
  const screen = parts[0] || "DVaults";
  const vault = parts[1] || "";
  const extra = parts[2] || "";
  return { screen, vault, extra, path: "/" + parts.join("/") };
}

export function href(screen, vault, extra) {
  let h = "#/" + screen;
  if (vault) h += "/" + vault;
  if (extra) h += "/" + extra;
  return h;
}

export function pluginForScreen(screen, extra) {
  if (extra) return extra;
  return PLUGIN_SCREENS[screen] || "";
}

/** Pick the plugin to show: route extra, then the DP_* map if installed, else the vault's first plugin. */
export function resolveSelectedPlugin(route, plugins) {
  const ids = (Array.isArray(plugins) ? plugins : []).map((p) => String((p && (p.id || p.ID)) || "")).filter(Boolean);
  if (route.extra) return route.extra;
  const mapped = PLUGIN_SCREENS[route.screen] || "";
  if (mapped && ids.includes(mapped)) return mapped;
  if (ids.length) return ids[0];
  return mapped;
}
