import { vaultName } from "../format.js";

export function go(hash) {
  location.hash = hash;
  window.dispatchEvent(new HashChangeEvent("hashchange"));
}

export function findVault(vaults, name) {
  if (!name) return null;
  return (vaults || []).find((v) => vaultName(v) === name) || null;
}

export function treeHasSecretPrompt(tree) {
  if (!tree || typeof tree !== "object") return false;
  const text = JSON.stringify(tree);
  return /sign in with a token/i.test(text) || /"kind":"secret"/.test(text);
}

export function secretPromptClick(id) {
  return /token|secret|signin|do-sign-in/i.test(String(id || ""));
}

export async function planPlugin(bridge, args) {
  let variables = args.variables ? { ...args.variables } : undefined;
  for (let i = 0; i < 8; i++) {
    try {
      return await bridge.call("plugin.plan", variables ? { ...args, variables } : args);
    } catch (err) {
      const match = String(err.message || "").match(/variable "([^"]+)" has no value/);
      if (!match) throw err;
      variables = { ...(variables || {}), [match[1]]: [] };
    }
  }
  throw new Error("Could not plan the plugin");
}

export const VAULT_SCREENS = new Set([
  "DVault",
  "DProcesses",
  "DP_azure",
  "DP_gh",
  "DP_git",
  "DP_git_keys",
  "DP_git_setup",
  "DP_do",
  "DP_linode",
  "DK8sAdd",
  "DSecret",
  "DShells",
  "DActivity",
  "DAudit",
  "DRules",
  "DVaultSettings",
]);
