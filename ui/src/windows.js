/**
 * The Windows app's side of the page. The page's words are written for a Mac;
 * there they are read out for a PC, in one place, just before they are drawn.
 * Nothing here runs on a Mac.
 */

import { Fragment, options } from "preact";
import { onWindows, shellPost } from "./shell.js";

// Longer phrases come first.
const WORDS = [
  ["The Secure Enclave on this Mac reported an error", "Windows Hello reported an error"],
  ["the Secure Enclave reported an error: Windows Hello: ", "Windows Hello: "],
  ["Touch ID isn't available on this Mac: there is no sensor, none is paired, or no fingerprint is set up", "Windows Hello isn't available on this PC: it is not set up"],
  ["Not available on this Mac right now: no sensor, none paired (a closed lid or a keyboard without Touch ID), or no fingerprint set up.", "Not available on this PC right now: set up Windows Hello in Settings, Accounts, Sign-in options."],
  ["Locked after too many tries. Unlock your Mac with its password, then try again.", "Locked after too many tries. Sign in to Windows with your PIN or password, then try again."],
  ["Needs this Mac and one of its enrolled fingerprints. The key is made in the Secure Enclave and cannot be copied off this Mac.", "Needs this PC and your face, fingerprint or Windows Hello PIN. Windows keeps the key in this PC's security chip (TPM) when it has one."],
  ["Your fingerprints changed, so Touch ID can no longer open your vaults.", "Windows Hello was set up again, so it can no longer open your vaults."],
  ["Your fingerprint on this Mac", "Your face, fingerprint or PIN on this PC"],
  ["touch it, or hold it near the Mac", "touch it when Windows asks"],
  ["Copy the .cv folder from your old Mac's home folder first, then open the app again.", "Vaults from another PC cannot be copied here yet."],
  ["a new Mac with your .cv folder copied over", "Windows Hello set up again"],
  ["open the lid, connect the", "set it up again in Windows' Settings, or connect the"],
  ["Opens in the menu bar and shows the buddy.", "Opens in the tray and shows the buddy."],
  ["Match the Mac", "Match Windows"],
  ["Menu bar icon", "Tray icon"],
  ["menu bar", "tray"],
  ["in System Settings", "in Windows' Settings"],
  ["Plugin (Mac)", "Plugin (PC)"],
  ["old Mac", "old PC"],
  ["new Mac", "new PC"],
  ["Mac password", "Windows password"],
  ["Mac's", "PC's"],
  ["this Mac", "this PC"],
  ["your Mac", "your PC"],
  ["the Mac", "the PC"],
  ["This Mac", "This PC"],
  ["Your Mac", "Your PC"],
  ["on the Mac", "on the PC"],
  ["Mac hookup", "PC hookup"],
  ["one per Mac", "one per PC"],
  ["whole Mac", "whole PC"],
  ["new Terminal windows", "new PowerShell windows"],
  ["adds one line to the system PATH", "adds the app's az to the system PATH (Windows asks for an administrator the first time)"],
  ["Touch ID", "Windows Hello"],
  ["in Terminal", "in PowerShell"],
  ["· macOS", "· Windows"],
  ["macOS", "Windows"],
];

/** pcWords reads a Mac text out for a PC. */
export function pcWords(s) {
  if (typeof s !== "string" || !/Mac|Touch ID|menu bar|Menu bar|Terminal|System Settings|open the lid/.test(s)) return s;
  for (const [a, b] of WORDS) s = s.split(a).join(b);
  return s.replace(/CV_VAULT=([a-z0-9-]+) az/g, '$env:CV_VAULT="$1"; az');
}

const PLAIN = new Set(["pre", "code", "textarea", "input", "script", "style"]);
const ATTRS = ["title", "aria-label", "placeholder", "alt", "aria-description"];

function children(c) {
  return Array.isArray(c) ? c.map(children) : pcWords(c);
}

/** useWindows turns all that on, inside the Windows app only. */
export function useWindows(win = window) {
  if (!onWindows(win)) return false;
  win.document.documentElement.classList.add("windows");
  const before = options.vnode;
  options.vnode = (v) => {
    const p = v.props;
    if (p && (v.type === Fragment || (typeof v.type === "string" && !PLAIN.has(v.type)))) {
      if (p.children != null) p.children = children(p.children);
      if (v.type !== Fragment) for (const a of ATTRS) if (p[a]) p[a] = pcWords(p[a]);
    }
    if (before) before(v);
  };
  // A link to a website opens in the person's browser: this window reaches no
  // address but its own page.
  win.document.addEventListener("click", (e) => {
    const a = e.target && e.target.closest && e.target.closest("a[href]");
    if (!a || !/^https?:$/.test(a.protocol) || a.host === win.location.host) return;
    e.preventDefault();
    shellPost(win)("open:" + a.href);
  }, true);
  return true;
}
