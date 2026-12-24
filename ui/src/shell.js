/**
 * The page's side of the Wails window. The page talks to the app only with
 * raw messages, and never loads Wails' own runtime (@wailsio/runtime): that
 * would bring window, dialog and call APIs this app keeps shut.
 */

// Wails may hand a quick burst of messages over in another order. Each one
// carries this page load and its number, so the app can put them back. The
// page load's name is random: two loads never share one, whatever the clock.
export const page = Array.from(crypto.getRandomValues(new Uint32Array(3)), (n) => n.toString(36)).join("");
let sent = 0;

/** onWindows: the page is in the Windows app's window (WebView2). */
export function onWindows(win = typeof window !== "undefined" ? window : null) {
  const w = win && win.chrome && win.chrome.webview;
  return !!(w && typeof w.postMessage === "function");
}

/**
 * shellPost returns a function that sends one string to the app, or null
 * outside the app. "wails:..." strings are Wails' own (drag, ready); the
 * others go to the app's message handler.
 */
export function shellPost(win = window) {
  if (onWindows(win)) {
    return (msg) => {
      // The window has a title bar of its own there: Windows drags it.
      if (msg.startsWith("wails:drag")) return;
      win.chrome.webview.postMessage(msg.startsWith("wails:") ? msg : page + ":" + ++sent + ":" + msg);
    };
  }
  const h = win.webkit && win.webkit.messageHandlers && win.webkit.messageHandlers.external;
  if (!h || typeof h.postMessage !== "function") return null;
  return (msg) => h.postMessage(msg.startsWith("wails:") ? msg : page + ":" + ++sent + ":" + msg);
}
