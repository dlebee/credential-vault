/**
 * The page's side of the Wails window. The page talks to the app only with
 * raw messages, and never loads Wails' own runtime (@wailsio/runtime): that
 * would bring window, dialog and call APIs this app keeps shut.
 */

// Wails may hand a quick burst of messages over in another order. Each one
// carries this page load and its number, so the app can put them back.
const page = Date.now().toString(36);
let sent = 0;

/**
 * shellPost returns a function that sends one string to the app, or null
 * outside the app. "wails:..." strings are Wails' own (drag, ready); the
 * others go to the app's message handler.
 */
export function shellPost(win = window) {
  const h = win.webkit && win.webkit.messageHandlers && win.webkit.messageHandlers.external;
  if (!h || typeof h.postMessage !== "function") return null;
  return (msg) => h.postMessage(msg.startsWith("wails:") ? msg : page + ":" + ++sent + ":" + msg);
}
