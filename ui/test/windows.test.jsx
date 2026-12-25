import { afterEach, expect, test } from "vitest";
import { options, render } from "preact";
import { onWindows, shellPost } from "../src/shell.js";
import { pcWords, useWindows } from "../src/windows.js";

const before = options.vnode;
afterEach(() => {
  options.vnode = before;
  delete window.chrome;
  document.body.innerHTML = "";
});

test("a Mac window stays as it is", () => {
  expect(onWindows()).toBe(false);
  expect(useWindows()).toBe(false);
  expect(options.vnode).toBe(before);
});

test("the Windows window gets its messages, words and links", () => {
  const sent = [];
  window.chrome = { webview: { postMessage: (m) => sent.push(m) } };
  expect(useWindows()).toBe(true);
  shellPost()("wails:drag");
  shellPost()("openMain");
  expect(sent).toHaveLength(1);
  expect(sent[0]).toMatch(/:openMain$/);

  const Hint = ({ hint }) => <><b title="Unlock with Touch ID">{hint}</b> on this Mac<pre>this Mac</pre></>;
  render(<div><Hint hint="Touch ID isn't available on this Mac right now." /><a href="https://example.com/x">site</a></div>, document.body);
  expect(document.querySelector("b").title).toBe("Unlock with Windows Hello");
  expect(document.body.textContent).toBe("Windows Hello isn't available on this PC right now. on this PCthis Macsite");
  document.querySelector("a").click();
  expect(sent[1]).toMatch(/:open:https:\/\/example.com\/x$/);
});

test("other words with Mac in them are left alone", () => {
  for (const s of ["Macaroni", "vault Mac mini", "MAC address"]) expect(pcWords(s)).toBe(s);
});

test("az's switch reads right on a PC", () => {
  expect(pcWords("On adds one line to the system PATH, for new Terminal windows.")).toMatch(/^On adds the app's az to the system PATH .*, for new PowerShell windows\.$/);
  expect(pcWords("For the whole Mac. With two open, name one: CV_VAULT=my-dev az …")).toBe('For the whole PC. With two open, name one: $env:CV_VAULT="my-dev"; az …');
});

test("an error of Windows Hello does not name a Mac's part", () => {
  expect(pcWords("The Secure Enclave on this Mac reported an error, and nothing was changed (sealer: the Secure Enclave reported an error: Windows Hello: no)"))
    .toBe("Windows Hello reported an error, and nothing was changed (sealer: Windows Hello: no)");
});
