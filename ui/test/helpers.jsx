import { render } from "preact";
import { App } from "../src/app.jsx";
import { createFakeBridge } from "./fake-bridge.js";

export async function mount(hash, bridge = createFakeBridge()) {
  for (const node of [...document.body.childNodes]) {
    render(null, node);
  }
  document.body.innerHTML = "";
  location.hash = hash;
  const root = document.createElement("div");
  document.body.appendChild(root);
  render(<App bridge={bridge} />, root);
  await waitFor(() => {
    const t = root.textContent || "";
    return t.length > 0 && !/^Loading/.test(t.trim());
  });
  await tick();
  await tick();
  await tick();
  return { root, bridge };
}

export function tick() {
  return new Promise((r) => setTimeout(r, 30));
}

export async function waitFor(fn, ms = 1500) {
  const start = Date.now();
  while (Date.now() - start < ms) {
    if (fn()) return;
    await tick();
  }
}

export function text(root) {
  return root.textContent || "";
}
