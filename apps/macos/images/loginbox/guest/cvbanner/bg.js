// Talks to the box's send helper. The per-boot secret lives in cfg.json,
// which only the extension can read; pages never see it.
let cfg = null;
async function config() {
  if (!cfg) cfg = await (await fetch(chrome.runtime.getURL("cfg.json"))).json();
  return cfg;
}
chrome.runtime.onMessage.addListener((msg, _sender, reply) => {
  (async () => {
    const c = await config();
    const path = msg.kind === "send" ? "/send" : msg.kind === "cancel" ? "/cancel" : "";
    if (!path) return reply({ ok: false, error: "unknown" });
    const res = await fetch("http://127.0.0.1:7777" + path, {
      method: "POST",
      headers: { "X-CV-Secret": c.secret, "Content-Type": "application/json" },
      body: JSON.stringify(msg.kind === "send" ? { token: msg.token } : {}),
    });
    reply({ ok: res.ok, error: res.ok ? "" : (await res.text()).trim() });
  })().catch((e) => reply({ ok: false, error: String(e) }));
  return true;
});
