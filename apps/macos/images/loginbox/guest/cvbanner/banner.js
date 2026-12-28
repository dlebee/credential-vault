// The bar pinned on top of every page of the box. Device mode: the code
// and Copy. Token mode: a password field and "Send to vault". Both: the host
// of the page under the bar, since the browser shows no address, and Cancel.
// A page can cover the bar; the window's title says where the box started.
// Shadow DOM keeps the page's styles out and ours in.
(function () {
  const cfg = window.__cvLogin || {};
  if (document.getElementById("cv-login-banner")) return;
  const host = document.createElement("div");
  host.id = "cv-login-banner";
  host.style.cssText = "position:fixed;top:0;left:0;right:0;z-index:2147483647;";
  const root = host.attachShadow({ mode: "closed" });
  const token = cfg.mode === "token";
  root.innerHTML = `
    <style>
      .bar { display:flex; align-items:center; gap:12px; padding:8px 16px;
             font:500 14px/20px -apple-system, system-ui, sans-serif;
             background:#0f1712; color:#e8f3ec; border-bottom:2px solid #39b26b;
             box-shadow:0 2px 10px rgba(0,0,0,.35); }
      .lbl { color:#a9bdb1; white-space:nowrap; }
      .code { font:600 18px/24px ui-monospace, Menlo, monospace; letter-spacing:2px; user-select:all; }
      input { flex:1; max-width:420px; font:14px ui-monospace, Menlo, monospace; padding:5px 8px;
              border-radius:6px; border:1px solid #2a4536; background:#07130d; color:#e8f3ec; }
      button { font:inherit; padding:4px 12px; border-radius:6px; cursor:pointer;
               border:1px solid #39b26b; background:#39b26b; color:#06140c; white-space:nowrap; }
      button.q { background:transparent; color:#e8f3ec; border-color:#2a4536; }
      button[disabled] { opacity:.5; cursor:default; }
      .site { font:600 13px ui-monospace, Menlo, monospace; white-space:nowrap; }
      .msg { color:#a9bdb1; font-size:13px; }
      .msg.err { color:#ff8a80; }
      .grow { flex:1; }
    </style>
    <div class="bar">
      <span class="site"></span>
      ${token
        ? `<span class="lbl">${cfg.label ? "" : ""}</span>
           <input type="password" autocomplete="off" spellcheck="false" />
           <button type="button" class="send">Send to vault</button>`
        : `<span class="lbl">Sign-in code</span><span class="code"></span>
           <button type="button" class="copy">Copy</button>`}
      <span class="msg"></span>
      <span class="grow"></span>
      <button type="button" class="q cancel">Cancel</button>
    </div>`;
  // A long host keeps its end, which says whose it is.
  const site = location.hostname;
  root.querySelector(".site").textContent = site.length > 40 ? "…" + site.slice(-40) : site;
  const msg = root.querySelector(".msg");
  const say = (t, err) => { msg.textContent = t; msg.className = "msg" + (err ? " err" : ""); };
  const ask = (m) => new Promise((ok) => chrome.runtime.sendMessage(m, (r) => ok(r || { ok: false, error: "no answer" })));

  if (token) {
    root.querySelector(".lbl").textContent = (cfg.label || "API") + " token";
    const input = root.querySelector("input");
    input.placeholder = "Paste the token you created";
    const send = root.querySelector(".send");
    const go = async () => {
      const value = input.value.trim();
      if (!value) return say("Paste the token first.", true);
      send.disabled = true;
      say("Sending, sealed for the vault…");
      const r = await ask({ kind: "send", token: value });
      input.value = "";
      if (r.ok) { say("Sent to the vault. This box closes now."); }
      else { send.disabled = false; say("Not sent: " + r.error, true); }
    };
    send.addEventListener("click", go);
    input.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
  } else {
    root.querySelector(".code").textContent = cfg.code || "";
    const btn = root.querySelector(".copy");
    btn.addEventListener("click", async () => {
      try { await navigator.clipboard.writeText(cfg.code); }
      catch (e) {
        const t = document.createElement("textarea");
        t.value = cfg.code; document.body.appendChild(t); t.select();
        document.execCommand("copy"); t.remove();
      }
      btn.textContent = "Copied";
      setTimeout(() => (btn.textContent = "Copy"), 1500);
    });
  }
  root.querySelector(".cancel").addEventListener("click", async () => {
    say("Cancelling…");
    const r = await ask({ kind: "cancel" });
    if (!r.ok) say("Could not cancel: " + r.error, true);
  });
  document.documentElement.appendChild(host);
  if (document.body) document.body.style.marginTop = "48px";
})();
