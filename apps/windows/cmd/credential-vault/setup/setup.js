"use strict";
const page = Array.from(crypto.getRandomValues(new Uint32Array(3)), (n) => n.toString(36)).join("");
let sent = 0;
const post = (m) => window.chrome.webview.postMessage(page + ":" + ++sent + ":" + m);
const $ = (id) => document.getElementById(id);
let action = "";
$("go").addEventListener("click", () => {
  $("go").disabled = true;
  post("setup:" + action);
});
window.cvSetup = (s) => {
  $("title").textContent = s.title;
  $("text").textContent = s.text;
  $("note").textContent = s.note || "";
  action = s.action || "";
  $("go").hidden = !action;
  $("go").disabled = false;
  $("go").textContent = s.button || "";
};
window.chrome.webview.postMessage("wails:runtime:ready"); // Wails holds back what it runs here until then
post("setup:state");
