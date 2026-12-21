//go:build fakes

package main

// The fake security key of the "CV Methods Test (fake key)" app. TEST
// BUILDS ONLY (tag fakes), and only with CV_FAKE_KEY=1: the app's security
// key port is a software key, driven from a small control page served on
// 127.0.0.1 behind a random token. Its address is written to
// <root>/fakekey-control.url. Nothing here is a real key.

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"

	"github.com/dlebee/credential-vault/apps/macos/native/fido2"
	"github.com/dlebee/credential-vault/apps/macos/native/prompt"
)

func init() {
	// Test builds: the "Check your backup" window gets a quiet skip button
	// at the left of its button row. Release builds never call this, and the
	// label does not exist in them (check-nofakes looks for it).
	prompt.AllowSkippingRecoveryCheck("Skip (test build)")
	// CV_FAKE_KEY_SOCKET=<path>: a software key reached over a Unix socket
	// (the fido2-simulator, or anything carrying 64-byte CTAPHID reports).
	// The key is plugged in while something listens there.
	// CV_FAKE_KEY_DIR=<folder>: several keys, each a <key>.sock in the folder
	// (the simulator run with -dir). Plugging a key in or out changes what is found.
	if dir := os.Getenv("CV_FAKE_KEY_DIR"); filepath.IsAbs(dir) {
		securityKeys = func(string) *fido2.Token { return fido2.NewSocketDir(dir) }
		return
	}
	if sock := os.Getenv("CV_FAKE_KEY_SOCKET"); filepath.IsAbs(sock) {
		securityKeys = func(string) *fido2.Token { return fido2.NewSocket(sock) }
		return
	}
	if os.Getenv("CV_FAKE_KEY") != "1" {
		return
	}
	securityKeys = func(root string) *fido2.Token {
		tok, ctl := fido2.NewControlled()
		if err := serveKeyControl(root, ctl); err != nil {
			fmt.Fprintln(os.Stderr, "fake key control:", err)
		}
		return tok
	}
}

func serveKeyControl(root string, ctl *fido2.Control) error {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return err
	}
	token := hex.EncodeToString(b[:])
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	base := "/" + token + "/"
	mux := http.NewServeMux()
	mux.HandleFunc(base, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != base {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(keyControlPage))
	})
	mux.HandleFunc(base+"status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(ctl.Status())
	})
	mux.HandleFunc(base+"do", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Action string `json:"action"`
			PIN    string `json:"pin"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		switch req.Action {
		case "plug":
			ctl.Plug(true)
		case "unplug":
			ctl.Plug(false)
		case "always", "never", "ask":
			ctl.SetMode(fido2.TouchMode(req.Action))
		case "touch":
			ctl.Answer(true)
		case "decline":
			ctl.Answer(false)
		case "pin":
			if len(req.PIN) < 4 || len(req.PIN) > 63 {
				http.Error(w, "PIN must be 4 to 63 characters", http.StatusBadRequest)
				return
			}
			ctl.SetPIN(req.PIN)
		case "replace":
			ctl.Replace()
		default:
			http.Error(w, "unknown action", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(ctl.Status())
	})
	go func() { _ = http.Serve(ln, mux) }()
	url := "http://" + ln.Addr().String() + base
	return os.WriteFile(filepath.Join(root, "fakekey-control.url"), []byte(url+"\n"), 0o600)
}

const keyControlPage = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Fake security key (test only)</title>
<style>
body{font:14px -apple-system,system-ui,sans-serif;background:#16181c;color:#e8e8ea;margin:0;padding:20px;max-width:560px}
h1{font-size:18px;margin:0 0 4px}.warn{color:#e5b454;margin:0 0 16px}
section{border:1px solid #2d3036;border-radius:8px;padding:12px 14px;margin:0 0 12px}
h2{font-size:13px;color:#9aa0a8;margin:0 0 8px;font-weight:600}
button{font:inherit;background:#23262c;color:#e8e8ea;border:1px solid #3a3e45;border-radius:6px;padding:6px 12px;margin:0 6px 6px 0;cursor:pointer}
button.on{background:#2e6b4b;border-color:#3e8a62}button:disabled{opacity:.45;cursor:default}
input{font:inherit;background:#101215;color:#e8e8ea;border:1px solid #3a3e45;border-radius:6px;padding:6px 8px;width:140px;margin-right:6px}
.st{display:grid;grid-template-columns:auto 1fr;gap:4px 14px;color:#c9ccd1}.st b{color:#9aa0a8;font-weight:500}
.ask{color:#7fd1a3;font-weight:600}
</style></head><body>
<h1>Fake security key</h1>
<p class="warn">TEST ONLY: a software key for CV Methods Test (fake key). Nothing here is a real key.</p>
<section><h2>Connection</h2>
<button id="plug">Plug in</button><button id="unplug">Unplug</button></section>
<section><h2>When the app asks for a touch</h2>
<button id="always">Touch at once</button><button id="ask">Ask me</button><button id="never">Never touch (times out)</button>
<div id="waiting" hidden><p class="ask">The app is asking for a touch now.</p>
<button id="touch">Touch</button><button id="decline">Don't touch</button></div></section>
<section><h2>PIN</h2>
<input id="pin" type="text" autocomplete="off" placeholder="e.g. 1234"><button id="setpin">Set PIN</button>
<p style="color:#9aa0a8;margin:6px 0 0">Set it here, as you would with the key's own tool; the app then asks for it in its PIN window.</p></section>
<section><h2>Key</h2><button id="replace">Replace with a blank key</button>
<p style="color:#9aa0a8;margin:6px 0 0">A new key with no PIN: what the app registered on the old one stops answering.</p></section>
<section><h2>Status</h2><div class="st" id="st"></div></section>
<script>
const base = location.pathname;
async function act(action, extra){const r=await fetch(base+"do",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(Object.assign({action},extra||{}))});if(!r.ok){alert(await r.text());}show(await (r.ok?r.json():fetch(base+"status").then(x=>x.json())));}
function show(s){
 document.getElementById("plug").classList.toggle("on",s.plugged);document.getElementById("unplug").classList.toggle("on",!s.plugged);
 for(const m of ["always","ask","never"])document.getElementById(m).classList.toggle("on",s.mode===m);
 document.getElementById("waiting").hidden=!s.waiting;
 const rows=[["Plugged in",s.plugged?"yes":"no"],["Touch",{always:"at once",ask:"ask me",never:"never"}[s.mode]],["PIN",s.pinSet?"set":"none"],["PIN tries left",s.retries],["Touches asked",s.touches],["Assertions",s.assertions]];
 const st=document.getElementById("st");st.textContent="";for(const [k,v] of rows){const b=document.createElement("b");b.textContent=k;const d=document.createElement("span");d.textContent=String(v);st.append(b,d);}
}
for(const a of ["plug","unplug","always","ask","never","touch","decline","replace"])document.getElementById(a).onclick=()=>act(a);
document.getElementById("setpin").onclick=()=>act("pin",{pin:document.getElementById("pin").value});
async function poll(){try{show(await (await fetch(base+"status")).json());}catch(e){}setTimeout(poll,700);}poll();
</script></body></html>`
