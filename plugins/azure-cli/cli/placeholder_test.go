package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const armAudience = "https://management.azure.com/"

// rpc makes one control call and returns what is in the answer's result.
func (l *macLab) rpc(t *testing.T, method, params string) macFiles {
	t.Helper()
	var out struct {
		Result macFiles
		Error  *rpcError
	}
	raw := l.d.handleRPC([]byte(`{"jsonrpc":"2.0","id":1,"method":"` + method + `","params":` + params + `}`))
	if err := json.Unmarshal(raw, &out); err != nil || out.Error != nil {
		t.Fatalf("%s: %s", method, raw)
	}
	return out.Result
}

// signIn is a sign-in in the vault: az there has a profile.
func (l *macLab) signIn(t *testing.T) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(l.d.cfg.ConfigDir, "azureProfile.json"), []byte(profileJSON()), 0o600); err != nil {
		t.Fatal(err)
	}
}

// refresh asks for an access placeholder as az does.
func (l *macLab) refresh(t *testing.T, refresh string) (tok, body string) {
	t.Helper()
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "scope": {armAudience + "/.default"}}
	_, body, _ = l.do(t, "POST", "https://login.microsoftonline.com/"+labTenant+"/oauth2/v2.0/token",
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, strings.NewReader(form.Encode()))
	var m struct {
		Access string `json:"access_token"`
	}
	_ = json.Unmarshal([]byte(body), &m)
	return m.Access, body
}

func cacheRefresh(t *testing.T, files macFiles) string {
	t.Helper()
	var cache struct {
		RefreshToken map[string]struct{ Secret string }
	}
	if err := json.Unmarshal([]byte(files.Cache), &cache); err != nil {
		t.Fatal(err)
	}
	for _, e := range cache.RefreshToken {
		return e.Secret
	}
	t.Fatal("no refresh placeholder")
	return ""
}

// An access placeholder ends when it says it does, with a little slack for
// clocks that differ.
func TestPlaceholderExpires(t *testing.T) {
	t.Parallel()
	l := newMacLab(t, ok)
	var ahead atomic.Int64
	l.d.cfg.Now = func() time.Time { return time.Now().Add(time.Duration(ahead.Load())) }
	tok, body := l.refresh(t, l.id.refreshPlaceholder())
	if tok == "" {
		t.Fatal(body)
	}
	for _, tc := range []struct {
		later time.Duration
		code  int
	}{{0, 200}, {59 * time.Minute, 200}, {64 * time.Minute, 200}, {66 * time.Minute, 401}, {90 * 24 * time.Hour, 401}} {
		ahead.Store(int64(tc.later))
		asked, sent := l.runner.count(), len(l.requests())
		code, body, _ := l.do(t, "GET", "https://management.azure.com/x", map[string]string{"Authorization": "Bearer " + tok}, nil)
		if code != tc.code || (code != 200 && !strings.Contains(body, "has expired. Run the command again")) {
			t.Errorf("%v later: %d %s", tc.later, code, body)
		}
		if code != 200 && (l.runner.count() != asked || len(l.requests()) != sent) {
			t.Errorf("%v later: a token was read or the request was sent on", tc.later)
		}
	}
	// The refresh placeholder gives a new one.
	next, _ := l.refresh(t, l.id.refreshPlaceholder())
	if code, body, _ := l.do(t, "GET", "https://management.azure.com/x", map[string]string{"Authorization": "Bearer " + next}, nil); code != 200 {
		t.Errorf("a new one: %d %s", code, body)
	}
	// One without an end was never given out.
	endless, _ := l.id.accessPlaceholder(placeholderClaims{Audience: armAudience, Tenant: labTenant})
	if code, _, _ := l.do(t, "GET", "https://management.azure.com/x", map[string]string{"Authorization": "Bearer " + endless}, nil); code != 401 {
		t.Errorf("without an end: %d", code)
	}
}

// A sign-out and switching off end every placeholder given before, also for
// a daemon that starts later. A lock does not: with the switch on, the files
// for az stay the same.
func TestPlaceholdersEnd(t *testing.T) {
	t.Parallel()
	for name, end := range map[string]func(*testing.T, *macLab){
		"signed out": func(t *testing.T, l *macLab) { l.rpc(t, "logout", `{}`) },
		"switched off": func(t *testing.T, l *macLab) {
			l.rpc(t, "macSetup", `{"on":false}`)
			l.rpc(t, "macSetup", `{"on":false}`) // as each look at the tab says
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := newMacLab(t, ok)
			l.signIn(t)
			before := l.rpc(t, "macSetup", `{"on":true}`)
			refresh := cacheRefresh(t, before)
			access, _ := l.refresh(t, refresh)
			if again := l.rpc(t, "macSetup", `{"on":true}`); again != before {
				t.Fatal("the files changed while nothing did")
			}
			unlocked := newDaemon(l.d.cfg)
			if files, err := unlocked.macSetup(); err != nil || files.Cache != before.Cache || files.CA != before.CA {
				t.Fatalf("after an unlock the files are others: %v", err)
			}

			end(t, l)
			l.d.mac.on.Store(true)
			dead := func(when string) {
				t.Helper()
				if tok, body := l.refresh(t, refresh); tok != "" || !strings.Contains(body, "Run the command again") {
					t.Errorf("%s, refresh: %s", when, body)
				}
				if tok, body := l.refresh(t, ""); tok != "" {
					t.Errorf("%s, an empty one: %s", when, body)
				}
				sent := len(l.requests())
				if code, body, _ := l.do(t, "GET", "https://management.azure.com/x", map[string]string{"Authorization": "Bearer " + access}, nil); code != 401 || len(l.requests()) != sent {
					t.Errorf("%s, access: %d %s", when, code, body)
				}
			}
			dead("before the next sign-in")
			if id, err := openMacIdentity(filepath.Dir(l.id.path)); err != nil || id.isRefreshPlaceholder(refresh) || !bytes.Equal(id.caPEM, l.id.caPEM) {
				t.Errorf("a daemon that starts now: %v", err)
			}

			l.signIn(t)
			after := l.rpc(t, "macSetup", `{"on":true}`)
			if after.Cache == before.Cache || after.CA != before.CA || after.Profile != before.Profile {
				t.Error("only the token cache should have changed")
			}
			dead("after it")
			if tok, body := l.refresh(t, cacheRefresh(t, after)); tok == "" {
				t.Errorf("the new one: %s", body)
			}
			if files, err := newDaemon(l.d.cfg).macSetup(); err != nil || files.Cache != after.Cache {
				t.Errorf("the new one was not kept: %v", err)
			}
		})
	}
}

// When the vault's disk takes no write, the placeholders end in memory, the
// person is told, and the next try ends them on the disk.
func TestPlaceholdersEndLater(t *testing.T) {
	t.Parallel()
	id, err := openMacIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	refresh, path := id.refreshPlaceholder(), id.path
	id.path = filepath.Join(filepath.Dir(path), "missing", "identity.pem")
	if err := id.endPlaceholders(); err == nil || id.isRefreshPlaceholder(refresh) {
		t.Fatalf("no error, or still good: %v", err)
	}
	id.path = path
	if err := id.endPlaceholders(); err != nil {
		t.Fatal(err)
	}
	if again, err := openMacIdentity(filepath.Dir(path)); err != nil || len(again.secret) != 0 {
		t.Fatalf("the secret is still on the disk: %v", err)
	}
}

// runAZ runs the Mac's own az in dir through the lab's proxy.
func (l *macLab) runAZ(t *testing.T, az, dir string, args ...string) (string, error) {
	t.Helper()
	ca := filepath.Join(dir, "ca.pem")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, az, args...)
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "AZURE_CONFIG_DIR=" + dir, "AZURE_EXTENSION_DIR=" + filepath.Join(dir, "none"),
		"HTTPS_PROXY=" + l.addr, "https_proxy=" + l.addr, "REQUESTS_CA_BUNDLE=" + ca, "SSL_CERT_FILE=" + ca,
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// The Mac's own az renews its placeholders by itself, also in the middle of
// a long operation, and works again after a sign-out and sign-in once its
// folder has the vault's new files.
func TestMacsOwnAZRenews(t *testing.T) {
	az, err := exec.LookPath("az")
	if err != nil {
		t.Skip("az is not installed on this machine")
	}
	placeholderLife = time.Minute // az renews one this short before each request
	t.Cleanup(func() { placeholderLife = time.Hour })
	var ahead atomic.Int64
	var polls atomic.Int32
	l := newMacLab(t, func(w http.ResponseWriter, r *http.Request) {
		// By the next request every placeholder so far has expired.
		ahead.Add(int64(10 * time.Minute))
		w.Header().Set("Content-Type", "application/json")
		switch {
		case !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer "+realToken):
			w.WriteHeader(401)
		case r.Method == http.MethodDelete, r.URL.Path == "/operation" && polls.Add(1) < 4:
			w.Header().Set("Location", "https://management.azure.com/operation?api-version=1")
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(202)
		case r.URL.Path == "/operation":
		default:
			fmt.Fprintf(w, `{"value":[{"id":"/subscriptions/%s/resourceGroups/rg-lab","name":"rg-lab","location":"eastus"}]}`, labSub)
		}
	}, "raw.githubusercontent.com", "dc.services.visualstudio.com")
	l.d.cfg.Now = func() time.Time { return time.Now().Add(time.Duration(ahead.Load())) }
	l.signIn(t)
	dir := t.TempDir()
	// seed is what the app does before each az: a file that changed in the
	// vault replaces az's own.
	last := map[string]string{}
	seed := func() {
		t.Helper()
		files := l.rpc(t, "macSetup", `{"on":true}`)
		for name, body := range map[string]string{
			"azureProfile.json": files.Profile, "msal_token_cache.json": files.Cache, "ca.pem": files.CA,
			"config": "[core]\ncollect_telemetry = false\nencrypt_token_cache = false\noutput = json\n[auto-upgrade]\nenable = no\n",
		} {
			if last[name] == body {
				continue
			}
			last[name] = body
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	seed()
	if out, err := l.runAZ(t, az, dir, "group", "delete", "--name", "rg-lab", "--yes"); err != nil {
		t.Fatalf("a long operation: %v\n%s", err, out)
	}
	if n := polls.Load(); n != 4 {
		t.Fatalf("az asked %d times how the operation goes", n)
	}
	list := func() (string, error) {
		return l.runAZ(t, az, dir, "group", "list", "--query", "[].name", "-o", "tsv")
	}
	seed()
	if out, err := list(); err != nil || strings.TrimSpace(out) != "rg-lab" {
		t.Fatalf("the next command: %v\n%s", err, out)
	}

	l.rpc(t, "logout", `{}`)
	l.signIn(t)
	if out, err := list(); err == nil || !strings.Contains(out, "Run the command again") {
		t.Fatalf("with the files from before: %v\n%s", err, out)
	}
	seed()
	if out, err := list(); err != nil || strings.TrimSpace(out) != "rg-lab" {
		t.Fatalf("with the new files: %v\n%s", err, out)
	}
}
