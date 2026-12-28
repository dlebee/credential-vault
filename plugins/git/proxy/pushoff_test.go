package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
)

const lfsJSONType = "application/vnd.git-lfs+json; charset=utf-8"

// lfsPost sends one POST with the local token and the given content type.
func lfsPost(t *testing.T, cfg *config, target, contentType, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, target, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-CV-Token", cfg.store.local())
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// With pushing off, an upload batch and lock changes get the same refusal
// as a push and never reach the git host. With pushing on they go through
// as sent.
func TestPushOffCoversLFSWrites(t *testing.T) {
	writes := []struct{ path, body string }{
		{"info/lfs/objects/batch", `{"operation":"upload","objects":[{"oid":"` + lfsTestOID + `","size":1}]}`},
		{"info/lfs/objects/batch", `{"operation":"UPLOAD"}`},
		{"info/lfs/objects/batch", `{"operation":"Download"}`},
		{"info/lfs/objects/batch", `{"operation":7}`},
		{"info/lfs/objects/batch", `{"objects":[]}`},
		{"info/lfs/locks", `{"path":"a.bin"}`},
		{"info/lfs/locks/12/unlock", `{}`},
		{"info/lfs/locks/12/unlock", `{"force":true}`},
	}
	for _, push := range []string{pushDenied, pushAllow} {
		var seen []string
		cfg, px := lfsProxy(t, func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			seen = append(seen, strings.TrimPrefix(r.URL.Path, "/o/r.git/")+" "+string(b))
			lfsJSON(w, 200, map[string]any{})
		}, push, lfsTestHost)
		var want []string
		for _, q := range writes {
			code, body := lfsPost(t, cfg, px.URL+answerRepo+q.path, lfsJSONType, q.body)
			if push == pushDenied {
				if code != http.StatusForbidden || !strings.Contains(body, "vault: pushing to "+lfsTestHost+" is turned off in this vault") {
					t.Errorf("push off, %s %s: %d %s", q.path, q.body, code, body)
				}
				continue
			}
			want = append(want, q.path+" "+q.body)
			if code != 200 {
				t.Errorf("push on, %s: %d %s", q.path, code, body)
			}
		}
		if !reflect.DeepEqual(seen, want) {
			t.Fatalf("push %s: the git host saw\n %q\nwant\n %q", push, seen, want)
		}
	}
}

// Downloads, the list of locks and git-lfs's own lock check work with
// pushing off, and a batch reaches the git host byte for byte.
func TestPushOffLeavesLFSReads(t *testing.T) {
	var seen []string
	cfg, px := lfsProxy(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if r.ContentLength != int64(len(b)) {
			t.Errorf("Content-Length %d for %d bytes", r.ContentLength, len(b))
		}
		seen = append(seen, r.Method+" "+string(b))
		lfsJSON(w, 200, map[string]any{})
	}, pushDenied, lfsTestHost)
	var want []string
	for _, body := range []string{
		`{"operation":"download","objects":[{"oid":"` + lfsTestOID + `","size":1}],"ref":{"name":"refs/heads/main"},"hash_algo":"sha256"}`,
		" {\n\"objects\": [ {\"operation\":\"x\"} ], \"opera\\u0074ion\" : \"down\\u006coad\" }\n",
		`{"operation":"download","objects":[` + strings.TrimSuffix(strings.Repeat(`{"oid":"`+lfsTestOID+`","size":123456789},`, 5000), ",") + `]}`,
	} {
		if code, got := lfsPost(t, cfg, px.URL+answerRepo+"info/lfs/objects/batch", lfsJSONType, body); code != 200 {
			t.Fatalf("batch: %d %s", code, got)
		}
		want = append(want, "POST "+body)
	}
	if code, got := lfsPost(t, cfg, px.URL+answerRepo+"info/lfs/locks/verify", lfsJSONType, `{"cursor":""}`); code != 200 {
		t.Fatalf("locks/verify: %d %s", code, got)
	}
	want = append(want, `POST {"cursor":""}`)
	if resp, got := lfsDo(t, cfg, http.MethodGet, px.URL+answerRepo+"info/lfs/locks?path=a.bin", ""); resp.StatusCode != 200 {
		t.Fatalf("locks: %d %s", resp.StatusCode, got)
	}
	want = append(want, "GET ")
	if !reflect.DeepEqual(seen, want) {
		t.Fatalf("the git host saw\n %.300q\nwant\n %.300q", seen, want)
	}
}

// A batch the git host could read in another way than the vault is
// refused while pushing is off.
func TestPushOffRefusesAnUnclearBatch(t *testing.T) {
	const download = `{"operation":"download"}`
	cases := []struct {
		name, contentType, body string
		code                    int
	}{
		{"named twice", lfsJSONType, `{"operation":"upload","operation":"download"}`, 400},
		{"named twice, download first", lfsJSONType, `{"operation":"download","operation":"upload"}`, 400},
		{"other letter case beside it", lfsJSONType, `{"Operation":"upload","operation":"download"}`, 400},
		{"other letter case only", lfsJSONType, `{"OPERATION":"download"}`, 400},
		{"second name with escapes", lfsJSONType, `{"operation":"download","oper\u0061tion":"upload"}`, 400},
		{"two objects", lfsJSONType, download + `{"operation":"upload"}`, 400},
		{"list", lfsJSONType, `[` + download + `]`, 400},
		{"not JSON", lfsJSONType, `operation=upload`, 400},
		{"cut off", lfsJSONType, `{"operation":"download"`, 400},
		{"empty", lfsJSONType, ``, 400},
		{"null", lfsJSONType, `null`, 400},
		{"not UTF-8", lfsJSONType, "{\"operation\":\"download\",\"operation\xff\":\"upload\"}", 400},
		{"sent as a form", "application/x-www-form-urlencoded", `{"operation":"download","x":"&operation=upload&"}`, 415},
		{"no content type", "", download, 415},
		{"another charset", "application/json; charset=utf-7", download, 415},
		{"too large", lfsJSONType, `{"operation":"download","x":"` + strings.Repeat("a", maxLFSBatchRequest) + `"}`, 413},
	}
	reached := false
	cfg, px := lfsProxy(t, func(w http.ResponseWriter, r *http.Request) {
		reached = true
		lfsJSON(w, 200, map[string]any{})
	}, pushDenied, lfsTestHost)
	for _, tc := range cases {
		if code, body := lfsPost(t, cfg, px.URL+answerRepo+"info/lfs/objects/batch", tc.contentType, tc.body); code != tc.code || !strings.HasPrefix(body, "vault: ") {
			t.Errorf("%s: %d %s, want %d", tc.name, code, body, tc.code)
		}
	}
	if reached {
		t.Fatal("a refused batch reached the git host")
	}
}

// gitClient is a repository on this machine whose origin is the test git
// host, with a temporary home and the two rules the exported config holds.
type gitClient struct {
	t         *testing.T
	git, work string
	env       []string
}

func newLFSClient(t *testing.T, cfg *config, channel string) *gitClient {
	t.Helper()
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git is not installed")
	}
	if _, err := exec.LookPath("git-lfs"); err != nil {
		t.Skip("git-lfs is not installed")
	}
	c := newGitClient(t, git, cfg, channel)
	c.ok("lfs", "install", "--local")
	return c
}

func newGitClient(t *testing.T, git string, cfg *config, channel string) *gitClient {
	t.Helper()
	home := t.TempDir()
	c := &gitClient{t: t, git: git, work: t.TempDir(), env: []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + filepath.Join(home, "gitconfig"), "GIT_TERMINAL_PROMPT=0",
		"GIT_AUTHOR_NAME=lab", "GIT_AUTHOR_EMAIL=lab@example.invalid", "GIT_COMMITTER_NAME=lab", "GIT_COMMITTER_EMAIL=lab@example.invalid"}}
	global := fmt.Sprintf("[http \"%s/\"]\n\textraHeader = X-CV-Token: %s\n[url \"%s/%s/\"]\n\tinsteadOf = https://%s/\n[credential]\n\thelper =\n", channel, cfg.store.local(), channel, lfsTestHost, lfsTestHost)
	if err := os.WriteFile(filepath.Join(home, "gitconfig"), []byte(global), 0o600); err != nil {
		t.Fatal(err)
	}
	c.ok("init", "-q", "-b", "main")
	c.ok("remote", "add", "origin", "https://"+lfsTestHost+"/o/r.git")
	return c
}

func (c *gitClient) run(args ...string) (string, error) {
	cmd := exec.Command(c.git, args...)
	cmd.Dir, cmd.Env = c.work, c.env
	out, err := cmd.CombinedOutput()
	noVaultToken(c.t, string(out))
	return string(out), err
}

func (c *gitClient) ok(args ...string) string {
	c.t.Helper()
	out, err := c.run(args...)
	if err != nil {
		c.t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

// commitPointer commits a.bin as an LFS file whose content is only on the
// git host.
func (c *gitClient) commitPointer(content []byte) (oid string) {
	c.t.Helper()
	sum := sha256.Sum256(content)
	oid = hex.EncodeToString(sum[:])
	for name, text := range map[string]string{
		".gitattributes": "*.bin filter=lfs diff=lfs merge=lfs -text lockable\n",
		"a.bin":          fmt.Sprintf("version https://git-lfs.github.com/spec/v1\noid sha256:%s\nsize %d\n", oid, len(content)),
	} {
		if err := os.WriteFile(filepath.Join(c.work, name), []byte(text), 0o600); err != nil {
			c.t.Fatal(err)
		}
	}
	c.ok("add", ".")
	c.ok("commit", "-q", "-m", "first")
	return oid
}

// Real git-lfs with pushing off: fetch, pull and checkout bring the file
// and ask for nothing that is refused; an upload and a lock are refused.
func TestGitLFSClientWithPushOff(t *testing.T) {
	stored := []byte("stored on the git host\n")
	sum := sha256.Sum256(stored)
	oid := hex.EncodeToString(sum[:])
	var mu sync.Mutex
	var seen []string
	cfg, px := lfsProxy(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		b, _ := io.ReadAll(r.Body)
		sub := strings.TrimPrefix(r.URL.Path, "/o/r.git/info/lfs/")
		var in struct{ Operation string }
		_ = json.Unmarshal(b, &in)
		seen = append(seen, strings.TrimSpace(r.Method+" "+sub+" "+in.Operation))
		switch {
		case sub == "objects/batch" && in.Operation != "download":
			lfsJSON(w, 422, map[string]string{"message": "downloads only"})
		case sub == "objects/batch":
			lfsJSON(w, 200, map[string]any{"objects": []any{map[string]any{"oid": oid, "size": len(stored), "actions": map[string]any{
				"download": map[string]any{"href": "https://" + lfsTestHost + "/o/r.git/info/lfs/objects/" + oid},
			}}}})
		case strings.HasSuffix(sub, "/info/refs"):
			// An empty repository.
			w.Header().Set("Content-Type", "application/x-git-upload-pack-advertisement")
			_, _ = io.WriteString(w, "001e# service=git-upload-pack\n00000000")
		case strings.HasPrefix(sub, "locks"):
			lfsJSON(w, 200, map[string]any{"locks": []any{}, "ours": []any{}, "theirs": []any{}})
		default:
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(stored)
		}
	}, pushDenied, lfsTestHost)
	c := newLFSClient(t, cfg, px.URL)
	if got := c.commitPointer(stored); got != oid {
		t.Fatalf("oid %s", got)
	}
	_ = os.Remove(filepath.Join(c.work, "a.bin"))

	c.ok("lfs", "fetch", "origin", "main")
	c.ok("checkout", "-f", "main")
	c.ok("lfs", "checkout")
	c.ok("lfs", "pull", "origin")
	if got, err := os.ReadFile(filepath.Join(c.work, "a.bin")); err != nil || string(got) != string(stored) {
		t.Fatalf("a.bin is %q (err %v)", got, err)
	}
	c.ok("lfs", "locks")

	mine := filepath.Join(c.work, "b.bin")
	if err := os.WriteFile(mine, []byte("made on the Mac\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c.ok("add", ".")
	c.ok("commit", "-q", "-m", "second")
	for _, args := range [][]string{{"lfs", "push", "origin", "main"}, {"lfs", "lock", "a.bin"}} {
		out, err := c.run(args...)
		if err == nil || !strings.Contains(out, "Authorization error") {
			t.Errorf("git %s: err %v\n%s", strings.Join(args, " "), err, out)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	for _, s := range seen {
		switch s {
		case "POST objects/batch download", "GET objects/" + oid, "GET locks", "POST locks/verify", "GET /o/r.git/info/refs":
		default:
			t.Errorf("the git host saw %q", s)
		}
	}
}

// With pushing off the git host gets what the vault read and nothing
// else that could name an operation: one Content-Type, and no query. An
// upload named in the body is refused whatever the address says.
func TestPushOffBatchIsDecidedByItsBodyAlone(t *testing.T) {
	post := func(cfg *config, target, body string, types ...string) (int, string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, target, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-CV-Token", cfg.store.local())
		req.Header["Content-Type"] = types
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	const download = `{"operation":"download","objects":[],"x":"&operation=upload&objects[][oid]=1"}`
	for _, push := range []string{pushDenied, pushAllow} {
		var seen []string
		cfg, px := lfsProxy(t, func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			seen = append(seen, strings.Join(r.Header.Values("Content-Type"), " | ")+" "+r.URL.RequestURI()+" "+string(b))
			lfsJSON(w, 200, map[string]any{})
		}, push, lfsTestHost)
		batch := px.URL + answerRepo + "info/lfs/objects/batch"
		const path = "/o/r.git/info/lfs/objects/batch"
		if push == pushAllow {
			// Nothing is read or changed.
			if code, body := post(cfg, batch+"?operation=upload&a=1", download, lfsJSONType, "application/x-www-form-urlencoded"); code != 200 {
				t.Fatalf("push on: %d %s", code, body)
			}
			if want := lfsJSONType + " | application/x-www-form-urlencoded " + path + "?operation=upload&a=1 " + download; len(seen) != 1 || seen[0] != want {
				t.Fatalf("push on: the git host saw %q", seen)
			}
			continue
		}
		if code, body := post(cfg, batch, download, lfsJSONType, "application/x-www-form-urlencoded"); code != 415 || !strings.HasPrefix(body, "vault: ") {
			t.Errorf("two content types: %d %s", code, body)
		}
		if code, body := post(cfg, batch, download, lfsJSONType, lfsJSONType); code != 415 {
			t.Errorf("the same content type twice: %d %s", code, body)
		}
		if code, body := post(cfg, batch+"?operation=download", `{"operation":"upload"}`, lfsJSONType); code != 403 || !strings.Contains(body, "pushing to "+lfsTestHost+" is turned off") {
			t.Errorf("upload in the body, download in the address: %d %s", code, body)
		}
		if len(seen) != 0 {
			t.Fatalf("the git host saw %q", seen)
		}
		for _, query := range []string{"?operation=upload", "?Operation=upload&objects[][oid]=1", "?a=1", "?"} {
			if code, body := post(cfg, batch+query, download, lfsJSONType); code != 200 {
				t.Errorf("%s: %d %s", query, code, body)
			}
		}
		for _, got := range seen {
			if want := lfsJSONType + " " + path + " " + download; got != want {
				t.Errorf("the git host saw %q, want %q", got, want)
			}
		}
		if len(seen) != 4 {
			t.Fatalf("the git host saw %q", seen)
		}
	}
}
