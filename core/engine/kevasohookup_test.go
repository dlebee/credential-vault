package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/statemac"
	"github.com/dlebee/credential-vault/spec/manifest"
	"github.com/dlebee/credential-vault/spec/protocol"
)

type kevasoRig struct {
	t    *testing.T
	e    *Engine
	home string
	yes  bool
	asks []string
	told []bool // what the daemon heard
	deaf bool
}

func newKevasoRig(t *testing.T) *kevasoRig {
	home := t.TempDir()
	keys := statemac.New()
	if err := keys.SetMaster([]byte("0123456789abcdef0123456789abcdef")); err != nil {
		t.Fatal(err)
	}
	return &kevasoRig{t: t, home: home, yes: true,
		e: &Engine{root: filepath.Join(home, ".cv"), keys: keys, home: func() (string, error) { return home, nil }}}
}

func (r *kevasoRig) call(vault, op string, clusters ...string) string {
	r.t.Helper()
	req, err := protocol.NewRequest(protocol.NumberID(1), "macHookup", nil)
	if err != nil {
		r.t.Fatal(err)
	}
	raw, _ := r.e.kevasoMacHookup(vault, r.home, macHookupParams{Op: op, Clusters: clusters}, req,
		func(reason string) error {
			r.asks = append(r.asks, reason)
			if !r.yes {
				return errors.New("not approved")
			}
			return nil
		},
		func(on bool) error {
			r.told = append(r.told, on)
			if r.deaf {
				return errors.New("no answer")
			}
			return nil
		})
	return string(raw)
}

// must checks an answer, and that the daemon heard the same.
func (r *kevasoRig) must(state, answer string) {
	r.t.Helper()
	if !strings.Contains(answer, `"state":"`+state+`"`) || len(r.told) == 0 || r.told[len(r.told)-1] != (state == "on") {
		r.t.Fatalf("want %s: %s, the daemon heard %v", state, answer, r.told)
	}
}

func (r *kevasoRig) contexts(vault string) map[string]map[string]map[string]string {
	r.t.Helper()
	raw, err := os.ReadFile(kevasoFile(r.home, vault))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	var f struct {
		Contexts map[string]map[string]map[string]string
	}
	if err != nil || yaml.Unmarshal(raw, &f) != nil {
		r.t.Fatalf("%v\n%s", err, raw)
	}
	return f.Contexts
}

func TestKevasoHookup(t *testing.T) {
	r := newKevasoRig(t)
	own := filepath.Join(r.home, ".kevaso", "config.yaml")
	if err := hookupWrite(own, []byte("current-context: home\n")); err != nil {
		t.Fatal(err)
	}
	r.must("off", r.call("work", "get"))
	r.must("off", r.call("work", "sync", "lab"))
	r.yes = false
	if got := r.call("work", "on", "lab"); !strings.Contains(got, "not approved") || r.contexts("work") != nil || slices.Contains(r.told, true) {
		t.Fatalf("on without approval: %s", got)
	}
	r.yes = true
	asked := len(r.asks)
	for _, bad := range []string{"", "../x", "a/b", "A", "a b", "a\nb", "-a", strings.Repeat("a", 80)} {
		if got := r.call("work", "on", bad); !strings.Contains(got, "invalid") || len(r.asks) != asked {
			t.Fatalf("cluster %q: %s", bad, got)
		}
	}
	if got := r.call("work", "on"); !strings.Contains(got, "sign in to a cluster first") {
		t.Fatal(got)
	}

	r.must("on", r.call("work", "on", "lab"))
	if q := r.asks[len(r.asks)-1]; !strings.Contains(q, "vault work") || !strings.Contains(q, "later") || !strings.Contains(q, "config.d/credential-vault-work-kevaso.yaml") {
		t.Fatal(q)
	}
	asked = len(r.asks)
	c := r.contexts("work")
	if len(c) != 1 || len(c["work/lab"]) != 1 || len(c["work/lab"]["proxy"]) != 2 || c["work/lab"]["proxy"]["cluster"] != "lab" || c["work/lab"]["proxy"]["socket"] != filepath.Join(r.e.root, "sockets", "work", "kevaso", "kvo.sock") {
		t.Fatalf("%+v", c)
	}
	if fi, err := os.Stat(kevasoFile(r.home, "work")); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", fi, err)
	}

	// A new cluster comes and one goes, another vault too, and a file that was
	// taken away comes back. None of it asks again.
	r.must("on", r.call("work", "sync", "lab", "eu"))
	if c := r.contexts("work"); len(c) != 2 || c["work/eu"] == nil {
		t.Fatalf("%+v", c)
	}
	r.must("on", r.call("work", "sync", "eu"))
	_ = os.Remove(kevasoFile(r.home, "work"))
	r.must("on", r.call("work", "get"))
	if c := r.contexts("work"); len(c) != 1 || c["work/eu"] == nil || len(r.asks) != asked {
		t.Fatalf("%+v, asked %v", c, r.asks[asked:])
	}
	r.must("on", r.call("play", "on", "lab"))

	r.must("off", r.call("work", "off"))
	if r.contexts("work") != nil || r.contexts("play") == nil || !slices.Equal(r.e.kevasoVaults(), []string{"play"}) {
		t.Fatalf("after off: %v %v", r.contexts("work"), r.e.kevasoVaults())
	}
	if err := r.e.kevasoHookupDrop("play"); err != nil || r.contexts("play") != nil || len(r.e.kevasoVaults()) != 0 {
		t.Fatalf("after the vault is gone: %v %v", err, r.contexts("play"))
	}
	if raw, _ := os.ReadFile(own); string(raw) != "current-context: home\n" {
		t.Fatalf("the person's config changed: %s", raw)
	}
}

// Only a record the app wrote for this vault, after an approval, switches on.
func TestKevasoRecordIsChecked(t *testing.T) {
	r := newKevasoRig(t)
	r.must("on", r.call("work", "on", "lab"))
	good, err := os.ReadFile(r.e.kevasoRecordPath("work"))
	if err != nil {
		t.Fatal(err)
	}
	r.yes = false
	for name, forged := range map[string]string{
		"no MAC":           `{"clusters":["lab"]}`,
		"nothing":          `{}`,
		"a made-up MAC":    `{"clusters":["lab"],"mac":"00ff"}`,
		"another cluster":  strings.Replace(string(good), "lab", "eu", 1),
		"not JSON":         "on",
		"another vault's:": string(good),
	} {
		vault := "work"
		if name == "another vault's:" {
			vault = "play"
		}
		if err := hookupWrite(r.e.kevasoRecordPath(vault), []byte(forged)); err != nil {
			t.Fatal(err)
		}
		r.must("off", r.call(vault, "get"))
		r.must("off", r.call(vault, "sync", "lab"))
		if got := r.call(vault, "on", "lab"); !strings.Contains(got, "not approved") {
			t.Errorf("%s: on without asking: %s", name, got)
		}
	}
	if err := hookupWrite(r.e.kevasoRecordPath("work"), good); err != nil {
		t.Fatal(err)
	}
	r.must("on", r.call("work", "get"))
	r.e.keys = statemac.New() // before the first unlock
	r.must("off", r.call("work", "get"))
}

// Off is off for the daemon, whatever is in the way of the files.
func TestKevasoOffComesFirst(t *testing.T) {
	r := newKevasoRig(t)
	r.must("on", r.call("work", "on", "lab"))
	file := kevasoFile(r.home, "work")
	_ = os.Remove(file)
	if err := os.MkdirAll(filepath.Join(file, "in the way"), 0o700); err != nil {
		t.Fatal(err)
	}
	if got := r.call("work", "off"); !strings.Contains(got, "error") || r.told[len(r.told)-1] {
		t.Fatalf("%s, the daemon heard %v", got, r.told)
	}
	r.must("off", r.call("work", "get"))

	r = newKevasoRig(t)
	r.must("on", r.call("work", "on", "lab"))
	r.deaf = true // and without the daemon the record goes all the same
	r.call("work", "off")
	r.deaf = false
	r.must("off", r.call("work", "get"))

	// A record that cannot be removed does not switch it on again, now or when
	// the app starts next, and neither does one that is put back.
	r = newKevasoRig(t)
	r.must("on", r.call("work", "on", "lab"))
	record := r.e.kevasoRecordPath("work")
	good, _ := os.ReadFile(record)
	if err := errors.Join(os.Chmod(record, 0o400), os.Chmod(filepath.Dir(record), 0o500)); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(filepath.Dir(record), 0o700) }()
	r.call("work", "off")
	r.must("off", r.call("work", "get"))
	r.e.kevasoOffs = nil
	r.must("off", r.call("work", "get"))
	_ = os.Chmod(filepath.Dir(record), 0o700)
	r.call("work", "off")
	if err := hookupWrite(record, good); err != nil {
		t.Fatal(err)
	}
	r.must("off", r.call("work", "get"))
	r.must("on", r.call("work", "on", "lab"))
}

// The hookup and the switch are for the official plugin's app side only.
func TestKevasoSwitchIsTheApps(t *testing.T) {
	r := newKevasoRig(t)
	req, _ := protocol.NewRequest(protocol.NumberID(1), "macHookup", map[string]any{"op": "on", "clusters": []string{"lab"}})
	raw, _ := r.e.hostMacHookup(context.Background(), "work", "kevaso", &manifest.Manifest{ID: "kevaso", Repository: "github.com/example/kevaso"}, req)
	if !strings.Contains(string(raw), "has no Mac hookup") {
		t.Fatalf("%s", raw)
	}
	r.e.approver = &stubApprover{result: biometric.Cancelled}
	raw, _ = r.e.hostMacHookup(context.Background(), "work", "kevaso", &manifest.Manifest{ID: "kevaso", Repository: manifest.OfficialRepository}, req)
	if !strings.Contains(string(raw), "was not approved") {
		t.Fatalf("%s", raw)
	}
	call, _ := protocol.NewRequest(protocol.NumberID(1), "macSwitch", map[string]bool{"on": true})
	req, _ = protocol.NewRequest(protocol.NumberID(1), protocol.MethodDaemon, protocol.DaemonParams{Daemon: "kvod", Call: call})
	raw, _ = r.e.hostDaemon(context.Background(), "work", "kevaso", req)
	if !strings.Contains(string(raw), "the switch is the app's") {
		t.Fatalf("%s", raw)
	}
}
