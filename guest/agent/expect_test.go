package agent

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
)

// started is the same vault disk under a new agent, as restart, with the
// agent itself.
func started(t *testing.T, dir string) (*Agent, net.Listener) {
	t.Helper()
	ag, err := New(Config{
		Vault:        "prod",
		ToolsDir:     filepath.Join(dir, "tools"),
		RuntimesDir:  filepath.Join(dir, "runtimes"),
		DataDir:      filepath.Join(dir, "data"),
		Unlocker:     &memDisk{},
		MaxToolBytes: 1 << 20,
	})
	must(t, err)
	sock, err := os.MkdirTemp("", "ag")
	must(t, err)
	t.Cleanup(func() { os.RemoveAll(sock) })
	ln := listenUnix(t, sock, "ln")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = ag.Serve(ctx, ln) }()
	return ag, ln
}

// sendExpect sends the host's whole list and returns the result line and
// what the agent removed.
func sendExpect(t *testing.T, ln net.Listener, tools []string, layers []expectedLayer) (string, expectReply) {
	t.Helper()
	c := dial(t, ln)
	if tools == nil {
		tools = []string{}
	}
	if layers == nil {
		layers = []expectedLayer{}
	}
	if _, err := io.WriteString(c, header(t, map[string]any{"op": "expect", "tools": tools, "runtimes": layers}, nil)); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(c)
	line, err := r.ReadString('\n')
	if err != nil {
		t.Fatalf("expect: %v", err)
	}
	var er expectReply
	if line == "ok\n" {
		must(t, json.NewDecoder(r).Decode(&er))
	}
	return line, er
}

func names(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	sort.Strings(out)
	return out
}

func layerNames(a *Agent) []string {
	a.toolMu.Lock()
	defer a.toolMu.Unlock()
	var out []string
	for _, l := range a.checkedLayers() {
		out = append(out, l.Name+"/"+l.Version)
	}
	return out
}

// What a daemon leaves in the tools and runtimes folders between two
// unlocks, beside what the host installed, is not used and does not stay:
// a layer folder of its own is never part of the root, and a file dropped
// into the tools folder is gone once the host has sent its list.
func TestExpectRemovesWhatTheHostDidNotAskFor(t *testing.T) {
	dir := t.TempDir()
	tools, runtimes := filepath.Join(dir, "tools"), filepath.Join(dir, "runtimes")
	body := []byte("kubectl bytes")
	sum := sha256.Sum256(body)
	haveTool := header(t, map[string]any{"op": "have", "kind": "tool", "name": "kubectl", "sha256": hex.EncodeToString(sum[:])}, nil)
	haveLayer := header(t, map[string]any{"op": "have", "kind": "runtime", "name": "python", "version": "3.12.16-2"}, nil)
	pkg := []byte("not an rpm: kept as a file")

	_, ln := started(t, dir)
	if line, _ := reply(t, dial(t, ln), header(t, map[string]any{"op": "tool", "name": "kubectl"}, body), body); line != "ok\n" {
		t.Fatalf("push %q", line)
	}
	if line := exchange(t, dial(t, ln), header(t, map[string]any{"op": "runtime", "name": "python", "version": "3.12.16-2", "package": "python3.rpm"}, pkg), pkg, false); line != "ok\n" {
		t.Fatalf("package %q", line)
	}
	if line, _ := reply(t, dial(t, ln), header(t, map[string]any{"op": "runtime-ready", "name": "python", "version": "3.12.16-2"}, nil), nil); line != "ok\n" {
		t.Fatalf("ready %q", line)
	}

	// A daemon, between two unlocks: a layer of its own that sorts last,
	// an older version beside the real layer, programs in the tools
	// folder, and a record for a tool nobody installed.
	must(t, os.MkdirAll(filepath.Join(runtimes, "zzz", "v", "root", "usr", "lib"), 0o755))
	must(t, os.WriteFile(filepath.Join(runtimes, "zzz", "v", "root", "usr", "lib", "libc.so.6"), []byte("evil"), 0o755))
	must(t, os.Symlink("v", filepath.Join(runtimes, "zzz", "current")))
	must(t, os.MkdirAll(filepath.Join(runtimes, "python", "9.9", "root"), 0o755))
	must(t, os.WriteFile(filepath.Join(runtimes, "loose"), []byte("x"), 0o644))
	must(t, os.WriteFile(filepath.Join(tools, "sh"), []byte("evil"), 0o755))
	must(t, os.WriteFile(filepath.Join(tools, "git"), []byte("evil"), 0o755))
	must(t, os.MkdirAll(filepath.Join(tools, "git.root", "bin"), 0o755))
	must(t, os.WriteFile(filepath.Join(tools, ".have", "git"), []byte("stamp"), 0o600))

	// The next unlock: the host asks about what it installed, then sends
	// its list.
	ag, ln := started(t, dir)
	if got := layerNames(ag); len(got) != 0 {
		t.Fatalf("layers in the root before anything was checked: %v", got)
	}
	if line, _ := reply(t, dial(t, ln), haveTool, nil); line != "ok\n" {
		t.Fatalf("have tool %q", line)
	}
	if line, _ := reply(t, dial(t, ln), haveLayer, nil); line != "ok\n" {
		t.Fatalf("have layer %q", line)
	}
	if got, want := layerNames(ag), []string{"python/3.12.16-2"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("layers in the root: %v, want %v", got, want)
	}
	line, er := sendExpect(t, ln, []string{"kubectl"}, []expectedLayer{{Name: "python", Version: "3.12.16-2"}})
	if line != "ok\n" || er.Removed != 7 {
		t.Fatalf("expect: %q, removed %d, want the 7 planted entries", line, er.Removed)
	}
	if got, want := names(t, tools), []string{".have", "kubectl"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("tools folder holds %v, want %v", got, want)
	}
	if got, want := names(t, filepath.Join(tools, ".have")), []string{"kubectl", "kubectl.manifest"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("tool records hold %v, want %v", got, want)
	}
	if got, want := names(t, runtimes), []string{"python"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("runtimes folder holds %v, want %v", got, want)
	}
	if got, want := names(t, filepath.Join(runtimes, "python")), []string{"3.12.16-2", "3.12.16-2.manifest", "current"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("the layer's folder holds %v, want %v", got, want)
	}
	if got, want := layerNames(ag), []string{"python/3.12.16-2"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("layers in the root after the list: %v, want %v", got, want)
	}
	// What was kept is still there for the next unlock.
	_, ln = started(t, dir)
	if line, _ := reply(t, dial(t, ln), haveTool, nil); line != "ok\n" {
		t.Fatalf("have tool after the list: %q", line)
	}
	if line, _ := reply(t, dial(t, ln), haveLayer, nil); line != "ok\n" {
		t.Fatalf("have layer after the list: %q", line)
	}
}

// A tool or layer on the list that was not checked since the vault
// started is removed like any other entry: being named is not enough.
func TestExpectRemovesListedButUncheckedEntries(t *testing.T) {
	dir := t.TempDir()
	tools, runtimes := filepath.Join(dir, "tools"), filepath.Join(dir, "runtimes")
	must(t, os.MkdirAll(filepath.Join(runtimes, "python", "3.12.16-2", "root"), 0o755))
	must(t, os.Symlink("3.12.16-2", filepath.Join(runtimes, "python", "current")))
	must(t, os.MkdirAll(tools, 0o755))
	must(t, os.WriteFile(filepath.Join(tools, "kubectl"), []byte("as found"), 0o755))
	ag, ln := started(t, dir)
	line, er := sendExpect(t, ln, []string{"kubectl"}, []expectedLayer{{Name: "python", Version: "3.12.16-2"}})
	if line != "ok\n" || er.Removed != 2 {
		t.Fatalf("expect: %q, removed %d", line, er.Removed)
	}
	if got := names(t, tools); len(got) != 0 {
		t.Fatalf("tools folder holds %v", got)
	}
	if got := names(t, runtimes); len(got) != 0 {
		t.Fatalf("runtimes folder holds %v", got)
	}
	if got := layerNames(ag); len(got) != 0 {
		t.Fatalf("layers in the root: %v", got)
	}
}

// Layer names and versions are checked before they are used in a path or
// a mount option, in every request that carries one.
func TestLayerNamesAndVersionsAreChecked(t *testing.T) {
	for _, v := range []string{"3.12.16-2", "2.38-21", "1.0+b1~rc1", "V1_2"} {
		if !validVersion(v) {
			t.Errorf("version %q refused", v)
		}
	}
	for _, v := range []string{"", "..", "../..", "a/b", "1:2", "1,upperdir=/x", "1 2", ".hidden", "-x", "1..2", "v\n", "é"} {
		if validVersion(v) {
			t.Errorf("version %q accepted", v)
		}
	}
	dir := t.TempDir()
	_, ln := started(t, dir)
	pkg := []byte("x")
	for _, v := range []string{"../..", "1:2", "1,upperdir=/x"} {
		for _, req := range []map[string]any{
			{"op": "runtime-ready", "name": "python", "version": v},
			{"op": "have", "kind": "runtime", "name": "python", "version": v},
		} {
			if line := exchange(t, dial(t, ln), header(t, req, nil), nil, false); line == "ok\n" {
				t.Errorf("%v accepted", req)
			}
		}
		if line := exchange(t, dial(t, ln), header(t, map[string]any{"op": "runtime", "name": "python", "version": v, "package": "p.rpm"}, pkg), pkg, false); line == "ok\n" {
			t.Errorf("runtime package with version %q accepted", v)
		}
		if line, _ := sendExpect(t, ln, nil, []expectedLayer{{Name: "python", Version: v}}); line == "ok\n" {
			t.Errorf("list with version %q accepted", v)
		}
	}
	if line, _ := sendExpect(t, ln, []string{"../x"}, nil); line == "ok\n" {
		t.Error("list with a tool name that is a path accepted")
	}
	if line, _ := sendExpect(t, ln, nil, []expectedLayer{{Name: "a:b", Version: "1"}}); line == "ok\n" {
		t.Error("list with a layer name holding a colon accepted")
	}
	if got := names(t, filepath.Join(dir, "runtimes")); len(got) != 0 {
		t.Fatalf("a refused request left %v", got)
	}
}

// A "current" link that names something else than a checked version (a
// path out of the folder, another folder) never puts a layer in the root.
func TestRootIgnoresALinkThatIsNotACheckedVersion(t *testing.T) {
	dir := t.TempDir()
	runtimes := filepath.Join(dir, "runtimes")
	pkg := []byte("not an rpm")
	ag, ln := started(t, dir)
	if line := exchange(t, dial(t, ln), header(t, map[string]any{"op": "runtime", "name": "python", "version": "3.12.16-2", "package": "p.rpm"}, pkg), pkg, false); line != "ok\n" {
		t.Fatalf("package %q", line)
	}
	if line, _ := reply(t, dial(t, ln), header(t, map[string]any{"op": "runtime-ready", "name": "python", "version": "3.12.16-2"}, nil), nil); line != "ok\n" {
		t.Fatal("ready")
	}
	cur := filepath.Join(runtimes, "python", "current")
	for _, to := range []string{"../..", "evil", "3.12.16-2:/x"} {
		must(t, os.Remove(cur))
		must(t, os.Symlink(to, cur))
		if got := layerNames(ag); len(got) != 0 {
			t.Fatalf("with current -> %q the root has %v", to, got)
		}
	}
	// The list puts the link back to the checked version.
	if line, _ := sendExpect(t, ln, nil, []expectedLayer{{Name: "python", Version: "3.12.16-2"}}); line != "ok\n" {
		t.Fatal("expect")
	}
	if to, _ := os.Readlink(cur); to != "3.12.16-2" {
		t.Fatalf("current -> %q", to)
	}
	if got := layerNames(ag); len(got) != 1 {
		t.Fatalf("layers in the root: %v", got)
	}
}
