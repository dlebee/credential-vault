//go:build linux

package main

// No base image (lab e16, decided 2026-12-18). The initramfs holds only this
// agent, the kernel modules, mke2fs and the agent's own CA bundle. Everything a program needs comes from
// "runtimes" installed on the encrypted disk, each a set of pinned Azure
// Linux 3 RPMs that the Mac downloaded, checked and streamed here:
//
//	/root/.cv/runtimes/<name>/<version>/root/      the unpacked files (one layer)
//	/root/.cv/runtimes/<name>/<version>/runtime.json  deps and packages
//	/root/.cv/runtimes/<name>/current              symlink, swapped atomically
//
// Programs (commands, the shell, plugin checks) never see the initramfs.
// They run chrooted in a "generation" of the merged root:
//
//	/cvroot/<gen>   overlay: lowerdir = /run/cvskel (agent-owned /etc files)
//	                + every installed runtime, upper = tmpfs /cvrw/<gen>
//	                with /dev /proc /sys /tmp /root /run/cv bound in.
//
// Installing, updating or removing a runtime builds a new generation and
// makes it current. Processes already running keep the old one; it is
// unmounted (lazily) once no process uses it.

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/dlebee/credential-vault/src/guest/rpmx"
)

const (
	rtDir   = cvDir + "/runtimes"
	skelDir = "/run/cvskel"
)

type rtPackage struct {
	Name   string `json:"name"` // file name, e.g. glibc-2.38-21.azl3.aarch64.rpm
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type rtReq struct {
	Name     string      `json:"name"`
	Version  string      `json:"version"`
	Deps     []string    `json:"deps"`
	Packages []rtPackage `json:"packages"`
	Post     []string    `json:"post,omitempty"` // built-in steps: "ca-extract"
}

var (
	rootMu   sync.Mutex
	rootGen  int
	rootPath string
	starting = map[string]int{} // gen root -> commands between inRoot and their end
	allRoots []string
)

// --- the merged root ---------------------------------------------------------

func setupRoots() {
	os.MkdirAll("/cvroot", 0o755)
	os.MkdirAll("/run/cv", 0o755)
	os.Link("/init", "/run/cv/cvexec") // the launcher shims use (#!/run/cv/cvexec)
	os.MkdirAll("/run/cv/bin", 0o755)
	os.Link("/init", "/run/cv/bin/cv-open-url") // GH_BROWSER for the exec service
	writeSkel()
	if err := buildRoot(); err != nil {
		say("root: %v", err)
	}
}

// writeSkel: the few files the agent owns in every root.
func writeSkel() {
	for _, d := range []string{"dev", "proc", "sys", "tmp", "root", "run/cv", "etc", "usr/bin", "var/tmp"} {
		os.MkdirAll(filepath.Join(skelDir, d), 0o755)
	}
	os.Chmod(skelDir+"/tmp", 0o1777)
	files := map[string]string{
		"etc/passwd":        "root:x:0:0:root:/root:/bin/bash\n",
		"etc/group":         "root:x:0:\n",
		"etc/hosts":         "127.0.0.1 localhost\n::1 localhost\n",
		"etc/nsswitch.conf": "passwd: files\ngroup: files\nhosts: files\n",
		"etc/hostname":      "vault\n",
		"etc/os-release":    "NAME=\"credential-vault\"\nID=azurelinux\nVERSION_ID=\"3.0\"\nPRETTY_NAME=\"credential-vault (Azure Linux 3.0 runtimes)\"\n",
	}
	for p, c := range files {
		os.WriteFile(filepath.Join(skelDir, p), []byte(c), 0o644)
	}
}

type rtInfo struct {
	Name, Version, Path string
	Deps                []string
}

func installedRuntimes() map[string]rtInfo {
	out := map[string]rtInfo{}
	es, _ := os.ReadDir(rtDir)
	for _, e := range es {
		if strings.HasPrefix(e.Name(), ".") {
			continue // set aside by a removal, deleted at the next boot
		}
		v, err := os.Readlink(filepath.Join(rtDir, e.Name(), "current"))
		if err != nil {
			continue
		}
		p := filepath.Join(rtDir, e.Name(), v)
		var meta rtReq
		b, err := os.ReadFile(filepath.Join(p, "runtime.json"))
		if err != nil || json.Unmarshal(b, &meta) != nil {
			continue
		}
		out[e.Name()] = rtInfo{e.Name(), v, filepath.Join(p, "root"), meta.Deps}
	}
	return out
}

// layerOrder: dependents above their dependencies (overlay's first lowerdir
// is the top one). Ties by name, so the order is stable.
func layerOrder(rts map[string]rtInfo) []rtInfo {
	var names []string
	for n := range rts {
		names = append(names, n)
	}
	sort.Strings(names)
	seen := map[string]bool{}
	var order []rtInfo // dependencies first
	var visit func(n string)
	visit = func(n string) {
		if seen[n] {
			return
		}
		seen[n] = true
		for _, d := range rts[n].Deps {
			if _, ok := rts[d]; ok {
				visit(d)
			}
		}
		order = append(order, rts[n])
	}
	for _, n := range names {
		visit(n)
	}
	for i, j := 0, len(order)-1; i < j; i, j = i+1, j-1 {
		order[i], order[j] = order[j], order[i]
	}
	return order
}

func buildRoot() error {
	rootMu.Lock()
	defer rootMu.Unlock()
	rootGen++
	gen := rootGen
	root := fmt.Sprintf("/cvroot/%d", gen)
	rw := fmt.Sprintf("/cvrw/%d", gen)
	os.MkdirAll(root, 0o755)
	os.MkdirAll(rw+"/upper", 0o755)
	os.MkdirAll(rw+"/work", 0o755)
	lower := []string{skelDir}
	for _, r := range layerOrder(installedRuntimes()) {
		lower = append(lower, r.Path)
	}
	opts := "lowerdir=" + strings.Join(lower, ":") + ",upperdir=" + rw + "/upper,workdir=" + rw + "/work"
	if err := unix.Mount("overlay", root, "overlay", 0, opts); err != nil {
		return fmt.Errorf("overlay: %w (%s)", err, opts)
	}
	for _, m := range []string{"/dev", "/proc", "/sys", "/tmp", "/root", "/run/cv"} {
		os.MkdirAll(root+m, 0o755)
		if err := unix.Mount(m, root+m, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
			return fmt.Errorf("bind %s: %w", m, err)
		}
	}
	rootPath = root
	allRoots = append(allRoots, root)
	// cvexec started outside the root (client-go's exec plugins, such as
	// kubelogin calling az) finds the current root here.
	os.Remove("/run/cv/root.new")
	if os.Symlink(root, "/run/cv/root.new") == nil {
		os.Rename("/run/cv/root.new", "/run/cv/root")
	}
	gcRootsLocked()
	return nil
}

// gcRootsLocked unmounts old generations no process uses any more.
func gcRootsLocked() {
	used := map[string]bool{}
	ps, _ := os.ReadDir("/proc")
	for _, p := range ps {
		if _, err := strconv.Atoi(p.Name()); err != nil {
			continue
		}
		if r, err := os.Readlink("/proc/" + p.Name() + "/root"); err == nil {
			used[r] = true
		}
	}
	var keep []string
	for _, r := range allRoots {
		if r == rootPath || used[r] || starting[r] > 0 {
			keep = append(keep, r)
			continue
		}
		unix.Unmount(r, unix.MNT_DETACH)
		os.Remove(r)
		gen := strings.TrimPrefix(r, "/cvroot/")
		os.RemoveAll("/cvrw/" + gen)
	}
	allRoots = keep
}

func rootSummary() string {
	rootMu.Lock()
	defer rootMu.Unlock()
	var parts []string
	for _, r := range layerOrder(installedRuntimes()) {
		parts = append(parts, r.Name+"@"+r.Version)
	}
	if len(parts) == 0 {
		parts = []string{"no runtimes"}
	}
	return fmt.Sprintf("gen %d: %s", rootGen, strings.Join(parts, " "))
}

// inRoot makes cmd run chrooted in the current root, with argv[0] looked
// up there (exec.Command looked it up in the initramfs). Call release once
// the command has ended.
func inRoot(cmd *exec.Cmd) (func(), error) {
	rootMu.Lock()
	root := rootPath
	starting[root]++
	rootMu.Unlock()
	release := func() {
		rootMu.Lock()
		starting[root]--
		rootMu.Unlock()
	}
	name := cmd.Args[0]
	p, err := lookInRoot(root, name, cmd.Env)
	if err != nil {
		release()
		return nil, err
	}
	cmd.Path, cmd.Err = p, nil
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Chroot = root
	if cmd.Dir == "" {
		cmd.Dir = "/root"
	}
	return release, nil
}

// lookInRoot finds name like a shell would, resolving symlinks inside root
// (openat2 RESOLVE_IN_ROOT), so an absolute symlink such as a venv's
// python -> /usr/bin/python3.12 is followed in the vault, not here.
func lookInRoot(root, name string, envv []string) (string, error) {
	rfd, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY, 0)
	if err != nil {
		return "", err
	}
	defer unix.Close(rfd)
	ok := func(p string) bool {
		fd, err := unix.Openat2(rfd, strings.TrimPrefix(p, "/"), &unix.OpenHow{Flags: unix.O_PATH, Resolve: unix.RESOLVE_IN_ROOT})
		if err != nil {
			return false
		}
		defer unix.Close(fd)
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil {
			return false
		}
		return st.Mode&unix.S_IFMT == unix.S_IFREG && st.Mode&0o111 != 0
	}
	if strings.Contains(name, "/") {
		if ok(name) {
			return name, nil
		}
		return "", fmt.Errorf("%s: not found in this vault", name)
	}
	path := vaultPath
	for _, kv := range envv {
		if strings.HasPrefix(kv, "PATH=") {
			path = kv[5:]
		}
	}
	for _, d := range filepath.SplitList(path) {
		p := filepath.Join(d, name)
		if ok(p) {
			return p, nil
		}
	}
	return "", fmt.Errorf("%s: not found in this vault (no plugin or runtime provides it)", name)
}

// cvexec is the agent binary run as a script interpreter (#!/run/cv/cvexec),
// already inside the vault's root. The script holds "env K=V" lines and one
// "exec argv..." line; the caller's arguments are appended. Plugins use it
// instead of shell scripts, so they need no shell runtime.
func cvexec() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "cvexec: no script")
		os.Exit(2)
	}
	b, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, "cvexec:", err)
		os.Exit(2)
	}
	// Started by the agent itself rather than inside the vault's root (an
	// exec credential plugin run by client-go): enter the root first.
	if _, err := os.Stat("/cvroot"); err == nil {
		root, err := os.Readlink("/run/cv/root")
		if err != nil {
			fmt.Fprintln(os.Stderr, "cvexec: the vault's root isn't ready")
			os.Exit(126)
		}
		script, _ := filepath.Abs(os.Args[1])
		wd, _ := os.Getwd()
		if err := unix.Chroot(root); err != nil {
			fmt.Fprintln(os.Stderr, "cvexec:", err)
			os.Exit(126)
		}
		if wd == "" || unix.Chdir(wd) != nil {
			unix.Chdir("/root")
		}
		os.Args[1] = script
	}
	envv := os.Environ()
	var argv []string
	here := filepath.Dir(os.Args[1])
	if r, err := filepath.EvalSymlinks(os.Args[1]); err == nil {
		here = filepath.Dir(r)
	}
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.ReplaceAll(strings.TrimSpace(l), "$HERE", here)
		switch {
		case strings.HasPrefix(l, "env "):
			envv = append(envv, strings.TrimPrefix(l, "env "))
		case strings.HasPrefix(l, "exec "):
			argv = strings.Fields(strings.TrimPrefix(l, "exec "))
		}
	}
	if len(argv) == 0 {
		fmt.Fprintln(os.Stderr, "cvexec: no exec line")
		os.Exit(2)
	}
	for _, kv := range envv {
		if strings.HasPrefix(kv, "PATH=") {
			os.Setenv("PATH", kv[5:])
		}
	}
	p, err := exec.LookPath(argv[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "cvexec: %s is not installed in this vault (missing runtime?)\n", argv[0])
		os.Exit(127)
	}
	err = syscall.Exec(p, append(argv, os.Args[2:]...), envv)
	fmt.Fprintln(os.Stderr, "cvexec:", err)
	os.Exit(126)
}

// --- install, list, remove -------------------------------------------------------

func runtimeInstall(r *bufio.Reader) string {
	line, err := r.ReadString('\n')
	if err != nil {
		return "error no header\n"
	}
	var req rtReq
	if err := json.Unmarshal([]byte(line), &req); err != nil {
		return "error bad header\n"
	}
	var total int64
	for _, p := range req.Packages {
		if p.Size < 0 || p.Size > 1<<30 || !fileRE.MatchString(p.Name) || len(p.SHA256) != 64 {
			return "error bad package entry\n"
		}
		total += p.Size
	}
	drain := func() { io.CopyN(io.Discard, r, total) }
	if !idRE.MatchString(req.Name) || !verRE.MatchString(req.Version) || len(req.Packages) == 0 {
		drain()
		return "error bad runtime name or version\n"
	}
	have := installedRuntimes()
	for _, d := range req.Deps {
		if _, ok := have[d]; !ok {
			drain()
			return fmt.Sprintf("error runtime %s needs runtime %s first\n", req.Name, d)
		}
	}
	t0 := time.Now()
	out, err := installRuntime(req, r)
	if err != nil {
		audit("runtime install %s %s FAILED: %v", req.Name, req.Version, err)
		return "error " + err.Error() + "\n"
	}
	audit("runtime install %s %s ok in %v", req.Name, req.Version, time.Since(t0).Round(time.Millisecond))
	return "ok " + out + "\n"
}

// diskUsage counts each inode once (git's builtins are hard links).
func diskUsage(p string) int64 {
	var n int64
	seen := map[uint64]bool{}
	filepath.Walk(p, func(_ string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			if seen[st.Ino] {
				return nil
			}
			seen[st.Ino] = true
			n += st.Blocks * 512
		}
		return nil
	})
	return n
}

func installRuntime(req rtReq, r *bufio.Reader) (string, error) {
	postNote := ""
	T := filepath.Join(rtDir, req.Name)
	S := filepath.Join(T, ".staging-"+req.Version)
	os.RemoveAll(S)
	ok := false
	defer func() {
		if !ok {
			os.RemoveAll(S)
		}
	}()
	root := filepath.Join(S, "root")
	if err := os.MkdirAll(filepath.Join(S, "dl"), 0o700); err != nil {
		return "", err
	}
	os.MkdirAll(root, 0o755)
	t0 := time.Now()
	var bad error
	for _, p := range req.Packages {
		f := filepath.Join(S, "dl", p.Name)
		w, err := os.OpenFile(f, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			io.CopyN(io.Discard, r, p.Size)
			bad = errors.Join(bad, err)
			continue
		}
		h := sha256.New()
		n, err := io.CopyN(io.MultiWriter(w, h), r, p.Size)
		w.Close()
		if err != nil || n != p.Size {
			return "", fmt.Errorf("%s: the transfer was cut short", p.Name)
		}
		if got := hex.EncodeToString(h.Sum(nil)); got != p.SHA256 {
			bad = errors.Join(bad, fmt.Errorf("checksum mismatch for %s: got %s, pinned %s", p.Name, got, p.SHA256))
		}
	}
	if bad != nil {
		return "", bad
	}
	tRecv := time.Since(t0)
	t1 := time.Now()
	for _, p := range req.Packages {
		f, err := os.Open(filepath.Join(S, "dl", p.Name))
		if err != nil {
			return "", err
		}
		_, err = rpmx.Unpack(f, root)
		f.Close()
		if err != nil {
			return "", fmt.Errorf("unpacking %s: %w", p.Name, err)
		}
	}
	os.RemoveAll(filepath.Join(S, "dl"))
	// RPM scriptlets never run; ldconfig's SONAME links are the one every
	// library package relies on (sqlite-libs ships no libsqlite3.so.0).
	if made, err := rpmx.SonameLinks(root); err != nil {
		return "", fmt.Errorf("soname links: %w", err)
	} else if len(made) > 0 {
		postNote += fmt.Sprintf(" ldconfig-links %v;", made)
	}
	for _, step := range req.Post {
		switch step {
		case "ca-extract":
			n, err := rpmx.WriteCABundle(root)
			if err != nil {
				return "", fmt.Errorf("ca-extract: %w", err)
			}
			say("ca-extract: %d trusted TLS roots", n)
			postNote += fmt.Sprintf(" ca-extract wrote %d TLS roots;", n)
		default:
			return "", fmt.Errorf("unknown post step %q", step)
		}
	}
	meta, _ := json.Marshal(req)
	os.WriteFile(filepath.Join(S, "runtime.json"), meta, 0o644)
	tUnpack := time.Since(t1)
	_ = postNote
	dst := filepath.Join(T, req.Version)
	if _, err := os.Stat(dst); err == nil {
		// same version again: the old copy may be under a running root; set it aside
		os.Rename(dst, filepath.Join(T, ".removed-"+req.Version+"-"+strconv.FormatInt(time.Now().UnixNano(), 36)))
	}
	if err := os.Rename(S, dst); err != nil {
		return "", err
	}
	ok = true
	prev, _ := os.Readlink(filepath.Join(T, "current"))
	if err := switchTo(T, req.Version); err != nil {
		return "", err
	}
	unix.Sync()
	t2 := time.Now()
	if err := buildRoot(); err != nil {
		return "", err
	}
	// keep the current and the previous version; set others aside
	es, _ := os.ReadDir(T)
	for _, e := range es {
		n := e.Name()
		if n == "current" || n == req.Version || n == prev || strings.HasPrefix(n, ".") {
			continue
		}
		os.Rename(filepath.Join(T, n), filepath.Join(T, ".removed-"+n))
	}
	return fmt.Sprintf("%sruntime %s %s (prev %q): %d packages, %s on disk, received %v, unpacked %v, root rebuilt %v -> %s",
		postNote, req.Name, req.Version, prev, len(req.Packages), human(diskUsage(dst)), tRecv.Round(time.Millisecond),
		tUnpack.Round(time.Millisecond), time.Since(t2).Round(time.Millisecond), rootSummary()), nil
}

func runtimesList() string {
	out := map[string]any{}
	for n, r := range installedRuntimes() {
		out[n] = map[string]any{"version": r.Version, "deps": r.Deps, "usedBy": usersOf(n)}
	}
	rootMu.Lock()
	gcRootsLocked()
	out["_roots"] = map[string]any{"current": rootPath, "mounted": allRoots}
	rootMu.Unlock()
	b, _ := json.Marshal(out)
	return string(b) + "\n"
}

// usersOf: installed plugins and runtimes that declare they need runtime n.
func usersOf(n string) []string {
	var users []string
	es, _ := os.ReadDir(toolsDir)
	for _, e := range es {
		b, err := os.ReadFile(filepath.Join(toolsDir, e.Name(), "current", "runtimes.json"))
		if err != nil {
			continue
		}
		var need []string
		json.Unmarshal(b, &need)
		for _, x := range need {
			if x == n {
				users = append(users, "plugin "+e.Name())
			}
		}
	}
	for m, r := range installedRuntimes() {
		for _, d := range r.Deps {
			if d == n {
				users = append(users, "runtime "+m)
			}
		}
	}
	sort.Strings(users)
	return users
}

func runtimeRemove(name string) string {
	if !idRE.MatchString(name) {
		return "error bad runtime name\n"
	}
	T := filepath.Join(rtDir, name)
	if _, err := os.Lstat(filepath.Join(T, "current")); err != nil {
		return "error not installed\n"
	}
	if u := usersOf(name); len(u) > 0 {
		audit("runtime remove %s REFUSED: in use by %v", name, u)
		return fmt.Sprintf("error runtime %s is in use by %s\n", name, strings.Join(u, ", "))
	}
	// Running programs may still use it through an older root: move it
	// aside now, delete it at the next boot.
	aside := filepath.Join(rtDir, ".removed-"+name+"-"+strconv.FormatInt(time.Now().UnixNano(), 36))
	if err := os.Rename(T, aside); err != nil {
		return "error " + err.Error() + "\n"
	}
	unix.Sync()
	if err := buildRoot(); err != nil {
		return "error " + err.Error() + "\n"
	}
	audit("runtime remove %s ok", name)
	return "ok removed " + name + " -> " + rootSummary() + "\n"
}

// cleanRuntimes (at boot): delete what was set aside and unfinished staging.
func cleanRuntimes() {
	for _, g := range []string{rtDir + "/.removed-*", rtDir + "/*/.removed-*", rtDir + "/*/.staging-*"} {
		for _, d := range mustGlob(g) {
			os.RemoveAll(d)
		}
	}
}

// requireRuntimes: a plugin can only be installed once its runtimes are.
func requireRuntimes(need []string) error {
	have := installedRuntimes()
	var missing []string
	for _, n := range need {
		if _, ok := have[n]; !ok {
			missing = append(missing, n)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("needs runtime %s first", strings.Join(missing, ", "))
	}
	return nil
}

// runInRoot runs argv in the current root and returns its combined output.
func runInRoot(ctx context.Context, envv []string, argv ...string) ([]byte, error) {
	c := exec.CommandContext(ctx, argv[0], argv[1:]...)
	c.Env = envv
	rel, err := inRoot(c)
	if err != nil {
		return nil, err
	}
	defer rel()
	return c.CombinedOutput()
}
