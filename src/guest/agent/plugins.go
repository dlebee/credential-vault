//go:build linux

package main

// Plugin tools on the encrypted disk (labs e14, decided 2026-12-18). The
// vault never downloads anything: the engine on the Mac downloads each file,
// checks its pinned SHA-256 and streams it here over the admin port. This
// side checks the SHA-256 again, unpacks into a staging folder, runs the
// tool once, and only then switches it in:
//
//	/root/.cv/tools/<plugin>/<version>/       the files (bin/, root/, venv/)
//	/root/.cv/tools/<plugin>/current          symlink to the active version
//	/root/.cv/tools/<plugin>/.staging-<v>/    work in progress (removed on boot)
//	/root/.cv/bin/<tool>                      shim: ../tools/<plugin>/current/bin/<tool>
//
// A failed install or update leaves the previous version in place.
//
// Each version folder holds runtimes.json, the runtimes its tools need
// (lab e16): the install is refused until they are on the disk, and a
// runtime can't be removed while a plugin lists it. A plugin may have no
// files at all (Shell): it only records its runtimes. Folders without
// runtimes.json come from a build with a base image; they are set aside at
// boot (migrateOldTools), so the app shows "Reinstall needed".

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"compress/gzip"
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
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/dlebee/credential-vault/src/guest/rpmx"
)

const (
	cvDir    = "/root/.cv"
	toolsDir = cvDir + "/tools"
	shimDir  = cvDir + "/bin"
)

type installArtifact struct {
	Name   string `json:"name"`   // file name
	SHA256 string `json:"sha256"` // pinned
	Size   int64  `json:"size"`   // exact
	Kind   string `json:"kind"`   // binary, tar.gz, zip, rpm, wheel
	Member string `json:"member,omitempty"`
	Bin    string `json:"bin,omitempty"`
}

type installReq struct {
	Plugin    string            `json:"plugin"`
	Version   string            `json:"version"`
	Artifacts []installArtifact `json:"artifacts"`
	Entry     string            `json:"entry,omitempty"` // wheels: "linode-cli=linodecli"
	Check     [][]string        `json:"check,omitempty"` // commands that must succeed, by tool name
	Runtimes  []string          `json:"runtimes"`        // runtimes the tools need (refused until installed)
	Launcher  *launcher         `json:"launcher,omitempty"`
}

// launcher starts an RPM's tool without its shell script: a cvexec script
// with "env K=V" lines and one exec line ($ROOT: the unpacked package).
type launcher struct {
	Env  []string `json:"env"`
	Exec []string `json:"exec"`
}

var (
	idRE   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	verRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)
	fileRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,200}$`)
	binRE  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
)

// cleanStaging removes staging folders left by an install that was cut off.
func cleanStaging() {
	m, _ := filepath.Glob(toolsDir + "/*/.staging-*")
	for _, d := range m {
		os.RemoveAll(d)
	}
}

// installTool reads the request's files from r and installs them. It always
// reads every byte the header announces, so the engine's write never stalls.
func installTool(r *bufio.Reader) string {
	line, err := r.ReadString('\n')
	if err != nil {
		return "error no install header\n"
	}
	var req installReq
	if err := json.Unmarshal([]byte(line), &req); err != nil {
		return "error bad install header\n"
	}
	var total int64
	for _, a := range req.Artifacts {
		if a.Size < 0 || a.Size > 1<<30 {
			return "error bad size\n"
		}
		total += a.Size
	}
	drain := func() { io.CopyN(io.Discard, r, total) }
	if err := req.valid(); err != nil {
		drain()
		return "error " + err.Error() + "\n"
	}
	if err := requireRuntimes(req.Runtimes); err != nil {
		drain()
		audit("plugin install %s %s REFUSED: %v", req.Plugin, req.Version, err)
		return "error " + err.Error() + "\n"
	}
	t0 := time.Now()
	out, err := install(req, r)
	if err != nil {
		audit("plugin install %s %s FAILED: %v", req.Plugin, req.Version, err)
		return "error " + err.Error() + "\n"
	}
	audit("plugin install %s %s ok in %v", req.Plugin, req.Version, time.Since(t0).Round(time.Millisecond))
	return "ok " + out + "\n"
}

func (q installReq) valid() error {
	if !idRE.MatchString(q.Plugin) || !verRE.MatchString(q.Version) || (len(q.Artifacts) == 0 && len(q.Runtimes) == 0) {
		return errors.New("bad plugin or version")
	}
	for _, r := range q.Runtimes {
		if !idRE.MatchString(r) {
			return errors.New("bad runtime name")
		}
	}
	if l := q.Launcher; l != nil {
		if len(l.Exec) == 0 || !binRE.MatchString(l.Exec[0]) {
			return errors.New("bad launcher")
		}
		for _, x := range append(append([]string{}, l.Env...), l.Exec...) {
			if strings.ContainsAny(x, "\n\r") || strings.Contains(x, "..") {
				return errors.New("bad launcher")
			}
		}
	}
	for _, a := range q.Artifacts {
		if !fileRE.MatchString(a.Name) || len(a.SHA256) != 64 {
			return errors.New("bad artifact")
		}
		switch a.Kind {
		case "binary", "tar.gz", "zip", "rpm":
			if !binRE.MatchString(a.Bin) {
				return errors.New("bad tool name")
			}
			if a.Kind != "binary" && (a.Member == "" || strings.Contains(a.Member, "..") || strings.HasPrefix(a.Member, "/")) {
				return errors.New("bad archive member")
			}
		case "wheel":
			if q.Entry == "" {
				return errors.New("wheels need an entry point")
			}
		default:
			return fmt.Errorf("unknown kind %q", a.Kind)
		}
	}
	if q.Entry != "" {
		n, m, ok := strings.Cut(q.Entry, "=")
		if !ok || !binRE.MatchString(n) || !regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.]*$`).MatchString(m) {
			return errors.New("bad entry point")
		}
	}
	return nil
}

func install(req installReq, r *bufio.Reader) (string, error) {
	T := filepath.Join(toolsDir, req.Plugin)
	S := filepath.Join(T, ".staging-"+req.Version)
	// Read (and check) every file first, so the stream is always consumed.
	for _, d := range mustGlob(T + "/.staging-*") {
		os.RemoveAll(d)
	}
	ok := false
	defer func() {
		if !ok {
			os.RemoveAll(S)
		}
	}()
	if err := os.MkdirAll(filepath.Join(S, "dl"), 0o700); err != nil {
		return "", err
	}
	var bad error
	for _, a := range req.Artifacts {
		p := filepath.Join(S, "dl", a.Name)
		f, err := os.OpenFile(p, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			io.CopyN(io.Discard, r, a.Size)
			bad = errors.Join(bad, err)
			continue
		}
		h := sha256.New()
		n, err := io.CopyN(io.MultiWriter(f, h), r, a.Size)
		f.Close()
		if err != nil || n != a.Size {
			return "", fmt.Errorf("%s: the transfer was cut short", a.Name) // stream broken: nothing left to drain
		}
		if got := hex.EncodeToString(h.Sum(nil)); got != a.SHA256 {
			bad = errors.Join(bad, fmt.Errorf("checksum mismatch for %s: got %s, pinned %s", a.Name, got, a.SHA256))
		}
	}
	if bad != nil {
		return "", bad
	}
	bins, err := unpack(req, S)
	if err != nil {
		return "", err
	}
	os.RemoveAll(filepath.Join(S, "dl"))
	if req.Runtimes == nil {
		req.Runtimes = []string{}
	}
	rb, _ := json.Marshal(req.Runtimes)
	if err := os.WriteFile(filepath.Join(S, "runtimes.json"), rb, 0o644); err != nil {
		return "", err
	}
	// Before the switch, a Python tool runs straight from the staged venv
	// (its shim points at "current", which isn't this version yet).
	pre := map[string][]string{}
	if n, m, ok := strings.Cut(req.Entry, "="); ok {
		pre[n] = []string{filepath.Join(S, "venv/bin/python"), "-Im", m}
	}
	for _, c := range req.Check {
		if err := runCheckWith(filepath.Join(S, "bin"), c, pre); err != nil {
			return "", fmt.Errorf("%s does not run: %v", strings.Join(c, " "), err)
		}
	}

	// Switch in: the new version folder, then "current", then the shims.
	prev, _ := os.Readlink(filepath.Join(T, "current"))
	dst := filepath.Join(T, req.Version)
	if _, err := os.Stat(dst); err == nil {
		// Reinstalling the same version: move the old copy aside (cleaned as staging).
		if err := os.Rename(dst, filepath.Join(T, ".staging-old-"+req.Version)); err != nil {
			return "", err
		}
	}
	if err := os.Rename(S, dst); err != nil {
		return "", err
	}
	ok = true
	os.RemoveAll(filepath.Join(T, ".staging-old-"+req.Version))
	if err := switchTo(T, req.Version); err != nil {
		return "", err
	}
	prevBins := binsOf(T, prev)
	if err := writeShims(req.Plugin, bins, prevBins); err != nil {
		return "", err
	}
	for _, c := range req.Check {
		if err := runCheck(shimDir, c); err != nil {
			rollback(req.Plugin, req.Version, prev, bins)
			if prev != "" && prev != req.Version {
				return "", fmt.Errorf("%s does not run after the switch, so %s was put back: %v", strings.Join(c, " "), prev, err)
			}
			return "", fmt.Errorf("%s does not run after the switch: %v", strings.Join(c, " "), err)
		}
	}
	prune(T, req.Version, prev)
	unix.Sync()
	return fmt.Sprintf("installed %s %s (%s on the data disk)", req.Plugin, req.Version, human(diskUsage(dst))), nil
}

func mustGlob(p string) []string { m, _ := filepath.Glob(p); return m }

func unpack(req installReq, S string) ([]string, error) {
	bin := filepath.Join(S, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		return nil, err
	}
	var bins []string
	var wheels []installArtifact
	for _, a := range req.Artifacts {
		src := filepath.Join(S, "dl", a.Name)
		dst := filepath.Join(bin, a.Bin)
		var err error
		switch a.Kind {
		case "binary":
			err = os.Rename(src, dst)
		case "tar.gz":
			err = fromTarGz(src, a.Member, dst)
		case "zip":
			err = fromZip(src, a.Member, dst)
		case "rpm":
			err = fromRPM(src, filepath.Join(S, "root"), a.Member, dst, req.Launcher)
		case "wheel":
			wheels = append(wheels, a)
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("unpacking %s: %w", a.Name, err)
		}
		if err := os.Chmod(dst, 0o755); err != nil {
			return nil, err
		}
		bins = append(bins, a.Bin)
	}
	if len(wheels) > 0 {
		name, err := venv(req, S, wheels)
		if err != nil {
			return nil, err
		}
		bins = append(bins, name)
	}
	return bins, nil
}

func fromTarGz(src, member, dst string) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return fmt.Errorf("%s not in the archive", member)
		}
		if err != nil {
			return err
		}
		if strings.TrimPrefix(h.Name, "./") == member && h.Typeflag == tar.TypeReg {
			return writeFrom(dst, tr)
		}
	}
}

func fromZip(src, member, dst string) error {
	z, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	defer z.Close()
	for _, f := range z.File {
		if f.Name == member && !f.FileInfo().IsDir() {
			rc, err := f.Open()
			if err != nil {
				return err
			}
			defer rc.Close()
			return writeFrom(dst, rc)
		}
	}
	return fmt.Errorf("%s not in the archive", member)
}

func writeFrom(dst string, r io.Reader) error {
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, io.LimitReader(r, 1<<30)); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// fromRPM unpacks an RPM with the agent's own Go unpacker (rpmx: no bsdtar,
// no base image). Paths under /lib64 and /usr/lib64 land in /usr/lib (lab
// e16, gotcha 2). With a launcher, the shim is a cvexec script, so the tool
// needs no shell runtime (az's /usr/bin/az is a bash script).
func fromRPM(src, root, member, dst string, l *launcher) error {
	if err := os.MkdirAll(root, 0o755); err != nil {
		return err
	}
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	_, err = rpmx.Unpack(f, root)
	f.Close()
	if err != nil {
		return err
	}
	if l == nil {
		m := rpmx.Normalize(member)
		if _, err := os.Stat(filepath.Join(root, m)); err != nil {
			return fmt.Errorf("%s not in the package", member)
		}
		return os.WriteFile(dst, []byte("#!/run/cv/cvexec\nexec $HERE/../root/"+m+"\n"), 0o755)
	}
	var b strings.Builder
	b.WriteString("#!/run/cv/cvexec\n")
	for _, e := range l.Env {
		b.WriteString("env " + strings.ReplaceAll(e, "$ROOT", "$HERE/../root") + "\n")
	}
	b.WriteString("exec " + strings.Join(l.Exec, " ") + "\n")
	return os.WriteFile(dst, []byte(b.String()), 0o755)
}

// venv makes a Python virtual environment from hashed wheels, offline.
func venv(req installReq, S string, wheels []installArtifact) (string, error) {
	name, mod, _ := strings.Cut(req.Entry, "=")
	wd := filepath.Join(S, "wheels")
	os.MkdirAll(wd, 0o700)
	var lines []string
	for _, w := range wheels {
		p := filepath.Join(wd, w.Name)
		if err := os.Rename(filepath.Join(S, "dl", w.Name), p); err != nil {
			return "", err
		}
		lines = append(lines, p+" --hash=sha256:"+w.SHA256)
	}
	reqFile := filepath.Join(S, "requirements.txt")
	if err := os.WriteFile(reqFile, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		return "", err
	}
	tmp := filepath.Join(S, "tmp")
	os.MkdirAll(tmp, 0o700)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	run := func(argv ...string) error {
		out, err := runInRoot(ctx, append(append([]string{}, env...), "TMPDIR="+tmp, "PIP_NO_INPUT=1"), argv...)
		if err != nil {
			s := strings.TrimSpace(string(out))
			if len(s) > 600 {
				s = s[len(s)-600:]
			}
			return fmt.Errorf("%v: %s", err, s)
		}
		return nil
	}
	if err := run("python3", "-m", "venv", filepath.Join(S, "venv")); err != nil {
		return "", fmt.Errorf("python venv: %w", err)
	}
	if err := run(filepath.Join(S, "venv/bin/python"), "-m", "pip", "install", "-q", "--disable-pip-version-check",
		"--no-cache-dir", "--no-index", "--no-deps", "--require-hashes", "--only-binary", ":all:", "-r", reqFile); err != nil {
		return "", fmt.Errorf("pip: %w", err)
	}
	os.RemoveAll(wd)
	os.RemoveAll(tmp)
	// Run as venv/bin/python -m, so the venv survives being moved (no
	// console-script shebangs are used; lab e14).
	shim := fmt.Sprintf("#!/run/cv/cvexec\nexec %s/%s/current/venv/bin/python -Im %s\n", toolsDir, req.Plugin, mod)
	return name, os.WriteFile(filepath.Join(S, "bin", name), []byte(shim), 0o755)
}

// runCheck runs one check command: the tool named argv[0] from dir.
func runCheck(dir string, argv []string) error { return runCheckWith(dir, argv, nil) }

func runCheckWith(dir string, argv []string, override map[string][]string) error {
	if len(argv) == 0 || !binRE.MatchString(argv[0]) {
		return errors.New("bad check")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	// The tool from dir if the plugin ships it, else from the vault's PATH
	// (a plugin with no files, such as Shell, checks its runtimes' tools).
	full := append([]string{argv[0]}, argv[1:]...)
	if _, err := os.Lstat(filepath.Join(dir, argv[0])); err == nil {
		full[0] = filepath.Join(dir, argv[0])
	}
	if o, ok := override[argv[0]]; ok {
		full = append(append([]string{}, o...), argv[1:]...)
	}
	c := exec.CommandContext(ctx, full[0], full[1:]...)
	c.Env, c.Dir = env, "/root"
	rel, err := inRoot(c)
	if err != nil {
		return err
	}
	defer rel()
	out, err := c.CombinedOutput()
	if err != nil {
		s := strings.TrimSpace(string(out))
		if len(s) > 300 {
			s = s[:300]
		}
		return fmt.Errorf("%v %s", err, s)
	}
	return nil
}

func switchTo(T, version string) error {
	tmp := filepath.Join(T, "current.new")
	os.Remove(tmp)
	if err := os.Symlink(version, tmp); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(T, "current")) // atomic
}

func binsOf(T, version string) []string {
	if version == "" {
		return nil
	}
	es, _ := os.ReadDir(filepath.Join(T, version, "bin"))
	var out []string
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out
}

// writeShims points /root/.cv/bin/<tool> at the plugin's current version,
// and drops shims of tools the previous version had but this one doesn't.
func writeShims(plugin string, bins, prevBins []string) error {
	if err := os.MkdirAll(shimDir, 0o755); err != nil {
		return err
	}
	keep := map[string]bool{}
	for _, b := range bins {
		keep[b] = true
		tmp := filepath.Join(shimDir, "."+b+".new")
		os.Remove(tmp)
		if err := os.Symlink("../tools/"+plugin+"/current/bin/"+b, tmp); err != nil {
			return err
		}
		if err := os.Rename(tmp, filepath.Join(shimDir, b)); err != nil {
			return err
		}
	}
	for _, b := range prevBins {
		if !keep[b] {
			os.Remove(filepath.Join(shimDir, b))
		}
	}
	return nil
}

// rollback puts the previous version back after a failed switch, or removes
// the plugin's tools if there was none.
func rollback(plugin, version, prev string, bins []string) {
	T := filepath.Join(toolsDir, plugin)
	if prev != "" && prev != version {
		if switchTo(T, prev) == nil {
			writeShims(plugin, binsOf(T, prev), bins)
			os.RemoveAll(filepath.Join(T, version))
			unix.Sync()
			return
		}
	}
	removeShims(plugin)
	os.RemoveAll(T)
	unix.Sync()
}

// prune keeps the active version and the one before it (for rollback).
func prune(T, cur, prev string) {
	es, _ := os.ReadDir(T)
	for _, e := range es {
		n := e.Name()
		if n == "current" || n == cur || n == prev || strings.HasPrefix(n, ".staging-") {
			continue
		}
		os.RemoveAll(filepath.Join(T, n))
	}
}

func removeShims(plugin string) []string {
	es, _ := os.ReadDir(shimDir)
	var out []string
	for _, e := range es {
		l, err := os.Readlink(filepath.Join(shimDir, e.Name()))
		if err == nil && strings.HasPrefix(l, "../tools/"+plugin+"/") {
			os.Remove(filepath.Join(shimDir, e.Name()))
			out = append(out, e.Name())
		}
	}
	return out
}

// installedTools answers "tools": {"<plugin>": "<version>"} for every plugin
// whose current version is on the disk.
func installedTools() string {
	out := map[string]string{}
	es, _ := os.ReadDir(toolsDir)
	for _, e := range es {
		T := filepath.Join(toolsDir, e.Name())
		v, err := os.Readlink(filepath.Join(T, "current"))
		if err != nil {
			continue
		}
		if _, err := os.Stat(filepath.Join(T, v, "runtimes.json")); err == nil {
			out[e.Name()] = v
		}
	}
	b, _ := json.Marshal(out)
	return string(b) + "\n"
}

type removeReq struct {
	Plugin string   `json:"plugin"`
	State  []string `json:"state"` // paths under /root holding its sign-in
}

// removeTool deletes a plugin's tools, shims and sign-in state.
func removeTool(line string) string {
	var req removeReq
	if err := json.Unmarshal([]byte(line), &req); err != nil || !idRE.MatchString(req.Plugin) {
		return "error bad remove request\n"
	}
	var done []string
	for _, s := range req.State {
		c := filepath.Clean(s)
		if c == "." || c == "" || strings.HasPrefix(c, "/") || strings.HasPrefix(c, "..") || strings.Contains(c, "/../") || c == ".cv" || strings.HasPrefix(c, ".cv/") {
			return "error bad state path " + s + "\n"
		}
	}
	shims := removeShims(req.Plugin)
	if err := os.RemoveAll(filepath.Join(toolsDir, req.Plugin)); err != nil {
		return "error " + err.Error() + "\n"
	}
	for _, s := range req.State {
		p := filepath.Join("/root", filepath.Clean(s))
		if _, err := os.Lstat(p); err == nil {
			if err := os.RemoveAll(p); err != nil {
				return "error " + err.Error() + "\n"
			}
			done = append(done, "~/"+filepath.Clean(s))
		}
	}
	unix.Sync()
	sort.Strings(shims)
	audit("plugin remove %s tools=%v state=%v", req.Plugin, shims, done)
	b, _ := json.Marshal(map[string]any{"tools": shims, "state": done})
	return "ok " + string(b) + "\n"
}

// migrateOldTools (at boot) sets aside tools installed by a build with a
// base image: their shims are #!/bin/sh scripts or depend on the base's
// python, and they have no runtimes.json. The app then shows "Reinstall
// needed"; the plugins' sign-ins (~/.azure, ~/.config/gh, ...) stay.
func migrateOldTools() {
	es, _ := os.ReadDir(toolsDir)
	for _, e := range es {
		n := e.Name()
		if strings.HasPrefix(n, ".") {
			if strings.HasPrefix(n, ".pre-runtimes-") {
				os.RemoveAll(filepath.Join(toolsDir, n)) // set aside at an earlier boot
			}
			continue
		}
		T := filepath.Join(toolsDir, n)
		v, err := os.Readlink(filepath.Join(T, "current"))
		if err == nil {
			if _, err := os.Stat(filepath.Join(T, v, "runtimes.json")); err == nil {
				continue
			}
		}
		shims := removeShims(n)
		if err := os.Rename(T, filepath.Join(toolsDir, ".pre-runtimes-"+n+"-"+strconv.FormatInt(time.Now().UnixNano(), 36))); err != nil {
			say("migrate %s: %v", n, err)
			continue
		}
		say("plugin %s %s was installed for the old base image: set aside, reinstall needed", n, v)
		audit("plugin %s %s: tools from a build with a base image set aside (shims %v); reinstall needed, sign-in kept", n, v, shims)
	}
	unix.Sync()
}

func human(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%d MB", n>>20)
	default:
		return fmt.Sprintf("%d KB", n>>10)
	}
}
