// Command images builds the vault's amd64 kernel and initramfs for Windows
// into apps/windows/images/out. It needs only Go. The URLs, SHA-256 pins and
// module list are read out of apps/macos/images/build.sh, so both systems
// boot the same files. Two differ in form, to start faster: the kernel is
// also stored unpacked (vmlinux), and the initramfs is not compressed.
//
//	go run ./apps/windows/images
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

func main() {
	repo := flag.String("repo", ".", "credential-vault checkout")
	cache := flag.String("cache", "", "downloaded packages; default apps/windows/images/cache")
	out := flag.String("out", "", "default apps/windows/images/out")
	flag.Parse()
	here := filepath.Join(*repo, "apps", "windows", "images")
	if *cache == "" {
		*cache = filepath.Join(here, "cache")
	}
	if *out == "" {
		*out = filepath.Join(here, "out")
	}
	err := os.MkdirAll(*out, 0o755)
	if err == nil {
		err = buildImage(*repo, *cache, *out)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "images:", err)
		os.Exit(1)
	}
}

// unpackKernel takes the ELF kernel out of a gzip bzImage, so the host does
// once, when the image is built, what the guest would do at every boot.
func unpackKernel(bz []byte) ([]byte, error) {
	if len(bz) < 0x300 || string(bz[0x202:0x206]) != "HdrS" {
		return nil, fmt.Errorf("not a bzImage")
	}
	le := binary.LittleEndian
	at := (int(bz[0x1f1])+1)*512 + int(le.Uint32(bz[0x248:]))
	n := int(le.Uint32(bz[0x24c:]))
	if at < 0 || n < 0 || at+n > len(bz) {
		return nil, fmt.Errorf("bad bzImage payload")
	}
	z, err := gzip.NewReader(bytes.NewReader(bz[at : at+n]))
	if err != nil {
		return nil, err
	}
	z.Multistream(false)
	return io.ReadAll(z)
}

type entry struct {
	mode uint32
	data []byte
}

func buildImage(repo, cache, out string) error {
	raw, err := os.ReadFile(filepath.Join(repo, "apps/macos/images/build.sh"))
	if err != nil {
		return err
	}
	sh := strings.ReplaceAll(string(raw), "\r", "")
	vars := map[string]string{}
	for _, v := range []string{"ALPINE", "KVER", "KREL"} {
		m := regexp.MustCompile(`(?m)^` + v + `=(\S+)`).FindStringSubmatch(sh)
		if m == nil {
			return fmt.Errorf("%s not found in build.sh", v)
		}
		vars[v] = m[1]
	}
	files := map[string]entry{} // everything in the packages, by path
	links := map[string]string{}
	for _, m := range regexp.MustCompile(`(?m)^fetch "([^"]*x86_64[^"]*)" \S+ ([0-9a-f]{64})`).FindAllStringSubmatch(sh, -1) {
		url := os.Expand(m[1], func(k string) string { return vars[k] })
		b, err := fetch(cache, url, m[2])
		if err != nil {
			return err
		}
		if err := readAPK(b, files, links); err != nil {
			return fmt.Errorf("%s: %w", url, err)
		}
	}
	find := func(p string) ([]byte, error) {
		for i := 0; i < 8; i++ {
			if f, ok := files[p]; ok {
				return f.data, nil
			}
			l, ok := links[p]
			if !ok {
				break
			}
			if p = path.Join(path.Dir(p), l); strings.HasPrefix(l, "/") {
				p = l[1:]
			}
		}
		return nil, fmt.Errorf("missing %s", p)
	}

	root := map[string]entry{}
	add := func(p string, mode uint32, b []byte) {
		for d := path.Dir(p); d != "."; d = path.Dir(d) {
			root[d] = entry{mode: 0o40755}
		}
		root[p] = entry{mode, b}
	}
	for _, d := range strings.Fields("mods bin sbin lib usr/lib etc run tmp root dev proc sys") {
		add(d, 0o40755, nil)
	}
	mods := regexp.MustCompile(`(?s)for m in (.*?); do`).FindStringSubmatch(sh)
	kernel := "lib/modules/" + vars["KVER"] + "-0-virt/kernel/"
	for _, m := range strings.Fields(strings.ReplaceAll(mods[1], "\\\n", " ")) {
		if b, err := find(kernel + m + ".ko.gz"); err == nil {
			z, err := gzip.NewReader(bytes.NewReader(b))
			if err != nil {
				return err
			}
			if b, err = io.ReadAll(z); err != nil {
				return err
			}
			add("mods/"+path.Base(m)+".ko", 0o100644, b)
		}
	}
	for dst, src := range map[string]string{"sbin/cryptsetup": "sbin/cryptsetup", "sbin/mke2fs": "sbin/mke2fs", "etc/mke2fs.conf": "etc/mke2fs.conf",
		"bin/busybox": "bin/busybox.static", "lib/ld-musl-x86_64.so.1": "lib/ld-musl-x86_64.so.1"} {
		b, err := find(src)
		if err != nil {
			b, err = find("usr/" + src)
		}
		if err != nil {
			return err
		}
		add(dst, 0o100755, b)
	}
	add("lib/libc.musl-x86_64.so.1", 0o120777, []byte("ld-musl-x86_64.so.1"))
	for _, a := range strings.Fields("mount umount mkdir mknod ln cat sync sleep") {
		add("bin/"+a, 0o120777, []byte("busybox"))
	}
	libs := regexp.MustCompile(`(?s)for l in (.*?); do`).FindStringSubmatch(sh)
	for _, l := range strings.Fields(strings.ReplaceAll(libs[1], "\\\n", " ")) {
		b, err := find("usr/lib/" + l)
		if err != nil {
			b, err = find("lib/" + l)
		}
		if err != nil {
			return err
		}
		add("usr/lib/"+l, 0o100755, b)
	}
	tmp, err := os.MkdirTemp("", "cv-init")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	initBin := filepath.Join(tmp, "init")
	abs, _ := filepath.Abs(initBin)
	args := []string{"build", "-trimpath", "-ldflags=-s -w", "-o", abs}
	cmd := exec.Command("go", append(args, "./apps/macos/images/init")...)
	cmd.Dir, cmd.Env = repo, append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0")
	if o, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("build init: %w\n%s", err, o)
	}
	b, err := os.ReadFile(initBin)
	if err != nil {
		return err
	}
	add("init", 0o100755, b)

	cpio := writeCPIO(root)
	bz, err := find("boot/vmlinuz-virt")
	if err != nil {
		return err
	}
	vmlinux, err := unpackKernel(bz)
	if err != nil {
		return err
	}
	for n, b := range map[string][]byte{"vmlinuz": bz, "vmlinux": vmlinux, "initramfs.cpio": cpio} {
		if err := os.WriteFile(filepath.Join(out, n), b, 0o644); err != nil {
			return err
		}
		fmt.Printf("%-16s %6.1f MB\n", n, float64(len(b))/1e6)
	}
	return nil
}

func fetch(cache, url, sha string) ([]byte, error) {
	file := filepath.Join(cache, path.Base(url))
	b, err := os.ReadFile(file)
	if err != nil {
		r, err := http.Get(url)
		if err != nil {
			return nil, err
		}
		defer r.Body.Close()
		if r.StatusCode != 200 {
			return nil, fmt.Errorf("%s: %s", url, r.Status)
		}
		if b, err = io.ReadAll(r.Body); err != nil {
			return nil, err
		}
	}
	if s := sha256.Sum256(b); hex.EncodeToString(s[:]) != sha {
		return nil, fmt.Errorf("checksum mismatch: %s", url)
	}
	os.MkdirAll(filepath.Dir(file), 0o755)
	return b, os.WriteFile(file, b, 0o644)
}

func readAPK(b []byte, files map[string]entry, links map[string]string) error {
	z, err := gzip.NewReader(bytes.NewReader(b)) // three gzip members, one tar
	if err != nil {
		return err
	}
	t := tar.NewReader(z)
	for {
		h, err := t.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		switch n := path.Clean(h.Name); h.Typeflag {
		case tar.TypeReg:
			d, err := io.ReadAll(t)
			if err != nil {
				return err
			}
			files[n] = entry{data: d}
		case tar.TypeSymlink:
			links[n] = h.Linkname
		}
	}
}

func writeCPIO(root map[string]entry) []byte {
	names := make([]string, 0, len(root))
	for n := range root {
		names = append(names, n)
	}
	sort.Strings(names) // parents before children
	var o bytes.Buffer
	pad := func() {
		for o.Len()%4 != 0 {
			o.WriteByte(0)
		}
	}
	put := func(i int, n string, e entry) {
		fmt.Fprintf(&o, "070701%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x",
			i, e.mode, 0, 0, 1, 0, len(e.data), 0, 0, 0, 0, len(n)+1, 0)
		o.WriteString(n + "\x00")
		pad()
		o.Write(e.data)
		pad()
	}
	for i, n := range names {
		put(i+1, n, root[n])
	}
	put(0, "TRAILER!!!", entry{})
	return o.Bytes()
}
