//go:build live

package live

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/dlebee/credential-vault/core/resolver"
	"github.com/dlebee/credential-vault/spec/manifest"
	"github.com/klauspost/compress/zstd"
)

const (
	kindBinary = "binary"
	kindTarGz  = "tar.gz"
	kindZip    = "zip"
	kindRPM    = "rpm"
	kindWheel  = "wheel"
)

func detectKind(name, url string, body []byte) string {
	lower := strings.ToLower(url + " " + name)
	switch {
	case bytes.HasPrefix(body, []byte{0xed, 0xab, 0xee, 0xdb}):
		return kindRPM
	case bytes.HasPrefix(body, []byte{0x1f, 0x8b}):
		return kindTarGz
	case bytes.HasPrefix(body, []byte{'P', 'K', 0x03, 0x04}):
		if strings.HasSuffix(lower, ".whl") || strings.Contains(lower, ".whl?") || strings.Contains(lower, "pythonhosted.org") {
			return kindWheel
		}
		return kindZip
	case bytes.HasPrefix(body, []byte{0x7f, 'E', 'L', 'F'}):
		return kindBinary
	case strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz"):
		return kindTarGz
	case strings.HasSuffix(lower, ".zip"):
		return kindZip
	case strings.HasSuffix(lower, ".rpm"):
		return kindRPM
	case strings.HasSuffix(lower, ".whl"):
		return kindWheel
	default:
		return kindBinary
	}
}

// unpackTool extracts the download with the kind the lock or manifest
// declares (binary, tar.gz, zip, rpm, wheel). When member is set it
// requires exactly that path after expanding {version} and {arch}.
// Guessing is used only when those fields are absent.
func unpackTool(tool manifest.Tool, locked resolver.Locked, arch string, body []byte, dstDir string) (member string, kind string, err error) {
	if err := os.MkdirAll(dstDir, 0o700); err != nil {
		return "", "", err
	}
	kind = locked.Kind
	if kind == "" {
		kind = tool.Kind
	}
	if kind == "" {
		kind = detectKind(locked.Name, locked.URL, body)
	}
	src := filepath.Join(dstDir, "download")
	if err := os.WriteFile(src, body, 0o600); err != nil {
		return "", kind, err
	}
	root := filepath.Join(dstDir, "root")
	switch kind {
	case kindBinary:
		out := filepath.Join(dstDir, locked.Name)
		if err := os.WriteFile(out, body, 0o755); err != nil {
			return "", kind, err
		}
		return out, kind, nil
	case kindTarGz:
		if err := extractTarGz(src, root); err != nil {
			return "", kind, err
		}
	case kindZip, kindWheel:
		if err := extractZip(src, root); err != nil {
			return "", kind, err
		}
	case kindRPM:
		if err := extractRPM(src, root); err != nil {
			return "", kind, err
		}
	default:
		return "", kind, fmt.Errorf("unknown artifact kind %q", kind)
	}
	if kind == kindWheel {
		entry := locked.Entry
		if entry == "" {
			entry = tool.Entry
		}
		found, err := findWheelEntry(root, entry)
		if err != nil {
			return "", kind, err
		}
		return found, kind, nil
	}
	want := locked.Member
	if want == "" {
		want = expandPlaceholders(tool.Member, locked.Name, locked.Version, arch)
	}
	if want != "" {
		found, err := exactMember(root, want)
		if err != nil {
			return "", kind, err
		}
		return found, kind, nil
	}
	found, err := findMember(root, locked.Name, locked.Version, arch)
	if err != nil {
		return "", kind, err
	}
	return found, kind, nil
}

func exactMember(root, member string) (string, error) {
	rel := strings.TrimPrefix(member, "./")
	candidates := []string{rel, rpmAlias(rel)}
	for _, c := range candidates {
		p := filepath.Join(root, filepath.FromSlash(c))
		st, err := os.Stat(p)
		if err != nil {
			continue
		}
		if st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0 {
			return p, nil
		}
	}
	return "", fmt.Errorf("member %q not found under %s", member, root)
}

func findWheelEntry(root, entry string) (string, error) {
	if entry == "" {
		return "", fmt.Errorf("wheel has no entry module")
	}
	for _, name := range []string{"__init__.py", "__main__.py"} {
		p := filepath.Join(root, entry, name)
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			return p, nil
		}
	}
	return "", fmt.Errorf("wheel is missing %s/__init__.py and %s/__main__.py", entry, entry)
}

func findMember(root, tool, version, arch string) (string, error) {
	candidates := []string{
		tool,
		filepath.Join("bin", tool),
		filepath.Join("usr", "bin", tool),
		filepath.Join("usr", "local", "bin", tool),
	}
	linuxArch := arch
	if arch == "amd64" {
		linuxArch = "amd64"
	}
	candidates = append(candidates,
		filepath.Join(tool+"_"+version+"_linux_"+arch, "bin", tool),
		filepath.Join("bin", "linux_"+linuxArch, tool),
		filepath.Join("bin", "linux_"+arch, tool),
	)
	for _, rel := range candidates {
		p := filepath.Join(root, rel)
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			return p, nil
		}
	}
	var found string
	_ = filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil || info == nil || info.IsDir() {
			return nil
		}
		if info.Name() == tool && info.Mode().IsRegular() {
			found = p
			return io.EOF
		}
		return nil
	})
	if found != "" {
		return found, nil
	}
	return "", fmt.Errorf("executable member %q not found under %s", tool, root)
}

func extractTarGz(src, dst string) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	return extractTar(gz, dst)
}

func extractTar(r io.Reader, dst string) error {
	if err := os.MkdirAll(dst, 0o700); err != nil {
		return err
	}
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		name := strings.TrimPrefix(h.Name, "./")
		if name == "" || strings.Contains(name, "..") {
			continue
		}
		target := filepath.Join(dst, filepath.FromSlash(name))
		if !strings.HasPrefix(target, filepath.Clean(dst)+string(os.PathSeparator)) && target != filepath.Clean(dst) {
			return fmt.Errorf("tar path escapes: %s", h.Name)
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			if err := writeFrom(target, tr, h.FileInfo().Mode()); err != nil {
				return err
			}
		case tar.TypeSymlink:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			_ = os.Remove(target)
			if err := os.Symlink(h.Linkname, target); err != nil {
				return err
			}
		}
	}
}

func extractZip(src, dst string) error {
	z, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	defer z.Close()
	if err := os.MkdirAll(dst, 0o700); err != nil {
		return err
	}
	for _, f := range z.File {
		name := strings.TrimPrefix(f.Name, "./")
		if name == "" || strings.Contains(name, "..") {
			continue
		}
		target := filepath.Join(dst, filepath.FromSlash(name))
		if !strings.HasPrefix(target, filepath.Clean(dst)+string(os.PathSeparator)) && target != filepath.Clean(dst) {
			return fmt.Errorf("zip path escapes: %s", f.Name)
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		err = writeFrom(target, rc, f.Mode())
		_ = rc.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func writeFrom(dst string, r io.Reader, mode os.FileMode) error {
	if mode == 0 {
		mode = 0o644
	}
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode.Perm())
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(f, r)
	closeErr := f.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}

// extractRPM unpacks an RPM payload the way the old guest did: skip the
// headers, decompress gzip or zstd, read newc cpio. Scriptlets are not run.
func extractRPM(src, dst string) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	br := bufio.NewReaderSize(f, 1<<20)
	lead := make([]byte, 96)
	if _, err := io.ReadFull(br, lead); err != nil {
		return err
	}
	if !bytes.Equal(lead[:4], []byte{0xed, 0xab, 0xee, 0xdb}) {
		return fmt.Errorf("not an RPM")
	}
	if _, _, err := readRPMHeader(br, true); err != nil {
		return fmt.Errorf("signature header: %w", err)
	}
	tags, _, err := readRPMHeader(br, false)
	if err != nil {
		return fmt.Errorf("header: %w", err)
	}
	compressor := string(tags[1125])
	var payload io.Reader
	switch compressor {
	case "zstd":
		d, err := zstd.NewReader(br, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(1<<31))
		if err != nil {
			return err
		}
		defer d.Close()
		payload = d
	case "gzip", "":
		g, err := gzip.NewReader(br)
		if err != nil {
			return err
		}
		defer g.Close()
		payload = g
	default:
		return fmt.Errorf("payload compressor %q not supported", compressor)
	}
	return extractCpio(payload, dst)
}

func readRPMHeader(r io.Reader, pad bool) (map[int32][]byte, int64, error) {
	var h [16]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, 0, err
	}
	if h[0] != 0x8e || h[1] != 0xad || h[2] != 0xe8 {
		return nil, 0, fmt.Errorf("bad header magic")
	}
	n := int64(binary.BigEndian.Uint32(h[8:]))
	size := int64(binary.BigEndian.Uint32(h[12:]))
	if n > 1<<16 || size > 64<<20 {
		return nil, 0, fmt.Errorf("header too big")
	}
	idx := make([]byte, n*16)
	if _, err := io.ReadFull(r, idx); err != nil {
		return nil, 0, err
	}
	store := make([]byte, size)
	if _, err := io.ReadFull(r, store); err != nil {
		return nil, 0, err
	}
	total := 16 + n*16 + size
	if pad && total%8 != 0 {
		p := 8 - total%8
		if _, err := io.CopyN(io.Discard, r, p); err != nil {
			return nil, 0, err
		}
		total += p
	}
	tags := map[int32][]byte{}
	for i := int64(0); i < n; i++ {
		e := idx[i*16:]
		tag := int32(binary.BigEndian.Uint32(e))
		typ := binary.BigEndian.Uint32(e[4:])
		off := int64(binary.BigEndian.Uint32(e[8:]))
		if typ == 6 && off < size {
			end := bytes.IndexByte(store[off:], 0)
			if end >= 0 {
				tags[tag] = store[off : off+int64(end)]
			}
		}
	}
	return tags, total, nil
}

func extractCpio(r io.Reader, dst string) error {
	if err := os.MkdirAll(dst, 0o700); err != nil {
		return err
	}
	br := bufio.NewReader(r)
	for {
		hdr := make([]byte, 110)
		if _, err := io.ReadFull(br, hdr); err != nil {
			return err
		}
		if string(hdr[:6]) != "070701" && string(hdr[:6]) != "070702" {
			return fmt.Errorf("cpio: bad magic %q", hdr[:6])
		}
		namesize, err := strconv.ParseInt(string(hdr[94:102]), 16, 64)
		if err != nil {
			return err
		}
		filesize, err := strconv.ParseInt(string(hdr[54:62]), 16, 64)
		if err != nil {
			return err
		}
		mode, err := strconv.ParseInt(string(hdr[14:22]), 16, 64)
		if err != nil {
			return err
		}
		nameBuf := make([]byte, namesize)
		if _, err := io.ReadFull(br, nameBuf); err != nil {
			return err
		}
		name := string(bytes.TrimRight(nameBuf, "\x00"))
		if err := skipPad4(br, 110+namesize); err != nil {
			return err
		}
		if name == "TRAILER!!!" {
			return nil
		}
		name = strings.TrimPrefix(name, "./")
		name = rpmAlias(name)
		if name == "" || strings.Contains(name, "..") {
			if _, err := io.CopyN(io.Discard, br, filesize); err != nil {
				return err
			}
			if err := skipPad4(br, filesize); err != nil {
				return err
			}
			continue
		}
		target := filepath.Join(dst, filepath.FromSlash(name))
		switch mode & 0170000 {
		case 0040000: // dir
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
		case 0120000: // symlink
			buf := make([]byte, filesize)
			if _, err := io.ReadFull(br, buf); err != nil {
				return err
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			_ = os.Remove(target)
			_ = os.Symlink(string(buf), target)
		case 0100000: // regular
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			if err := writeFrom(target, io.LimitReader(br, filesize), os.FileMode(mode)); err != nil {
				return err
			}
		default:
			if _, err := io.CopyN(io.Discard, br, filesize); err != nil {
				return err
			}
		}
		if err := skipPad4(br, filesize); err != nil {
			return err
		}
	}
}

func skipPad4(r io.Reader, n int64) error {
	if n%4 == 0 {
		return nil
	}
	_, err := io.CopyN(io.Discard, r, 4-n%4)
	return err
}

func rpmAlias(p string) string {
	aliases := map[string]string{
		"bin": "usr/bin", "sbin": "usr/sbin", "lib": "usr/lib",
		"lib64": "usr/lib", "usr/lib64": "usr/lib",
	}
	for {
		changed := false
		for from, to := range aliases {
			if p == from || strings.HasPrefix(p, from+"/") {
				p = to + strings.TrimPrefix(p, from)
				changed = true
			}
		}
		if !changed {
			return path.Clean(p)
		}
	}
}
