// Package rpmx unpacks an RPM's payload into a directory, in pure Go (no
// rpm, rpm2cpio, bsdtar or cpio). Scriptlets are never run.
//
// It is meant for "runtime" layers that are later stacked with overlayfs, so
// it applies Azure Linux 3's usr-merge aliases itself: a path under /bin,
// /sbin, /lib or /lib64, /usr/lib64 is written under /usr/bin, /usr/sbin or
// /usr/lib. Otherwise a layer would contain a real "lib" directory that hides
// the "lib -> usr/lib" symlink of the layer below.
package rpmx

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
)

// Aliases maps a usr-merged top directory to where its files really live.
// They come from Azure Linux 3's "filesystem" package (checked in the lab).
var Aliases = map[string]string{
	"bin":       "usr/bin",
	"sbin":      "usr/sbin",
	"lib":       "usr/lib",
	"lib64":     "usr/lib",
	"usr/lib64": "usr/lib",
}

// Normalize maps p (no leading slash) through Aliases.
func Normalize(p string) string {
	for {
		changed := false
		for from, to := range Aliases {
			if p == from || strings.HasPrefix(p, from+"/") {
				p = to + strings.TrimPrefix(p, from)
				changed = true
			}
		}
		if !changed {
			return p
		}
	}
}

// Stats is what one unpack wrote.
type Stats struct {
	Files, Dirs, Links, Hardlinks int
	Bytes                         int64
	Compressor                    string
	Aliased                       int      // entries moved by Aliases
	Skipped                       []string // alias symlinks themselves (owned by the layer below)
}

const (
	tagPayloadCompressor = 1125
)

func readHeader(r io.Reader, pad bool) (map[int32][]byte, int64, error) {
	var h [16]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, 0, err
	}
	if h[0] != 0x8e || h[1] != 0xad || h[2] != 0xe8 {
		return nil, 0, errors.New("bad header magic")
	}
	n := int64(binary.BigEndian.Uint32(h[8:]))
	size := int64(binary.BigEndian.Uint32(h[12:]))
	if n > 1<<16 || size > 64<<20 {
		return nil, 0, errors.New("header too big")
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
		io.CopyN(io.Discard, r, p)
		total += p
	}
	tags := map[int32][]byte{}
	for i := int64(0); i < n; i++ {
		e := idx[i*16:]
		tag := int32(binary.BigEndian.Uint32(e))
		typ := binary.BigEndian.Uint32(e[4:])
		off := int64(binary.BigEndian.Uint32(e[8:]))
		if typ == 6 && off < size { // STRING
			end := bytes.IndexByte(store[off:], 0)
			if end >= 0 {
				tags[tag] = store[off : off+int64(end)]
			}
		}
	}
	return tags, total, nil
}

// Unpack writes the RPM read from r under dst (which must exist).
func Unpack(r io.Reader, dst string) (*Stats, error) {
	br := bufio.NewReaderSize(r, 1<<20)
	lead := make([]byte, 96)
	if _, err := io.ReadFull(br, lead); err != nil {
		return nil, err
	}
	if !bytes.Equal(lead[:4], []byte{0xed, 0xab, 0xee, 0xdb}) {
		return nil, errors.New("not an RPM")
	}
	if _, _, err := readHeader(br, true); err != nil { // signature
		return nil, fmt.Errorf("signature header: %w", err)
	}
	tags, _, err := readHeader(br, false)
	if err != nil {
		return nil, fmt.Errorf("header: %w", err)
	}
	st := &Stats{Compressor: string(tags[tagPayloadCompressor])}
	var payload io.Reader
	switch st.Compressor {
	case "zstd":
		d, err := zstd.NewReader(br, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(1<<31))
		if err != nil {
			return nil, err
		}
		defer d.Close()
		payload = d
	case "gzip", "":
		g, err := gzip.NewReader(br)
		if err != nil {
			return nil, err
		}
		payload = g
	default:
		return nil, fmt.Errorf("payload compressor %q not supported", st.Compressor)
	}
	return st, cpio(payload, dst, st)
}

type pending struct{ paths []string }

func hexn(b []byte) (int64, error) { return strconv.ParseInt(string(b), 16, 64) }

// cpio reads a "newc" archive. Hard links: every name of an inode comes with
// size 0 except the last one, which carries the data.
func cpio(r io.Reader, dst string, st *Stats) error {
	links := map[int64]*pending{}
	var off int64
	skip := func(n int64) error {
		_, err := io.CopyN(io.Discard, r, n)
		off += n
		return err
	}
	align := func() error {
		if off%4 != 0 {
			return skip(4 - off%4)
		}
		return nil
	}
	for {
		var h [110]byte
		if _, err := io.ReadFull(r, h[:]); err != nil {
			return fmt.Errorf("cpio: %w", err)
		}
		off += 110
		if string(h[:6]) != "070701" && string(h[:6]) != "070702" {
			return fmt.Errorf("cpio: bad magic %q", h[:6])
		}
		ino, _ := hexn(h[6:14])
		mode, _ := hexn(h[14:22])
		nlink, _ := hexn(h[38:46])
		mtime, _ := hexn(h[46:54])
		size, _ := hexn(h[54:62])
		namesize, _ := hexn(h[94:102])
		nb := make([]byte, namesize)
		if _, err := io.ReadFull(r, nb); err != nil {
			return err
		}
		off += namesize
		if err := align(); err != nil {
			return err
		}
		name := strings.TrimRight(string(nb), "\x00")
		if name == "TRAILER!!!" {
			return nil
		}
		rel := path.Clean(strings.TrimPrefix(strings.TrimPrefix(name, "."), "/"))
		if rel == "." || rel == ".." || strings.HasPrefix(rel, "../") {
			return fmt.Errorf("unsafe path %q", name)
		}
		norm := Normalize(rel)
		isAliasLink := mode&0o170000 == 0o120000 && Aliases[rel] != ""
		if isAliasLink {
			norm = rel // the alias symlink itself stays where it is
		}
		if norm != rel {
			st.Aliased++
		}
		full := filepath.Join(dst, filepath.FromSlash(norm))
		if err := safeParent(dst, full); err != nil {
			return err
		}
		perm := os.FileMode(mode & 0o7777)
		switch mode & 0o170000 {
		case 0o040000:
			if err := os.MkdirAll(full, 0o755); err != nil {
				return err
			}
			os.Chmod(full, perm)
			st.Dirs++
		case 0o120000:
			t := make([]byte, size)
			if _, err := io.ReadFull(r, t); err != nil {
				return err
			}
			off += size
			if isAliasLink {
				st.Skipped = append(st.Skipped, rel+" -> "+string(t))
				// keep the symlink: this is the layer that owns it
			}
			os.MkdirAll(filepath.Dir(full), 0o755)
			os.Remove(full)
			if err := os.Symlink(string(t), full); err != nil {
				return err
			}
			st.Links++
		case 0o100000:
			os.MkdirAll(filepath.Dir(full), 0o755)
			if nlink > 1 && size == 0 {
				p := links[ino]
				if p == nil {
					p = &pending{}
					links[ino] = p
				}
				p.paths = append(p.paths, full)
				break
			}
			os.Remove(full)
			f, err := os.OpenFile(full, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
			if err != nil {
				return err
			}
			n, err := io.CopyN(f, r, size)
			off += n
			f.Close()
			if err != nil {
				return err
			}
			os.Chmod(full, perm)
			// A file keeps the time its package gives it. Compiled Python
			// in a package is valid for its source's packaged time: with
			// the time of the unpack instead, Python would write every
			// compiled file again into the installed tree, which must
			// stay as it was unpacked.
			if mtime > 0 {
				t := time.Unix(mtime, 0)
				os.Chtimes(full, t, t)
			}
			st.Files++
			st.Bytes += size
			if p := links[ino]; p != nil && nlink > 1 {
				for _, o := range p.paths {
					os.Remove(o)
					if err := os.Link(full, o); err != nil {
						return err
					}
					st.Hardlinks++
				}
				delete(links, ino)
			}
		default:
			// devices, fifos: not needed in a layer
			if err := skip(size); err != nil {
				return err
			}
		}
		if err := align(); err != nil {
			return err
		}
	}
}

// safeParent refuses a path whose parent, inside dst, goes through a
// symlink: that write could land outside the layer.
func safeParent(dst, full string) error {
	rel, err := filepath.Rel(dst, filepath.Dir(full))
	if err != nil || strings.HasPrefix(rel, "..") {
		return fmt.Errorf("path escapes the layer: %s", full)
	}
	cur := dst
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		if part == "." || part == "" {
			continue
		}
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if err != nil {
			return nil // not there yet: MkdirAll makes a real directory
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("path goes through a symlink: %s", cur)
		}
	}
	return nil
}

// SonameLinks does what %post /sbin/ldconfig would for a layer: for every
// shared library under the library directories, make the SONAME symlink
// (libsqlite3.so.0 -> libsqlite3.so.0.8.6) if the package didn't ship it.
func SonameLinks(root string) ([]string, error) {
	var made []string
	for _, d := range []string{"usr/lib"} {
		dir := filepath.Join(root, d)
		es, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range es {
			if !e.Type().IsRegular() || !strings.Contains(e.Name(), ".so") {
				continue
			}
			f, err := elf.Open(filepath.Join(dir, e.Name()))
			if err != nil {
				continue
			}
			sn, _ := f.DynString(elf.DT_SONAME)
			f.Close()
			if len(sn) != 1 || sn[0] == e.Name() || strings.Contains(sn[0], "/") {
				continue
			}
			link := filepath.Join(dir, sn[0])
			if _, err := os.Lstat(link); err == nil {
				continue
			}
			if err := os.Symlink(e.Name(), link); err != nil {
				return made, err
			}
			made = append(made, sn[0]+" -> "+e.Name())
		}
	}
	return made, nil
}
