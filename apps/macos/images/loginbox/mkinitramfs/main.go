// Command mkinitramfs writes a directory as a gzip-compressed newc cpio
// archive, the same bytes every time: entries sorted, owned by root,
// numbered inodes, no device numbers, one fixed time, and a gzip header
// with no name or time. The login box image build uses it so the release
// can be rebuilt and compared.
//
//	go run ./apps/macos/images/loginbox/mkinitramfs <dir> <mtime-seconds> > initramfs.gz
package main

import (
	"bufio"
	"compress/gzip"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: mkinitramfs <dir> <mtime-seconds>")
		os.Exit(2)
	}
	mtime, err := strconv.ParseInt(os.Args[2], 10, 64)
	if err != nil || mtime < 0 {
		fmt.Fprintln(os.Stderr, "mkinitramfs: bad mtime")
		os.Exit(2)
	}
	out := bufio.NewWriter(os.Stdout)
	if err := write(out, os.Args[1], mtime); err != nil {
		fmt.Fprintln(os.Stderr, "mkinitramfs:", err)
		os.Exit(1)
	}
	if err := out.Flush(); err != nil {
		fmt.Fprintln(os.Stderr, "mkinitramfs:", err)
		os.Exit(1)
	}
}

func write(w io.Writer, dir string, mtime int64) error {
	gz, err := gzip.NewWriterLevel(w, gzip.BestCompression)
	if err != nil {
		return err
	}
	var names []string
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		names = append(names, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		return err
	}
	sort.Strings(names)
	for i, name := range names {
		p := filepath.Join(dir, filepath.FromSlash(name))
		st, err := os.Lstat(p)
		if err != nil {
			return err
		}
		var mode uint32
		var body []byte
		nlink := uint32(1)
		switch {
		case st.Mode().IsDir():
			mode = 0o040000 | uint32(st.Mode().Perm())
			nlink = 2
		case st.Mode()&fs.ModeSymlink != 0:
			t, err := os.Readlink(p)
			if err != nil {
				return err
			}
			mode = 0o120000 | 0o777
			body = []byte(t)
		case st.Mode().IsRegular():
			mode = 0o100000 | uint32(st.Mode().Perm())
			if body, err = os.ReadFile(p); err != nil {
				return err
			}
		default:
			return fmt.Errorf("%s: only files, folders and links are supported", name)
		}
		if err := entry(gz, name, uint32(i+1), mode, nlink, mtime, body); err != nil {
			return err
		}
	}
	if err := entry(gz, "TRAILER!!!", 0, 0, 1, 0, nil); err != nil {
		return err
	}
	return gz.Close()
}

// entry writes one newc header, the name and the body, each padded to 4.
func entry(w io.Writer, name string, ino, mode, nlink uint32, mtime int64, body []byte) error {
	hdr := fmt.Sprintf("070701%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X",
		ino, mode, 0, 0, nlink, uint32(mtime), len(body), 0, 0, 0, 0, len(name)+1, 0)
	buf := append([]byte(hdr), name...)
	buf = append(buf, 0)
	buf = pad(buf)
	if _, err := w.Write(buf); err != nil {
		return err
	}
	if _, err := w.Write(pad(body)); err != nil {
		return err
	}
	return nil
}

func pad(b []byte) []byte {
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}
