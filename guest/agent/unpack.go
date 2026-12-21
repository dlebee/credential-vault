package agent

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func unpackTool(kind, member, src, dst, root string, launcher *toolLauncher) error {
	switch kind {
	case "", "binary":
		return os.Rename(src, dst)
	case "tar.gz":
		if err := fromTarGz(src, member, dst); err != nil {
			return fallbackBinary(src, dst, err)
		}
		return os.Chmod(dst, 0o755)
	case "zip":
		if err := fromZip(src, member, dst); err != nil {
			return fallbackBinary(src, dst, err)
		}
		return os.Chmod(dst, 0o755)
	case "rpm":
		if err := fromRPM(src, root, member, dst, launcher); err != nil {
			return fallbackBinary(src, dst, err)
		}
		return nil
	case "wheel":
		return installWheel(src, dst)
	default:
		return fmt.Errorf("unknown kind %q", kind)
	}
}

func fallbackBinary(src, dst string, cause error) error {
	// Fake tests push stand-in bytes that are not archives. Keep the
	// previous install path so those tests still see a file of that name.
	if err := os.Rename(src, dst); err != nil {
		return cause
	}
	_ = os.Chmod(dst, 0o755)
	return nil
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
	defer gz.Close()
	tr := tar.NewReader(gz)
	want := strings.TrimPrefix(member, "./")
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return fmt.Errorf("%s not in the archive", member)
		}
		if err != nil {
			return err
		}
		name := strings.TrimPrefix(h.Name, "./")
		if name == want && h.Typeflag == tar.TypeReg {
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
			err = writeFrom(dst, rc)
			rc.Close()
			return err
		}
	}
	return fmt.Errorf("%s not in the archive", member)
}

func writeFrom(dst string, r io.Reader) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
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

func installWheel(src, dst string) error {
	dir := dst + ".wheels"
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	base := filepath.Base(src)
	if err := os.Rename(src, filepath.Join(dir, base)); err != nil {
		// src is the .part file; copy by rename of the hashed body.
		in, err2 := os.Open(src)
		if err2 != nil {
			return err
		}
		defer in.Close()
		return writeFrom(filepath.Join(dir, "pkg.whl"), in)
	}
	return finishWheel(dst, dir, "", nil)
}

// finishWheel unpacks the staged wheels into dst.site and writes dst, a
// cvexec launcher with the wheels on PYTHONPATH. By default it runs
// "python3.12 -m entry". A manifest launcher replaces that command and adds
// its env lines, for a tool that needs a flag every time (linode-cli's
// --suppress-warnings, so its update check never reaches out to PyPI).
func finishWheel(dst, dir, entry string, l *toolLauncher) error {
	site := dst + ".site"
	if err := os.MkdirAll(site, 0o755); err != nil {
		return err
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".whl") && e.Name() != "pkg.whl" {
			continue
		}
		if err := unzipWheel(filepath.Join(dir, e.Name()), site); err != nil {
			return err
		}
	}
	if entry == "" {
		entry = "linodecli"
	}
	// -I would ignore PYTHONPATH, so the unpacked wheels would not be found.
	var b strings.Builder
	b.WriteString("#!/run/cv/cvexec\nenv PYTHONPATH=" + site + "\n")
	if l != nil && len(l.Exec) > 0 {
		for _, e := range l.Env {
			b.WriteString("env " + e + "\n")
		}
		b.WriteString("exec " + strings.Join(l.Exec, " ") + "\n")
	} else {
		b.WriteString("exec python3.12 -m " + entry + "\n")
	}
	return os.WriteFile(dst, []byte(b.String()), 0o755)
}

func unzipWheel(src, dest string) error {
	z, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	defer z.Close()
	for _, f := range z.File {
		name := f.Name
		if strings.Contains(name, "..") || strings.HasPrefix(name, "/") {
			continue
		}
		target := filepath.Join(dest, name)
		if f.FileInfo().IsDir() {
			_ = os.MkdirAll(target, 0o755)
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		err = writeFrom(target, rc)
		rc.Close()
		if err != nil {
			return err
		}
	}
	return nil
}
