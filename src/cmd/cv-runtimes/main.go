// cv-runtimes is a developer tool for the vault's runtimes (lab e16): the
// shared layers of pinned Azure Linux 3 RPMs that plugins declare. It is
// never part of the app; the app only embeds its output.
//
//	cv-runtimes repodata <dir>
//	    download base's and ms-oss's repomd.xml and primary.xml.gz into dir,
//	    check primary's SHA-256 against repomd, and unpack primary.xml
//	cv-runtimes resolve <runtimes.def.json> <runtimes.json> <primary.xml=baseURL>...
//	    regenerate the pins (src/cmd/cv/manifest/runtimes.json); fails on an
//	    unresolved requirement or a package in two runtimes
//	cv-runtimes fetch <runtimes.json> <dir> [runtime...]
//	    download the pinned RPMs into dir/<sha256> (a cache), checking size
//	    and SHA-256; no names: every runtime
//	cv-runtimes ca-bundle <runtimes.json> <dir> <out.pem>
//	    unpack the certs runtime's RPMs (fetched into dir) and write the TLS
//	    roots the agent itself uses (the initramfs's own CA bundle)
//
// Regenerate on purpose, never at install time:
//
//	go run ./src/cmd/cv-runtimes repodata build/repodata
//	go run ./src/cmd/cv-runtimes resolve src/cmd/cv/manifest/runtimes.def.json src/cmd/cv/manifest/runtimes.json \
//	    build/repodata/base-primary.xml=https://packages.microsoft.com/azurelinux/3.0/prod/base/aarch64 \
//	    build/repodata/ms-oss-primary.xml=https://packages.microsoft.com/azurelinux/3.0/prod/ms-oss/aarch64
package main

import (
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dlebee/credential-vault/src/guest/rpmx"
)

const repoBase = "https://packages.microsoft.com/azurelinux/3.0/prod"

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch a := os.Args[2:]; os.Args[1] {
	case "repodata":
		if len(a) != 1 {
			usage()
		}
		err = repodata(a[0])
	case "resolve":
		if len(a) < 3 {
			usage()
		}
		err = resolve(a[0], a[1], a[2:])
	case "fetch":
		if len(a) < 2 {
			usage()
		}
		_, err = fetch(a[0], a[1], a[2:])
	case "ca-bundle":
		if len(a) != 3 {
			usage()
		}
		err = caBundle(a[0], a[1], a[2])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "cv-runtimes:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: cv-runtimes repodata <dir> | resolve <def.json> <out.json> <primary.xml=baseURL>... | fetch <runtimes.json> <dir> [runtime...] | ca-bundle <runtimes.json> <dir> <out.pem>")
	os.Exit(2)
}

var client = &http.Client{Timeout: 10 * time.Minute}

func get(url string) ([]byte, error) {
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("%s: HTTP %d", url, resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 512<<20))
}

func repodata(dir string) error {
	os.MkdirAll(dir, 0o755)
	for _, repo := range []string{"base", "ms-oss"} {
		u := repoBase + "/" + repo + "/aarch64"
		md, err := get(u + "/repodata/repomd.xml")
		if err != nil {
			return err
		}
		var m struct {
			Data []struct {
				Type     string `xml:"type,attr"`
				Checksum string `xml:"checksum"`
				Location struct {
					Href string `xml:"href,attr"`
				} `xml:"location"`
			} `xml:"data"`
		}
		if err := xml.Unmarshal(md, &m); err != nil {
			return err
		}
		for _, d := range m.Data {
			if d.Type != "primary" {
				continue
			}
			gz, err := get(u + "/" + d.Location.Href)
			if err != nil {
				return err
			}
			if sum := sha256.Sum256(gz); hex.EncodeToString(sum[:]) != d.Checksum {
				return fmt.Errorf("%s primary: checksum mismatch", repo)
			}
			zr, err := gzip.NewReader(strings.NewReader(string(gz)))
			if err != nil {
				return err
			}
			x, err := io.ReadAll(zr)
			if err != nil {
				return err
			}
			os.WriteFile(filepath.Join(dir, repo+"-repomd.xml"), md, 0o644)
			if err := os.WriteFile(filepath.Join(dir, repo+"-primary.xml"), x, 0o644); err != nil {
				return err
			}
			fmt.Printf("%s: %s (%d MB)\n", repo, d.Location.Href, len(x)>>20)
		}
	}
	return nil
}

func readLock(p string) ([]lockRT, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var l []lockRT
	return l, json.Unmarshal(b, &l)
}

// fetch downloads the pinned RPMs of the named runtimes into dir/<sha256>.
func fetch(lockPath, dir string, names []string) (map[string][]string, error) {
	l, err := readLock(lockPath)
	if err != nil {
		return nil, err
	}
	os.MkdirAll(dir, 0o755)
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	files := map[string][]string{}
	for _, rt := range l {
		if len(names) > 0 && !want[rt.Name] {
			continue
		}
		delete(want, rt.Name)
		for _, p := range rt.Packages {
			dst := filepath.Join(dir, p.SHA256)
			files[rt.Name] = append(files[rt.Name], dst)
			if st, err := os.Stat(dst); err == nil && st.Size() == p.Size {
				continue
			}
			b, err := get(p.URL)
			if err != nil {
				return nil, err
			}
			if sum := sha256.Sum256(b); int64(len(b)) != p.Size || hex.EncodeToString(sum[:]) != p.SHA256 {
				return nil, fmt.Errorf("%s: size or SHA-256 differs from the pin", p.URL)
			}
			if err := os.WriteFile(dst+".tmp", b, 0o644); err != nil {
				return nil, err
			}
			if err := os.Rename(dst+".tmp", dst); err != nil {
				return nil, err
			}
			fmt.Printf("fetched %s (%d KB)\n", filepath.Base(p.URL), p.Size>>10)
		}
	}
	for n := range want {
		return nil, fmt.Errorf("no runtime %q in %s", n, lockPath)
	}
	return files, nil
}

func caBundle(lockPath, dir, out string) error {
	files, err := fetch(lockPath, dir, []string{"certs"})
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("", "cv-certs-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	for _, f := range files["certs"] {
		r, err := os.Open(f)
		if err != nil {
			return err
		}
		_, err = rpmx.Unpack(r, tmp)
		r.Close()
		if err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
	}
	b, n, err := rpmx.CABundle(tmp)
	if err != nil {
		return err
	}
	if n < 50 {
		return errors.New("suspiciously few TLS roots")
	}
	os.MkdirAll(filepath.Dir(out), 0o755)
	fmt.Printf("ca-bundle: %d TLS roots -> %s\n", n, out)
	return os.WriteFile(out, b, 0o644)
}
