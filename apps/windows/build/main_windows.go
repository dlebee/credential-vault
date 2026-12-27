//go:build windows

// Command build makes the whole Windows app in one folder, ready to start:
//
//	go run ./apps/windows/build [-version 1.2.3] [-test] [-out apps/windows/dist/Credential Vault]
//
// It needs Go and Node. Without -version it is a development version, which
// carries this checkout's plugins. Nothing here is signed: release-windows.yml does that.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"image"
	"image/draw"
	"image/png"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/dlebee/credential-vault/apps/bootsum"
	"github.com/dlebee/credential-vault/apps/windows/install"
)

func main() {
	version := flag.String("version", "", "the released version; empty is a development one")
	out := flag.String("out", filepath.Join("apps", "windows", "dist", "Credential Vault"), "the app's folder")
	test := flag.Bool("test", false, "for testing by hand: remote screens can see the prompts, and the recovery words' check can be skipped")
	flag.Parse()
	if err := build(*version, *out, *test); err != nil {
		fmt.Fprintln(os.Stderr, "build:", err)
		os.Exit(1)
	}
	fmt.Println(*out)
}

// shown is the version the page names.
var shown = "dev"

func run(dir, name string, args ...string) error {
	c := exec.Command(name, args...)
	c.Dir = dir
	c.Env = append(os.Environ(), "CV_VERSION="+shown)
	if out, err := c.CombinedOutput(); err != nil {
		return fmt.Errorf("%s %s: %w\n%s", name, strings.Join(args, " "), err, out)
	}
	return nil
}

func build(version, out string, test bool) error {
	dev := version == ""
	tags := "production"
	if test {
		if !dev {
			return errors.New("-test is for development versions only: it lets remote screens see recovery words")
		}
		tags += " testbuild"
	}
	if dev {
		id, err := exec.Command("git", "rev-parse", "--short", "HEAD").Output()
		if err != nil {
			return fmt.Errorf("git: %w", err)
		}
		// The time too: the installed copy notices every new build.
		version = "dev+" + strings.TrimSpace(string(id)) + "." + time.Now().UTC().Format("20060102150405")
	}
	if !dev {
		shown = version
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	// The vault's kernel and initramfs first: every program is linked with
	// their digests, and a vault boots no other files (apps/bootsum).
	if err := run(".", "go", "run", "./apps/windows/images"); err != nil {
		return fmt.Errorf("images: %w", err)
	}
	pins, err := imagePins("apps/windows/images/out")
	if err != nil {
		return fmt.Errorf("images: %w", err)
	}
	steps := map[string]func() error{
		"page": func() error {
			if _, err := os.Stat("ui/node_modules"); err != nil {
				if err := run("ui", "npm.cmd", "ci", "--no-audit", "--no-fund"); err != nil {
					return err
				}
			}
			if err := run("ui", "npm.cmd", "run", "build"); err != nil {
				return err
			}
			return fresh("ui/dist", filepath.Join(out, install.UIDir))
		},
		"images": func() error {
			// Built before the steps run: the programs are linked with
			// the images' digests.
			if err := fresh("apps/windows/images/out", filepath.Join(out, install.ImagesDir)); err != nil {
				return err
			}
			// A throwaway browser built here, to try a change to it. Without
			// one the app gets the published one.
			own := "apps/macos/images/loginbox/out/amd64"
			if _, err := os.Stat(filepath.Join(own, "disk.img")); err != nil || !dev {
				return nil
			}
			return fresh(own, filepath.Join(out, install.ImagesDir, "loginbox"))
		},
		"programs": func() error {
			var errs []error
			for _, p := range []struct{ exe, pkg, flags, name string }{
				{install.WindowExe, "./apps/windows/cmd/credential-vault", "-H windowsgui", "Credential Vault"},
				{install.ServiceExe, "./apps/windows/cmd/cv-service", "", "Credential Vault service"},
				{install.HelperExe, "./cmd/cv", "", "Credential Vault helper"},
			} {
				exe := filepath.Join(out, p.exe)
				err := run(".", "go", "build", "-trimpath", "-tags", tags, "-ldflags", strings.TrimSpace("-s -w -X github.com/dlebee/credential-vault/apps/bootsum.pinned="+pins+" "+p.flags), "-o", exe, p.pkg)
				if err == nil {
					err = dress(exe, "ui/src/assets/app-icon.png", p.name, version)
				}
				// What was built is looked at, as the macOS release check
				// does: a service without the digests boots nothing, one
				// with others does not boot these images. Only the service
				// starts a vault, so only it carries them.
				if err == nil && p.exe == install.ServiceExe {
					err = bootsum.InBinary(exe, pins)
				}
				errs = append(errs, err)
			}
			return errors.Join(errs...)
		},
		"plugins": func() error {
			to := filepath.Join(out, install.PluginsDir)
			if !dev {
				return os.RemoveAll(to)
			}
			return run(".", "go", "run", "./apps/windows/plugins", "-out", to)
		},
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	var errs []error
	for name, f := range steps {
		wg.Go(func() {
			if err := f(); err != nil {
				mu.Lock()
				errs = append(errs, fmt.Errorf("%s: %w", name, err))
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return err
	}
	// Last: a folder without it is not a whole app.
	return os.WriteFile(filepath.Join(out, install.VersionTxt), []byte(version+"\n"), 0o644)
}

// imagePins is the boot files' digests in the form the programs are linked
// with: "vmlinuz:<sha256>,vmlinux:<sha256>,initramfs.cpio:<sha256>".
func imagePins(dir string) (string, error) {
	var pins []string
	for _, name := range []string{"vmlinuz", "vmlinux", "initramfs.cpio"} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return "", err
		}
		sum := sha256.Sum256(b)
		pins = append(pins, name+":"+hex.EncodeToString(sum[:]))
	}
	return strings.Join(pins, ","), nil
}

// fresh makes to a copy of from.
func fresh(from, to string) error {
	if err := os.RemoveAll(to); err != nil {
		return err
	}
	return os.CopyFS(to, os.DirFS(from))
}

// shrink draws src at size×size, averaging.
func shrink(src *image.NRGBA, size int) *image.NRGBA {
	n := src.Bounds().Dx()
	dst := image.NewNRGBA(image.Rect(0, 0, size, size))
	for y := range size {
		for x := range size {
			var r, g, b, a, count int
			for sy := y * n / size; sy < max((y+1)*n/size, y*n/size+1); sy++ {
				for sx := x * n / size; sx < max((x+1)*n/size, x*n/size+1); sx++ {
					p := src.Pix[src.PixOffset(sx, sy):]
					w := int(p[3])
					r, g, b, a, count = r+int(p[0])*w, g+int(p[1])*w, b+int(p[2])*w, a+w, count+1
				}
			}
			if a > 0 {
				copy(dst.Pix[dst.PixOffset(x, y):], []byte{byte(r / a), byte(g / a), byte(b / a), byte(a / count)})
			}
		}
	}
	return dst
}

func icons(file string) (sizes []int, pngs [][]byte, err error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, nil, err
	}
	img, err := png.Decode(bytes.NewReader(raw))
	if err != nil {
		return nil, nil, err
	}
	src := image.NewNRGBA(img.Bounds())
	draw.Draw(src, src.Bounds(), img, img.Bounds().Min, draw.Src)
	for _, s := range []int{16, 24, 32, 48, 64, 256} {
		var b bytes.Buffer
		if err := png.Encode(&b, shrink(src, s)); err != nil {
			return nil, nil, err
		}
		sizes, pngs = append(sizes, s), append(pngs, b.Bytes())
	}
	return sizes, pngs, nil
}
