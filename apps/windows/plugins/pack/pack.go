// Package pack builds plugin release folders without make and shasum, which
// Windows does not have. The result is what plugins/<id>/Makefile makes.
package pack

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)

var asset = regexp.MustCompile(`(?m)^  ([a-z0-9.-]+): "sha256:…"\r?$`)
var daemon = regexp.MustCompile(`^([a-z0-9-]+)-linux-(arm64|amd64)$`)

// Build builds the plugin in src (plugins/<id>) into the new folder dst.
func Build(src, dst string) error {
	man, err := os.ReadFile(filepath.Join(src, "cvplugin.yaml"))
	if err != nil {
		return err
	}
	text := strings.ReplaceAll(string(man), "\r\n", "\n")
	var names []string
	for _, m := range asset.FindAllStringSubmatch(text, -1) {
		names = append(names, m[1])
	}
	if len(names) == 0 {
		return errors.New("pack: no assets in " + src)
	}
	if dst, err = filepath.Abs(dst); err != nil {
		return err
	}
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	errs := make([]error, len(names))
	var wg sync.WaitGroup
	for i, name := range names {
		wg.Go(func() { errs[i] = compile(src, dst, name) })
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return err
	}
	for _, name := range names {
		sum, err := digest(filepath.Join(dst, name))
		if err != nil {
			return err
		}
		text = strings.Replace(text, "  "+name+`: "sha256:…"`, "  "+name+`: "sha256:`+sum+`"`, 1)
	}
	if err := os.WriteFile(filepath.Join(dst, "cvplugin.yaml"), []byte(text), 0o644); err != nil {
		return err
	}
	var sums strings.Builder
	for _, name := range append([]string{"cvplugin.yaml"}, names...) {
		sum, err := digest(filepath.Join(dst, name))
		if err != nil {
			return err
		}
		fmt.Fprintf(&sums, "%s  %s\n", sum, name)
	}
	return os.WriteFile(filepath.Join(dst, "SHA256SUMS"), []byte(sums.String()), 0o644)
}

func compile(src, dst, name string) error {
	args := []string{"build", "-trimpath", "-buildvcs=false", "-ldflags=-buildid="}
	dir, env := src, []string{"CGO_ENABLED=0"}
	if name == "plugin.wasm" {
		dir = filepath.Join(src, "wasm")
		env = append(env, "GOOS=wasip1", "GOARCH=wasm")
		args = append(args, "-buildmode=c-shared", "-o", filepath.Join(dst, name), ".")
	} else if m := daemon.FindStringSubmatch(name); m != nil {
		env = append(env, "GOOS=linux", "GOARCH="+m[2])
		args = append(args, "-o", filepath.Join(dst, name), "./"+m[1])
	} else {
		return errors.New("pack: do not know how to build " + name)
	}
	c := exec.Command("go", args...)
	c.Dir, c.Env = dir, append(os.Environ(), env...)
	if out, err := c.CombinedOutput(); err != nil {
		return fmt.Errorf("pack: %s: %w\n%s", name, err, out)
	}
	return nil
}

func digest(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	d := sha256.Sum256(b)
	return hex.EncodeToString(d[:]), nil
}
