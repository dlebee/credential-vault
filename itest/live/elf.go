//go:build live

package live

import (
	"debug/elf"
	"fmt"
	"os"
	"path/filepath"

	"github.com/dlebee/credential-vault/spec/manifest"
)

func assertELF(path, arch string) error {
	f, err := elf.Open(path)
	if err != nil {
		return fmt.Errorf("%s: not an ELF: %w", path, err)
	}
	defer f.Close()
	want := elf.EM_AARCH64
	if arch == "amd64" {
		want = elf.EM_X86_64
	}
	if f.Machine != want {
		return fmt.Errorf("%s: ELF machine %s, want %s for %s", path, f.Machine, want, arch)
	}
	if f.Class != elf.ELFCLASS64 {
		return fmt.Errorf("%s: ELF class %s, want 64-bit", path, f.Class)
	}
	return nil
}

func isELF(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var magic [4]byte
	if _, err := f.Read(magic[:]); err != nil {
		return false
	}
	return magic == [4]byte{0x7f, 'E', 'L', 'F'}
}

func isScript(path string) bool {
	b, err := os.ReadFile(path)
	if err != nil || len(b) < 2 {
		return false
	}
	return b[0] == '#' && b[1] == '!'
}

// nativeELFTools must be a 64-bit ELF for the arch. A script is not enough.
var nativeELFTools = map[string]bool{
	"kubectl":   true,
	"gh":        true,
	"doctl":     true,
	"kubelogin": true,
}

func scriptAllowed(name string, tool manifest.Tool, runtimes []string) bool {
	if nativeELFTools[name] {
		return false
	}
	if tool.Launcher != nil {
		return true
	}
	return hasRuntime(runtimes, "python") || hasRuntime(runtimes, "shell")
}

// assertToolMember requires the unpacked member to exist. Native tools
// must be an ELF for arch. A script is accepted only when the tool has a
// launcher or the plugin lists the python or shell runtime.
func assertToolMember(path, arch, name string, tool manifest.Tool, runtimes []string) error {
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	if st.Mode()&os.ModeSymlink != 0 {
		target, err := filepath.EvalSymlinks(path)
		if err != nil {
			return err
		}
		path = target
		st, err = os.Stat(path)
		if err != nil {
			return err
		}
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	if isELF(path) {
		return assertELF(path, arch)
	}
	if nativeELFTools[name] {
		return fmt.Errorf("%s must be an ELF for %s", name, arch)
	}
	if isScript(path) {
		if scriptAllowed(name, tool, runtimes) {
			return nil
		}
		return fmt.Errorf("%s is a script, but the tool has no launcher and the plugin lists neither python nor shell", name)
	}
	if st.Size() > 0 {
		return fmt.Errorf("%s is neither an ELF nor a script", path)
	}
	return fmt.Errorf("%s is empty", path)
}
