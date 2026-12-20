//go:build linux

package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/dlebee/credential-vault/guest/agent/rpmx"
)

func unpackRPMFile(src, root string) error {
	if err := os.MkdirAll(root, 0o755); err != nil {
		return err
	}
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	_, err = rpmx.Unpack(f, root)
	f.Close()
	return err
}

func fromRPM(src, root, member, dst string, l *toolLauncher) error {
	if err := unpackRPMFile(src, root); err != nil {
		return err
	}
	pkg := filepath.Base(root)
	if l == nil {
		if member == "" {
			return fmt.Errorf("rpm member is required")
		}
		m := rpmx.Normalize(member)
		if _, err := os.Stat(filepath.Join(root, m)); err != nil {
			return fmt.Errorf("%s not in the package", member)
		}
		return os.WriteFile(dst, []byte("#!/run/cv/cvexec\nexec $HERE/"+pkg+"/"+m+"\n"), 0o755)
	}
	var b strings.Builder
	b.WriteString("#!/run/cv/cvexec\n")
	for _, e := range l.Env {
		b.WriteString("env " + strings.ReplaceAll(e, "$ROOT", "$HERE/"+pkg) + "\n")
	}
	b.WriteString("exec " + strings.Join(l.Exec, " ") + "\n")
	return os.WriteFile(dst, []byte(b.String()), 0o755)
}

func writeRuntimeCA(root string) error {
	_, err := rpmx.WriteCABundle(root)
	if err != nil && (strings.Contains(err.Error(), "no p11-kit") || strings.Contains(err.Error(), "no trusted")) {
		return nil
	}
	return err
}
