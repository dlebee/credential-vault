//go:build linux

package agent

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"github.com/dlebee/credential-vault/spec/wire"
)

func (a *Agent) runArgv(argv []string) (string, int, error) {
	if len(argv) == 0 || !validToolName(argv[0]) {
		return "", 0, &wire.ReplyError{Reason: "invalid check"}
	}
	if a.tools == "" {
		return "", 0, &wire.ReplyError{Reason: "tools directory is not configured"}
	}
	bin := filepath.Join(a.tools, argv[0])
	if _, err := os.Stat(bin); err != nil {
		return "", 0, &wire.ReplyError{Reason: "tool is not installed"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	root := currentRoot()
	var cmd *exec.Cmd
	if root != "" {
		guestBin := "/root/.cv/tools/" + argv[0]
		cmd = exec.CommandContext(ctx, guestBin, argv[1:]...)
		cmd.SysProcAttr = &syscall.SysProcAttr{Chroot: root}
		cmd.Dir = "/root"
		cmd.Env = []string{
			"PATH=/root/.cv/tools:/usr/bin:/bin:/usr/sbin:/sbin",
			"HOME=/root",
			"SSL_CERT_FILE=/etc/pki/tls/certs/ca-bundle.crt",
		}
	} else {
		cmd = exec.CommandContext(ctx, bin, argv[1:]...)
		cmd.Env = append(os.Environ(), "PATH="+a.tools+":"+os.Getenv("PATH"))
		cmd.Dir = a.tools
	}
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	code := 0
	if err != nil {
		code = 1
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else if buf.Len() == 0 {
			buf.WriteString(err.Error())
		}
	}
	return buf.String(), code, nil
}
