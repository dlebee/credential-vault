//go:build windows

package host

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/sys/windows"

	"github.com/dlebee/credential-vault/apps/windows/link"
)

// agentPipes are the named pipes in front of the vaults' SSH agents.
type agentPipes struct {
	mu   sync.Mutex
	open map[string]io.Closer
}

// agentPipe opens or closes the pipe name, for the person alone. A pipe stays
// while its vault is locked: the socket behind it then ends every connection.
func (a *app) agentPipe(name, socket string, open bool) error {
	p := &a.pipes
	p.mu.Lock()
	defer p.mu.Unlock()
	is := p.open[name]
	if !open {
		if is != nil {
			delete(p.open, name)
			return is.Close()
		}
		return nil
	}
	if is != nil {
		return nil
	}
	a.mu.Lock()
	var sid string
	if a.caller != nil {
		sid = a.caller.SID.String()
	}
	a.mu.Unlock()
	if sid == "" {
		return errNoWindow
	}
	c, err := link.Relay(`\\.\pipe\`+name, sid, socket)
	if err != nil {
		return errors.New("another program has the name of the vault's SSH agent: " + err.Error())
	}
	if p.open == nil {
		p.open = map[string]io.Closer{}
	}
	p.open[name] = c
	return nil
}

func (p *agentPipes) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.open {
		_ = c.Close()
	}
	p.open = nil
}

// systemSSH is the ssh that comes with Windows, or "" when it is not there.
func systemSSH() string {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return ""
	}
	bin := filepath.Join(dir, "OpenSSH", "ssh.exe")
	if fi, err := os.Stat(bin); err != nil || !fi.Mode().IsRegular() || strings.Contains(bin, " ") {
		return ""
	}
	return filepath.ToSlash(bin)
}
