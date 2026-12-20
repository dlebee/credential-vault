//go:build !linux

package agent

import (
	"bufio"
	"bytes"
	"context"
	"net"
	"strconv"

	"github.com/dlebee/credential-vault/spec/wire"
)

// ShellIdentity is the egress identity a shell's traffic carries.
const ShellIdentity = "cv-shell"

// serveShell off Linux is a line echo, not a shell: there is no vault
// guest here. It exists so the engine, bridge and UI can be tested on a
// development machine. It prints a prompt, echoes each line it is sent,
// reports resizes, and ends on "exit".
func (a *Agent) serveShell(_ context.Context, conn net.Conn, body *bufio.Reader, req adminRequest) {
	if err := writeResult(conn, nil); err != nil {
		return
	}
	prompt := []byte(a.vault + "$ ")
	_ = wire.WriteShellFrame(conn, wire.ShellData, prompt)
	var line []byte
	for {
		typ, p, err := wire.ReadShellFrame(body)
		if err != nil {
			return
		}
		switch typ {
		case wire.ShellResize:
			if c, r, err := wire.ParseShellSize(p); err == nil {
				_ = wire.WriteShellFrame(conn, wire.ShellData, []byte("\r\nresized "+strconv.Itoa(c)+"x"+strconv.Itoa(r)+"\r\n"))
				_ = wire.WriteShellFrame(conn, wire.ShellData, prompt)
			}
		case wire.ShellData:
			for _, b := range p {
				if b != '\r' && b != '\n' {
					line = append(line, b)
					_ = wire.WriteShellFrame(conn, wire.ShellData, []byte{b})
					continue
				}
				if bytes.Equal(bytes.TrimSpace(line), []byte("exit")) {
					_ = wire.WriteShellFrame(conn, wire.ShellData, []byte("\r\n"))
					_ = wire.WriteShellFrame(conn, wire.ShellExit, []byte{0, 0, 0, 0})
					return
				}
				out := append([]byte("\r\n"), line...)
				out = append(out, '\r', '\n')
				_ = wire.WriteShellFrame(conn, wire.ShellData, out)
				_ = wire.WriteShellFrame(conn, wire.ShellData, prompt)
				line = line[:0]
			}
		}
	}
}
