package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"os/signal"
	"regexp"
	"sync"
	"syscall"

	"golang.org/x/term"

	"github.com/dlebee/credential-vault/core/appsock"
	"github.com/dlebee/credential-vault/spec/wire"
)

var shellVaultName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// runShell is `cv shell <vault>`: a terminal inside an open vault that
// allows shells. The app asks for Touch ID before it opens.
func runShell(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) != 1 || !shellVaultName.MatchString(args[0]) {
		fmt.Fprintln(stderr, "usage: cv shell <vault>")
		return 2
	}
	vault := args[0]
	sock, err := sockPath()
	if err != nil {
		fmt.Fprintln(stderr, "cv shell:", err)
		return 1
	}
	c, err := appsock.Dial(sock)
	if err != nil {
		fmt.Fprintln(stderr, "cv shell:", appNotRunning)
		return 1
	}
	cols, rows := 80, 24
	inFile, isFile := stdin.(*os.File)
	tty := isFile && term.IsTerminal(int(inFile.Fd()))
	if tty {
		if w, h, err := term.GetSize(int(inFile.Fd())); err == nil && w > 0 && h > 0 {
			cols, rows = w, h
		}
		fmt.Fprintln(stderr, "Touch ID: approve the shell in the Credential Vault prompt…")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stream, err := c.Shell(ctx, vault, cols, rows)
	if err != nil {
		fmt.Fprintln(stderr, "cv shell:", err)
		return 1
	}
	defer stream.Close()

	var wmu sync.Mutex
	send := func(typ byte, p []byte) error {
		wmu.Lock()
		defer wmu.Unlock()
		return wire.WriteShellFrame(stream, typ, p)
	}
	if tty {
		if old, err := term.MakeRaw(int(inFile.Fd())); err == nil {
			defer term.Restore(int(inFile.Fd()), old)
		}
		winch := make(chan os.Signal, 1)
		signal.Notify(winch, syscall.SIGWINCH)
		defer signal.Stop(winch)
		go func() {
			for range winch {
				if w, h, err := term.GetSize(int(inFile.Fd())); err == nil {
					_ = send(wire.ShellResize, wire.ShellSize(w, h))
				}
			}
		}()
	}
	go func() {
		buf := make([]byte, 8<<10)
		for {
			n, err := stdin.Read(buf)
			if n > 0 {
				if send(wire.ShellData, buf[:n]) != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	br := bufio.NewReader(stream)
	for {
		typ, p, err := wire.ReadShellFrame(br)
		if err != nil {
			return 1
		}
		switch typ {
		case wire.ShellData:
			_, _ = stdout.Write(p)
		case wire.ShellExit:
			code := -1
			if len(p) == 4 {
				code = int(int32(binary.BigEndian.Uint32(p)))
			}
			if code < 0 {
				if tty {
					fmt.Fprint(stderr, "\r\nThe shell was closed (the vault locked or shells were turned off).\r\n")
				}
				return 1
			}
			return code
		}
	}
}
