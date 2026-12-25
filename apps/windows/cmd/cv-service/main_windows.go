//go:build windows

// Command cv-service is the protected half of Credential Vault: the Windows
// service, and the processes it starts for each person and each open vault.
//
//	cv-service service <name>    what Windows runs
//	cv-service install <folder>  copies the app from folder and makes the service (administrator)
//	cv-service remove [-all]     takes it away; -all deletes every vault too (administrator)
//	cv-service az-path           puts the app's az first on the system PATH (administrator)
//	cv-service msi-install       the MSI's half of install: it has placed the files already
//	cv-service msi-remove        and of remove: it takes them away itself
//	cv-service check             says what is missing
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows/svc"

	"github.com/dlebee/credential-vault/apps/windows/host"
	"github.com/dlebee/credential-vault/apps/windows/install"
	"github.com/dlebee/credential-vault/apps/windows/whp"
)

// restartCode is what install ends with when Windows must restart, as
// Windows' own installers do.
const restartCode = 3010

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "cv-service runs as a Windows service; start Credential Vault instead")
		return 2
	}
	l := install.Default()
	fail := func(err error) int {
		fmt.Fprintln(os.Stderr, "cv-service:", err)
		return 1
	}
	switch args[0] {
	case host.PersonArg:
		return host.Person()
	case whp.HostArg:
		return whp.Host()
	case whp.BoxArg:
		return whp.BoxHost()
	case "service":
		if len(args) != 2 {
			return 2
		}
		l.Service = args[1]
		if err := svc.Run(l.Service, &service{l}); err != nil {
			return fail(err)
		}
	case "install":
		if len(args) != 2 {
			return 2
		}
		restart, err := l.Install(args[1])
		if err != nil {
			return fail(err)
		}
		if restart {
			return restartCode
		}
	case "remove":
		if err := l.Remove(len(args) == 2 && args[1] == "-all"); err != nil {
			return fail(err)
		}
	case "msi-install":
		// Not restartCode: to Windows Installer that is a failure. The app
		// itself says when Windows must restart.
		if _, err := l.Install(l.Program); err != nil {
			return fail(err)
		}
	case "msi-remove":
		if err := l.Leave(); err != nil {
			return fail(err)
		}
	case install.AzArg:
		if err := l.AddAz(); err != nil {
			return fail(err)
		}
	case "check":
		fmt.Printf("%+v\n", l.Check())
	default:
		return 2
	}
	return 0
}

type service struct{ l install.Layout }

func (s *service) Execute(_ []string, req <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	st <- svc.Status{State: svc.StartPending}
	out := &logFile{path: filepath.Join(s.l.Data, "service.log")}
	defer out.Close()
	log.SetOutput(out)
	log.SetFlags(log.LstdFlags | log.LUTC)
	prog := s.l.Program
	v, _ := os.ReadFile(filepath.Join(prog, install.VersionTxt))
	version := strings.TrimSpace(string(v))
	if strings.HasPrefix(version, "dev+") {
		version = "dev" // which build only matters to the installer
	}
	plugins := filepath.Join(prog, install.PluginsDir)
	if _, err := os.Stat(plugins); err != nil {
		plugins = ""
	}
	b := &host.Broker{Pipe: s.l.Pipe, Data: s.l.Data, Log: out, Config: host.Config{
		App: filepath.Join(prog, install.WindowExe), Images: filepath.Join(prog, install.ImagesDir), Plugins: plugins,
		Helper: filepath.Join(prog, install.HelperExe), Version: version, Linger: 30 * time.Second,
	}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready, ended := make(chan struct{}), make(chan error, 1)
	go func() { ended <- b.Run(ctx, func() { close(ready) }) }()
	run := svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case <-ready:
			ready = nil
			log.Print("ready")
			st <- run
		case err := <-ended:
			if err != nil {
				log.Printf("ended: %v", err)
				return true, 1
			}
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				st <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				st <- svc.Status{State: svc.StopPending, WaitHint: 20_000}
				cancel()
			}
		}
	}
}

// logFile is a log that starts over when it gets large, keeping one old one.
type logFile struct {
	path string
	mu   sync.Mutex
	f    *os.File
	n    int64
}

const maxLog = 4 << 20

func (l *logFile) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f != nil && l.n > maxLog {
		_ = l.f.Close()
		l.f = nil
		_ = os.Rename(l.path, l.path+".old")
	}
	if l.f == nil {
		f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return 0, err
		}
		l.f, l.n = f, 0
		if i, err := f.Stat(); err == nil {
			l.n = i.Size()
		}
	}
	n, err := l.f.Write(b)
	l.n += int64(n)
	return n, err
}

func (l *logFile) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	return err
}
