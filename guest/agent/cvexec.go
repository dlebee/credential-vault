package agent

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

// CVExec is the launcher interpreter. The vault /init calls it when it is
// started as cvexec (#!/run/cv/cvexec). The script holds "env K=V" lines
// and one "exec argv..." line; the caller's arguments are appended.
func CVExec() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "cvexec: no script")
		os.Exit(2)
	}
	b, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, "cvexec:", err)
		os.Exit(2)
	}
	envv := os.Environ()
	var argv []string
	here := filepath.Dir(os.Args[1])
	if r, err := filepath.EvalSymlinks(os.Args[1]); err == nil {
		here = filepath.Dir(r)
	}
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.ReplaceAll(strings.TrimSpace(l), "$HERE", here)
		switch {
		case strings.HasPrefix(l, "env "):
			// A script's env wins over the caller's: a tool started by
			// another plugin still gets its own plugin's settings.
			kv := strings.TrimPrefix(l, "env ")
			key, _, _ := strings.Cut(kv, "=")
			out := envv[:0]
			for _, e := range envv {
				if !strings.HasPrefix(e, key+"=") {
					out = append(out, e)
				}
			}
			envv = append(out, kv)
		case strings.HasPrefix(l, "exec "):
			argv = strings.Fields(strings.TrimPrefix(l, "exec "))
		}
	}
	if len(argv) == 0 {
		fmt.Fprintln(os.Stderr, "cvexec: no exec line")
		os.Exit(2)
	}
	for _, kv := range envv {
		if strings.HasPrefix(kv, "PATH=") {
			_ = os.Setenv("PATH", kv[5:])
		}
	}
	p, err := exec.LookPath(argv[0])
	if err != nil {
		// LookPath uses the process PATH; launchers often name python3.12
		// which lives in the runtime root.
		if filepath.IsAbs(argv[0]) {
			p = argv[0]
		} else {
			p = "/usr/bin/" + argv[0]
		}
	}
	err = syscall.Exec(p, append(argv, os.Args[2:]...), envv)
	fmt.Fprintln(os.Stderr, "cvexec:", err)
	os.Exit(126)
}
