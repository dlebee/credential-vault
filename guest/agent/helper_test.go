package agent

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "--cv-daemon" {
		os.Exit(runDaemon(os.Args[2:]))
	}
	os.Exit(m.Run())
}

// runDaemon is the test double for a plugin daemon. The supervisor execs the
// test binary with --cv-daemon. It listens on CV_CONTROL_SOCKET unless
// --no-control or --exit is set, and it listens on every CV_CHANNEL_*_SOCKET.
func runDaemon(args []string) int {
	fs := flag.NewFlagSet("cv-daemon", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	id := fs.String("id", "", "echoed in control results")
	ready := fs.String("ready", "", "written after the sockets are up")
	envFile := fs.String("env-file", "", "receives the process environment")
	exitNow := fs.Bool("exit", false, "exit immediately")
	ignoreTerm := fs.Bool("ignore-term", false, "stay up across SIGTERM")
	sigFile := fs.String("signals", "", "appended with signal names")
	printN := fs.Int("print", 0, "stdout lines to write")
	stderrLine := fs.Bool("stderr", false, "write one stderr line")
	noControl := fs.Bool("no-control", false, "do not listen on the control socket")
	bootNotify := fs.Bool("boot-notify", false, "write a notification when a control connection is accepted")
	secretFile := fs.String("secret-file", "", "channels take a framed secret, write it here and answer ok")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *ignoreTerm {
		ch := make(chan os.Signal, 4)
		signal.Notify(ch, syscall.SIGTERM)
		go func() {
			for range ch {
				if *sigFile == "" {
					continue
				}
				f, err := os.OpenFile(*sigFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
				if err != nil {
					continue
				}
				_, _ = f.WriteString("term\n")
				_ = f.Sync()
				f.Close()
			}
		}()
	}
	for i := 0; i < *printN; i++ {
		fmt.Printf("out %d\n", i)
	}
	if *stderrLine {
		fmt.Fprintf(os.Stderr, "err 0\n")
	}
	_ = os.Stdout.Sync()
	_ = os.Stderr.Sync()
	if *envFile != "" {
		body := strings.Join(os.Environ(), "\n") + "\n"
		if err := os.WriteFile(*envFile, []byte(body), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "env file: %v\n", err)
			return 1
		}
	}
	if *exitNow {
		return 1
	}
	if !*noControl {
		ln, err := listenControl()
		if err != nil {
			fmt.Fprintf(os.Stderr, "control: %v\n", err)
			return 1
		}
		go acceptControl(ln, *id, *bootNotify)
	}
	for _, path := range channelPaths() {
		ln, err := listenUnixSocket(path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "channel %s: %v\n", path, err)
			return 1
		}
		if *secretFile != "" {
			go acceptSecret(ln, *secretFile)
		} else {
			go acceptEcho(ln)
		}
	}
	if *ready != "" {
		if err := os.WriteFile(*ready, []byte("ok\n"), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "ready: %v\n", err)
			return 1
		}
	}
	// Park without exiting. An empty select deadlocks when this process has
	// no other goroutine, which happens with --no-control and no channels.
	for {
		time.Sleep(time.Hour)
	}
}

func listenControl() (net.Listener, error) {
	path := os.Getenv("CV_CONTROL_SOCKET")
	if path == "" {
		return nil, errors.New("CV_CONTROL_SOCKET is empty")
	}
	return listenUnixSocket(path)
}

func channelPaths() []string {
	var out []string
	for _, e := range os.Environ() {
		k, v, ok := strings.Cut(e, "=")
		if !ok || v == "" {
			continue
		}
		if strings.HasPrefix(k, "CV_CHANNEL_") && strings.HasSuffix(k, "_SOCKET") {
			out = append(out, v)
		}
	}
	return out
}

func listenUnixSocket(path string) (net.Listener, error) {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	return net.Listen("unix", path)
}

func acceptControl(ln net.Listener, id string, bootNotify bool) {
	defer ln.Close()
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go serveControl(c, id, bootNotify)
	}
}

func acceptEcho(ln net.Listener) {
	defer ln.Close()
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			_, _ = io.Copy(c, c)
		}(c)
	}
}

// acceptSecret reads a 4-byte length and that many bytes, as a daemon
// reads the secure prompt's secret, writes them to file and answers ok.
func acceptSecret(ln net.Listener, file string) {
	defer ln.Close()
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			var hdr [4]byte
			if _, err := io.ReadFull(c, hdr[:]); err != nil {
				return
			}
			n := int(hdr[0])<<24 | int(hdr[1])<<16 | int(hdr[2])<<8 | int(hdr[3])
			buf := make([]byte, n)
			if _, err := io.ReadFull(c, buf); err != nil {
				return
			}
			_ = os.WriteFile(file, buf, 0o600)
			_, _ = io.WriteString(c, "ok\n")
		}(c)
	}
}

func serveControl(c net.Conn, id string, bootNotify bool) {
	defer c.Close()
	if bootNotify {
		writeJSON(c, map[string]any{
			"jsonrpc": "2.0",
			"method":  "progress",
			"params":  map[string]any{"text": "boot"},
		})
	}
	sc := bufio.NewScanner(c)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if json.Unmarshal(sc.Bytes(), &req) != nil {
			continue
		}
		if req.Method == "notify" {
			writeJSON(c, map[string]any{
				"jsonrpc": "2.0",
				"method":  "progress",
				"params":  map[string]any{"text": "up"},
			})
		}
		if len(req.ID) == 0 {
			continue
		}
		writeJSON(c, map[string]any{
			"jsonrpc": "2.0",
			"id":      req.ID,
			"result": map[string]any{
				"daemon": id,
				"method": req.Method,
				"pong":   true,
			},
		})
	}
}

func writeJSON(w io.Writer, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	_, _ = w.Write(append(b, '\n'))
}
