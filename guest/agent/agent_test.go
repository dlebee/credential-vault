package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/guest/supervisor"
	"github.com/dlebee/credential-vault/spec/wire"
)

func TestRefuse(t *testing.T) {
	dir := t.TempDir()
	ready := filepath.Join(dir, "ready")
	st := boot(t, dir, []supervisor.Daemon{{
		Plugin:   "hello",
		Name:     "hellod",
		Path:     os.Args[0],
		Args:     []string{"--cv-daemon", "--id=hellod", "--ready=" + ready},
		Channels: []string{"api"},
	}}, &memDisk{})
	waitReady(t, ready)

	tests := []struct {
		name   string
		line   string
		reason string
	}{
		{name: "bad name", line: "{\"plugin\":\"Bad\"}\n", reason: "invalid name"},
		{name: "unknown plugin", line: "{\"plugin\":\"nope\"}\n", reason: "unknown plugin"},
		{name: "unknown daemon", line: "{\"plugin\":\"hello\",\"daemon\":\"nope\",\"channel\":\"api\"}\n", reason: "unknown daemon"},
		{name: "unknown channel", line: "{\"plugin\":\"hello\",\"daemon\":\"hellod\",\"channel\":\"nope\"}\n", reason: "unknown channel"},
		{name: "unknown plugin channel", line: "{\"plugin\":\"nope\",\"daemon\":\"hellod\",\"channel\":\"api\"}\n", reason: "unknown plugin"},
		{name: "half open", line: "{\"plugin\":\"hello\",\"channel\":\"api\"}\n", reason: "invalid open"},
		{name: "not json", line: "not-json\n", reason: "malformed"},
		{name: "duplicate", line: "{\"plugin\":\"hello\",\"plugin\":\"hello\"}\n", reason: "malformed"},
		{name: "unknown op", line: "{\"op\":\"nope\"}\n", reason: "unknown op"},
		{name: "extra field", line: "{\"op\":\"status\",\"extra\":1}\n", reason: "invalid request"},
		{name: "missing key", line: "{\"op\":\"unlock\"}\n", reason: "invalid key"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := dial(t, st.ln)
			if _, err := io.WriteString(c, tt.line); err != nil {
				t.Fatal(err)
			}
			err := wire.ReadReply(c)
			var re *wire.ReplyError
			if !errors.As(err, &re) || re.Reason != tt.reason {
				t.Fatalf("got %v, want reason %q", err, tt.reason)
			}
		})
	}
}

func TestControlEagerNotify(t *testing.T) {
	dir := t.TempDir()
	ready := filepath.Join(dir, "ready")
	st := boot(t, dir, []supervisor.Daemon{{
		Plugin:   "hello",
		Name:     "hellod",
		Path:     os.Args[0],
		Args:     []string{"--cv-daemon", "--id=hellod", "--ready=" + ready, "--boot-notify"},
		Channels: []string{"api"},
	}}, &memDisk{})
	waitReady(t, ready)

	c := dial(t, st.ln)
	if err := wire.WriteOpen(c, wire.Open{Plugin: "hello"}); err != nil {
		t.Fatal(err)
	}
	if err := wire.ReadReply(c); err != nil {
		t.Fatal(err)
	}
	dec := wire.NewDecoder(c)
	note, err := dec.Decode()
	if err != nil {
		t.Fatal(err)
	}
	if note.Daemon != "hellod" {
		t.Fatalf("daemon %s", note.Daemon)
	}
	var n struct {
		Method string `json:"method"`
		Params struct {
			Text string `json:"text"`
		} `json:"params"`
	}
	if err := json.Unmarshal(note.Msg, &n); err != nil {
		t.Fatal(err)
	}
	if n.Method != "progress" || n.Params.Text != "boot" {
		t.Fatalf("note %+v", n)
	}
}

func TestControlRoundTrip(t *testing.T) {
	dir := t.TempDir()
	readyA := filepath.Join(dir, "ra")
	readyB := filepath.Join(dir, "rb")
	st := boot(t, dir, []supervisor.Daemon{
		{
			Plugin:   "hello",
			Name:     "hellod",
			Path:     os.Args[0],
			Args:     []string{"--cv-daemon", "--id=hellod", "--ready=" + readyA},
			Channels: []string{"api"},
		},
		{
			Plugin:   "hello",
			Name:     "otherd",
			Path:     os.Args[0],
			Args:     []string{"--cv-daemon", "--id=otherd", "--ready=" + readyB},
			Channels: []string{"cli"},
		},
	}, &memDisk{})
	waitReady(t, readyA)
	waitReady(t, readyB)

	c := dial(t, st.ln)
	if err := wire.WriteOpen(c, wire.Open{Plugin: "hello"}); err != nil {
		t.Fatal(err)
	}
	if err := wire.ReadReply(c); err != nil {
		t.Fatal(err)
	}
	enc := wire.NewEncoder(c)
	dec := wire.NewDecoder(c)

	tests := []struct {
		name    string
		daemon  string
		method  string
		notify  bool
		wantErr string
	}{
		{name: "hellod", daemon: "hellod", method: "status"},
		{name: "otherd", daemon: "otherd", method: "status"},
		{name: "unknown", daemon: "nope", method: "status", wantErr: "unknown daemon"},
		{name: "notify", daemon: "hellod", method: "notify", notify: true},
	}
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			msg := []byte(`{"jsonrpc":"2.0","id":` + itoa(i+1) + `,"method":"` + tt.method + `"}`)
			if err := enc.Encode(wire.Control{Daemon: tt.daemon, Msg: msg}); err != nil {
				t.Fatal(err)
			}
			if tt.notify {
				note, err := dec.Decode()
				if err != nil {
					t.Fatal(err)
				}
				if note.Daemon != tt.daemon {
					t.Fatalf("note daemon %s", note.Daemon)
				}
				var n struct {
					Method string `json:"method"`
				}
				if err := json.Unmarshal(note.Msg, &n); err != nil {
					t.Fatal(err)
				}
				if n.Method != "progress" {
					t.Fatalf("method %s", n.Method)
				}
			}
			got, err := dec.Decode()
			if err != nil {
				t.Fatal(err)
			}
			if got.Daemon != tt.daemon {
				t.Fatalf("daemon %s", got.Daemon)
			}
			var reply struct {
				ID    int `json:"id"`
				Error *struct {
					Message string `json:"message"`
				} `json:"error"`
				Result *struct {
					Daemon string `json:"daemon"`
					Method string `json:"method"`
					Pong   bool   `json:"pong"`
				} `json:"result"`
			}
			if err := json.Unmarshal(got.Msg, &reply); err != nil {
				t.Fatal(err)
			}
			if reply.ID != i+1 {
				t.Fatalf("id %d", reply.ID)
			}
			if tt.wantErr != "" {
				if reply.Error == nil || reply.Error.Message != tt.wantErr {
					t.Fatalf("error %+v", reply.Error)
				}
				return
			}
			if reply.Result == nil || reply.Result.Daemon != tt.daemon || reply.Result.Method != tt.method || !reply.Result.Pong {
				t.Fatalf("result %+v", reply.Result)
			}
		})
	}
}

func TestControlEveryReply(t *testing.T) {
	tests := []struct {
		name string
		n    int
	}{
		{name: "1000", n: 1000},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			ready := filepath.Join(dir, "ready")
			st := boot(t, dir, []supervisor.Daemon{{
				Plugin: "hello",
				Name:   "hellod",
				Path:   os.Args[0],
				Args:   []string{"--cv-daemon", "--id=hellod", "--ready=" + ready},
			}}, &memDisk{})
			waitReady(t, ready)

			c := dial(t, st.ln)
			if err := c.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if err := wire.WriteOpen(c, wire.Open{Plugin: "hello"}); err != nil {
				t.Fatal(err)
			}
			if err := wire.ReadReply(c); err != nil {
				t.Fatal(err)
			}

			errc := make(chan error, 1)
			go func() {
				enc := wire.NewEncoder(c)
				for i := 1; i <= tt.n; i++ {
					msg := []byte(`{"jsonrpc":"2.0","id":` + itoa(i) + `,"method":"x"}`)
					if err := enc.Encode(wire.Control{Daemon: "hellod", Msg: msg}); err != nil {
						errc <- err
						return
					}
				}
				errc <- nil
			}()

			dec := wire.NewDecoder(c)
			got := make([]bool, tt.n+1)
			for seen := 0; seen < tt.n; seen++ {
				m, err := dec.Decode()
				if err != nil {
					t.Fatalf("reply %d: %v", seen, err)
				}
				var reply struct {
					ID int `json:"id"`
				}
				if err := json.Unmarshal(m.Msg, &reply); err != nil {
					t.Fatal(err)
				}
				if reply.ID < 1 || reply.ID > tt.n || got[reply.ID] {
					t.Fatalf("id %d", reply.ID)
				}
				got[reply.ID] = true
			}
			for id := 1; id <= tt.n; id++ {
				if !got[id] {
					t.Fatalf("missing %d", id)
				}
			}
			if err := <-errc; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestNeverListens(t *testing.T) {
	dir := t.TempDir()
	if len(dir) > 96 {
		t.Fatalf("temp dir too long (%d)", len(dir))
	}
	ready := filepath.Join(dir, "ready")
	sup, err := supervisor.New(supervisor.Config{
		Vault:      "prod",
		Dir:        dir,
		KillWait:   50 * time.Millisecond,
		ListenWait: 300 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = sup.Shutdown(ctx)
	})
	done := make(chan error, 1)
	go func() {
		done <- sup.Start(context.Background(), []supervisor.Daemon{{
			Plugin: "hello",
			Name:   "hellod",
			Path:   os.Args[0],
			Args:   []string{"--cv-daemon", "--id=hellod", "--no-control", "--ready=" + ready},
		}})
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "did not listen") {
			t.Fatalf("got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Start hung waiting for a daemon that never listens")
	}
}

func TestReconnectAfterRestart(t *testing.T) {
	dir := t.TempDir()
	ready := filepath.Join(dir, "ready")
	st := boot(t, dir, []supervisor.Daemon{{
		Plugin: "hello",
		Name:   "hellod",
		Path:   os.Args[0],
		Args:   []string{"--cv-daemon", "--id=hellod", "--ready=" + ready},
	}}, &memDisk{})
	waitReady(t, ready)
	waitRunning(t, st.sup, "hello", "hellod")
	var firstPID int
	for _, s := range st.sup.Status() {
		if s.Plugin == "hello" && s.Name == "hellod" {
			firstPID = s.PID
		}
	}
	if firstPID <= 0 {
		t.Fatal("no pid")
	}

	c := dial(t, st.ln)
	if err := wire.WriteOpen(c, wire.Open{Plugin: "hello"}); err != nil {
		t.Fatal(err)
	}
	if err := wire.ReadReply(c); err != nil {
		t.Fatal(err)
	}
	roundTrip := func(id int) {
		t.Helper()
		msg := json.RawMessage(`{"jsonrpc":"2.0","id":` + itoa(id) + `,"method":"status"}`)
		if err := wire.NewEncoder(c).Encode(wire.Control{Daemon: "hellod", Msg: msg}); err != nil {
			t.Fatal(err)
		}
		got, err := wire.NewDecoder(c).Decode()
		if err != nil {
			t.Fatal(err)
		}
		var reply struct {
			ID     int `json:"id"`
			Result *struct {
				Pong bool `json:"pong"`
			} `json:"result"`
		}
		if err := json.Unmarshal(got.Msg, &reply); err != nil {
			t.Fatal(err)
		}
		if reply.ID != id || reply.Result == nil || !reply.Result.Pong {
			t.Fatalf("reply %+v", reply)
		}
	}
	roundTrip(1)

	if err := syscall.Kill(firstPID, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	restarted := false
	for time.Now().Before(deadline) {
		for _, s := range st.sup.Status() {
			if s.Plugin == "hello" && s.Name == "hellod" && s.Running && s.PID > 0 && s.PID != firstPID {
				restarted = true
			}
		}
		if restarted {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !restarted {
		t.Fatalf("daemon did not restart: %+v", st.sup.Status())
	}
	if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(3 * time.Second)
	var last error
	for time.Now().Before(deadline) {
		msg := json.RawMessage(`{"jsonrpc":"2.0","id":2,"method":"status"}`)
		if err := wire.NewEncoder(c).Encode(wire.Control{Daemon: "hellod", Msg: msg}); err != nil {
			t.Fatal(err)
		}
		got, err := wire.NewDecoder(c).Decode()
		if err != nil {
			last = err
			time.Sleep(20 * time.Millisecond)
			continue
		}
		var reply struct {
			ID    int `json:"id"`
			Error *struct {
				Message string `json:"message"`
			} `json:"error"`
			Result *struct {
				Pong bool `json:"pong"`
			} `json:"result"`
		}
		if err := json.Unmarshal(got.Msg, &reply); err != nil {
			t.Fatal(err)
		}
		if reply.Error != nil && reply.Error.Message == "daemon not connected" {
			time.Sleep(20 * time.Millisecond)
			continue
		}
		if reply.ID != 2 || reply.Result == nil || !reply.Result.Pong {
			t.Fatalf("reply %+v", reply)
		}
		return
	}
	t.Fatalf("no reply after restart: %v", last)
}

func TestChannelSplice(t *testing.T) {
	dir := t.TempDir()
	ready := filepath.Join(dir, "ready")
	st := boot(t, dir, []supervisor.Daemon{{
		Plugin:   "hello",
		Name:     "hellod",
		Path:     os.Args[0],
		Args:     []string{"--cv-daemon", "--id=hellod", "--ready=" + ready},
		Channels: []string{"api"},
	}}, &memDisk{})
	waitReady(t, ready)
	c := dial(t, st.ln)
	if err := wire.WriteOpen(c, wire.Open{Plugin: "hello", Daemon: "hellod", Channel: "api"}); err != nil {
		t.Fatal(err)
	}
	if err := wire.ReadReply(c); err != nil {
		t.Fatal(err)
	}
	payload := []byte("hello-from-mac")
	if _, err := c.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := c.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("got %q", got)
	}
	tail := make([]byte, 1)
	if _, err := c.Read(tail); err != io.EOF {
		t.Fatalf("after echo: %v", err)
	}
}

func TestToolPush(t *testing.T) {
	emptySum := sha256.Sum256(nil)
	tests := []struct {
		name       string
		tool       string
		body       []byte
		sha        string
		size       int64
		max        int64
		header     string
		closeWrite bool
		want       string
		written    bool
	}{
		{
			name:    "ok",
			tool:    "kubectl",
			body:    []byte("hello"),
			want:    "ok\n",
			written: true,
		},
		{
			name: "bad checksum",
			tool: "kubectl",
			body: []byte("hello"),
			sha:  strings.Repeat("ab", 32),
			want: "error checksum mismatch\n",
		},
		{
			name: "bad name",
			tool: "../kubectl",
			body: []byte("x"),
			want: "error invalid tool name\n",
		},
		{
			name: "dash name",
			tool: "-kubectl",
			body: []byte("x"),
			want: "error invalid tool name\n",
		},
		{
			name:       "short",
			tool:       "kubectl",
			body:       []byte("hello"),
			size:       10,
			closeWrite: true,
			want:       "error short tool body\n",
		},
		{
			name: "too big",
			tool: "kubectl",
			body: nil,
			size: 5,
			max:  4,
			want: "error tool too large\n",
		},
		{
			name: "bad sha",
			tool: "kubectl",
			body: []byte("x"),
			sha:  "zz",
			want: "error invalid checksum\n",
		},
		{
			name:    "empty",
			tool:    "gh",
			body:    []byte{},
			sha:     hex.EncodeToString(emptySum[:]),
			want:    "ok\n",
			written: true,
		},
		{
			name:   "float size",
			header: "{\"op\":\"tool\",\"name\":\"kubectl\",\"sha256\":\"" + strings.Repeat("ab", 32) + "\",\"size\":1.5}\n",
			want:   "error invalid size\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			max := tt.max
			ag, ln := servePlain(t, dir, max, &memDisk{})
			c := dial(t, ln)
			header := tt.header
			body := tt.body
			if header == "" {
				sum := tt.sha
				if sum == "" {
					h := sha256.Sum256(body)
					sum = hex.EncodeToString(h[:])
				}
				size := tt.size
				if size == 0 && tt.name != "empty" && tt.name != "too big" {
					size = int64(len(body))
				}
				if tt.name == "too big" {
					size = tt.size
				}
				if tt.name == "short" {
					size = tt.size
				}
				hdr, err := json.Marshal(map[string]any{
					"op":     "tool",
					"name":   tt.tool,
					"sha256": sum,
					"size":   size,
				})
				if err != nil {
					t.Fatal(err)
				}
				header = string(hdr) + "\n"
				if tt.name == "too big" {
					body = bytes.Repeat([]byte("x"), int(size))
				}
			}
			got := exchange(t, c, header, body, tt.closeWrite)
			if got != tt.want {
				t.Fatalf("reply %q, want %q", got, tt.want)
			}
			path := filepath.Join(dir, "tools", tt.tool)
			if !tt.written {
				if _, err := os.Stat(path); !os.IsNotExist(err) {
					t.Fatalf("tool file present: %v", err)
				}
				return
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(data, tt.body) {
				t.Fatalf("file %q", data)
			}
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode()&0o111 == 0 {
				t.Fatalf("mode %v", info.Mode())
			}
			ents, err := os.ReadDir(filepath.Join(dir, "tools"))
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range ents {
				if strings.HasSuffix(e.Name(), ".part") {
					t.Fatalf("leftover %s", e.Name())
				}
			}
			_ = ag
		})
	}
}

func TestToolPushKeepsGoodFile(t *testing.T) {
	dir := t.TempDir()
	_, ln := servePlain(t, dir, 0, &memDisk{})
	body := []byte("hello")
	sum := sha256.Sum256(body)
	c := dial(t, ln)
	hdr, err := json.Marshal(map[string]any{
		"op": "tool", "name": "kubectl", "sha256": hex.EncodeToString(sum[:]), "size": len(body),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := exchange(t, c, string(hdr)+"\n", body, false); got != "ok\n" {
		t.Fatal(got)
	}
	c2 := dial(t, ln)
	bad, err := json.Marshal(map[string]any{
		"op": "tool", "name": "kubectl", "sha256": strings.Repeat("ab", 32), "size": len(body),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := exchange(t, c2, string(bad)+"\n", body, false); got != "error checksum mismatch\n" {
		t.Fatal(got)
	}
	got, err := os.ReadFile(filepath.Join(dir, "tools", "kubectl"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, body) {
		t.Fatalf("file changed to %q", got)
	}
}

func TestToolPushDrainsWhenDirIsFile(t *testing.T) {
	dir := t.TempDir()
	tools := filepath.Join(dir, "tools")
	if err := os.WriteFile(tools, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	ag, err := New(Config{
		Vault:    "prod",
		ToolsDir: tools,
		Unlocker: &memDisk{},
	})
	if err != nil {
		t.Fatal(err)
	}
	ln := listenUnix(t, dir, "ln")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = ag.Serve(ctx, ln) }()

	body := []byte("kubelogin")
	sum := sha256.Sum256(body)
	c := dial(t, ln)
	hdr, err := json.Marshal(map[string]any{
		"op": "tool", "name": "kubelogin", "sha256": hex.EncodeToString(sum[:]), "size": len(body),
	})
	if err != nil {
		t.Fatal(err)
	}
	got := exchange(t, c, string(hdr)+"\n", body, false)
	if !strings.HasPrefix(got, "error ") {
		t.Fatalf("reply %q", got)
	}
}

func TestDaemonPush(t *testing.T) {
	dir := t.TempDir()
	ag, err := New(Config{
		Vault:      "prod",
		ToolsDir:   filepath.Join(dir, "tools"),
		DaemonsDir: filepath.Join(dir, "daemons"),
		Unlocker:   &memDisk{},
	})
	if err != nil {
		t.Fatal(err)
	}
	ln := listenUnix(t, dir, "ln")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = ag.Serve(ctx, ln) }()

	body := []byte("hellod")
	sum := sha256.Sum256(body)
	c := dial(t, ln)
	hdr, err := json.Marshal(map[string]any{
		"op": "daemon", "plugin": "hello", "name": "hellod",
		"sha256": hex.EncodeToString(sum[:]), "size": len(body),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := exchange(t, c, string(hdr)+"\n", body, false); got != "ok\n" {
		t.Fatal(got)
	}
	got, err := os.ReadFile(filepath.Join(dir, "daemons", "hello", "hellod"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, body) {
		t.Fatalf("file %q", got)
	}

	c2 := dial(t, ln)
	bad, err := json.Marshal(map[string]any{
		"op": "daemon", "plugin": "hello", "name": "hellod",
		"sha256": strings.Repeat("ab", 32), "size": len(body),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := exchange(t, c2, string(bad)+"\n", body, false); got != "error checksum mismatch\n" {
		t.Fatal(got)
	}
}

func TestUnlock(t *testing.T) {
	tests := []struct {
		name     string
		line     string
		diskErr  string
		want     string
		unlocked bool
		key      []byte
	}{
		{
			name:     "ok",
			line:     "{\"op\":\"unlock\",\"key\":\"AQIDBA==\"}\n",
			want:     "ok\n",
			unlocked: true,
			key:      []byte{1, 2, 3, 4},
		},
		{
			name: "bad key",
			line: "{\"op\":\"unlock\",\"key\":\"!!!!\"}\n",
			want: "error invalid key\n",
		},
		{
			name:    "disk",
			line:    "{\"op\":\"unlock\",\"key\":\"AQIDBA==\"}\n",
			diskErr: "nope",
			want:    "error nope\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			disk := &memDisk{}
			if tt.diskErr != "" {
				disk.err = errors.New(tt.diskErr)
			}
			_, ln := servePlain(t, dir, 0, disk)
			c := dial(t, ln)
			if got := exchange(t, c, tt.line, nil, false); got != tt.want {
				t.Fatalf("reply %q", got)
			}
			if tt.key != nil {
				disk.mu.Lock()
				defer disk.mu.Unlock()
				if len(disk.keys) != 1 || !bytes.Equal(disk.keys[0], tt.key) {
					t.Fatalf("keys %x", disk.keys)
				}
			}
			c2 := dial(t, ln)
			raw := exchange(t, c2, "{\"op\":\"status\"}\n", nil, false)
			var st Status
			if err := json.Unmarshal([]byte(strings.TrimSpace(raw)), &st); err != nil {
				t.Fatalf("status %q: %v", raw, err)
			}
			if st.Unlocked != tt.unlocked {
				t.Fatalf("unlocked %v", st.Unlocked)
			}
			if st.Vault != "prod" {
				t.Fatalf("vault %s", st.Vault)
			}
		})
	}
}

func TestStatusDaemon(t *testing.T) {
	dir := t.TempDir()
	ready := filepath.Join(dir, "ready")
	st := boot(t, dir, []supervisor.Daemon{{
		Plugin:   "hello",
		Name:     "hellod",
		Path:     os.Args[0],
		Args:     []string{"--cv-daemon", "--id=hellod", "--ready=" + ready},
		Channels: []string{"api"},
	}}, &memDisk{})
	waitReady(t, ready)
	waitRunning(t, st.sup, "hello", "hellod")
	c := dial(t, st.ln)
	raw := exchange(t, c, "{\"op\":\"status\"}\n", nil, false)
	if !bytes.Contains([]byte(raw), []byte(`"tools":[]`)) {
		t.Fatalf("tools: %s", raw)
	}
	var got Status
	if err := json.Unmarshal([]byte(strings.TrimSpace(raw)), &got); err != nil {
		t.Fatal(err)
	}
	if got.Unlocked || got.Vault != "prod" || len(got.Daemons) != 1 {
		t.Fatalf("%+v", got)
	}
	d := got.Daemons[0]
	if d.Plugin != "hello" || d.Name != "hellod" || !d.Running || d.PID <= 0 {
		t.Fatalf("%+v", d)
	}
}

func TestServeStops(t *testing.T) {
	dir := t.TempDir()
	ag, err := New(Config{Vault: "prod", ToolsDir: filepath.Join(dir, "tools"), Unlocker: &memDisk{}})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", filepath.Join(dir, "ln"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- ag.Serve(ctx, ln) }()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not return")
	}
}

func TestServeRejectsNil(t *testing.T) {
	ag, err := New(Config{Vault: "prod"})
	if err != nil {
		t.Fatal(err)
	}
	if err := ag.Serve(context.Background(), nil); err == nil {
		t.Fatal("nil listener")
	}
	if err := (*Agent)(nil).Serve(context.Background(), nil); err == nil {
		t.Fatal("nil agent")
	}
}

func TestNewRejects(t *testing.T) {
	dir := t.TempDir()
	sup, err := supervisor.New(supervisor.Config{Vault: "prod", Dir: dir, KillWait: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		cfg  Config
		want string
	}{
		{name: "vault", cfg: Config{Vault: "other", Supervisor: sup}, want: "vault"},
		{name: "tools", cfg: Config{Vault: "prod", ToolsDir: "rel"}, want: "absolute"},
		{name: "limit", cfg: Config{Vault: "prod", MaxToolBytes: -1}, want: "negative"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := New(tt.cfg)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestLUKSValidate(t *testing.T) {
	tests := []struct {
		name string
		luks LUKS
		key  []byte
		want string
	}{
		{name: "empty key", luks: LUKS{Device: "/dev/vda", Name: "cv", MountPoint: "/mnt"}, want: "empty key"},
		{name: "device", luks: LUKS{Device: "vda", Name: "cv", MountPoint: "/mnt"}, key: []byte("k"), want: "device"},
		{name: "name", luks: LUKS{Device: "/dev/vda", Name: "../x", MountPoint: "/mnt"}, key: []byte("k"), want: "name"},
		{name: "mount", luks: LUKS{Device: "/dev/vda", Name: "cv", MountPoint: "mnt"}, key: []byte("k"), want: "mount"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.luks.Unlock(context.Background(), tt.key)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got %v", err)
			}
		})
	}
	if runtime.GOOS == "linux" {
		return
	}
	err := LUKS{Device: "/dev/vda", Name: "cvdata", MountPoint: "/root"}.Unlock(context.Background(), []byte("k"))
	if err == nil || !strings.Contains(err.Error(), "not supported") {
		t.Fatalf("stub: %v", err)
	}
}

func TestListenVsock(t *testing.T) {
	if _, err := ListenVsock(0); err == nil || !strings.Contains(err.Error(), "port") {
		t.Fatalf("port 0: %v", err)
	}
	if runtime.GOOS == "linux" {
		return
	}
	if _, err := ListenVsock(DefaultVsockPort); err == nil || !strings.Contains(err.Error(), "linux") {
		t.Fatalf("stub: %v", err)
	}
}

type stack struct {
	sup *supervisor.Supervisor
	ln  net.Listener
}

func boot(t *testing.T, dir string, specs []supervisor.Daemon, disk Unlocker) *stack {
	t.Helper()
	if len(dir) > 96 {
		t.Fatalf("temp dir too long (%d)", len(dir))
	}
	sup, err := supervisor.New(supervisor.Config{
		Vault:      "prod",
		Dir:        dir,
		KillWait:   50 * time.Millisecond,
		ListenWait: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := sup.Start(context.Background(), specs); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := sup.Shutdown(ctx); err != nil {
			t.Errorf("shutdown: %v", err)
		}
	})
	ag, err := New(Config{
		ToolsDir:   filepath.Join(dir, "tools"),
		Supervisor: sup,
		Unlocker:   disk,
	})
	if err != nil {
		t.Fatal(err)
	}
	ln := listenUnix(t, dir, "ln")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = ag.Serve(ctx, ln) }()
	return &stack{sup: sup, ln: ln}
}

func servePlain(t *testing.T, dir string, max int64, disk Unlocker) (*Agent, net.Listener) {
	t.Helper()
	ag, err := New(Config{
		Vault:        "prod",
		ToolsDir:     filepath.Join(dir, "tools"),
		Unlocker:     disk,
		MaxToolBytes: max,
	})
	if err != nil {
		t.Fatal(err)
	}
	ln := listenUnix(t, dir, "ln")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = ag.Serve(ctx, ln) }()
	return ag, ln
}

func listenUnix(t *testing.T, dir, name string) net.Listener {
	t.Helper()
	path := filepath.Join(dir, name)
	if len(path) > 103 {
		t.Fatalf("socket path too long (%d): %s", len(path), path)
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

func dial(t *testing.T, ln net.Listener) net.Conn {
	t.Helper()
	c, err := net.Dial("unix", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return c
}

func exchange(t *testing.T, c net.Conn, header string, body []byte, closeWrite bool) string {
	t.Helper()
	if _, err := io.WriteString(c, header); err != nil {
		t.Fatal(err)
	}
	if len(body) > 0 {
		if _, err := c.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if closeWrite {
		cw, ok := c.(interface{ CloseWrite() error })
		if !ok {
			t.Fatal("no CloseWrite")
		}
		if err := cw.CloseWrite(); err != nil {
			t.Fatal(err)
		}
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		t.Fatalf("reply: %v", err)
	}
	return line
}

func waitReady(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		st, err := os.Stat(path)
		if err == nil && st.Size() > 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("daemon not ready: %s", path)
}

func waitRunning(t *testing.T, sup *supervisor.Supervisor, plugin, name string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		for _, st := range sup.Status() {
			if st.Plugin == plugin && st.Name == name && st.Running && st.PID > 0 {
				return
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("%s/%s not running", plugin, name)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

type memDisk struct {
	mu   sync.Mutex
	keys [][]byte
	err  error
}

func (m *memDisk) Unlock(_ context.Context, key []byte) error {
	if m.err != nil {
		return m.err
	}
	cp := append([]byte(nil), key...)
	m.mu.Lock()
	m.keys = append(m.keys, cp)
	m.mu.Unlock()
	return nil
}

// A tool pushed once is reported as present (by digest), so the engine
// skips pushing it again on the next unlock; a different digest or a
// missing runtime layer is not.
func TestHave(t *testing.T) {
	dir := t.TempDir()
	_, ln := servePlain(t, dir, 1<<20, &memDisk{})
	body := []byte("kubectl bytes")
	h := sha256.Sum256(body)
	sum := hex.EncodeToString(h[:])
	ask := func(fields map[string]any) string {
		hdr, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		return exchange(t, dial(t, ln), string(hdr)+"\n", nil, false)
	}
	if got := ask(map[string]any{"op": "have", "kind": "tool", "name": "kubectl", "sha256": sum}); got == "ok\n" {
		t.Fatal("have before install")
	}
	hdr, _ := json.Marshal(map[string]any{"op": "tool", "name": "kubectl", "sha256": sum, "size": len(body)})
	if got := exchange(t, dial(t, ln), string(hdr)+"\n", body, false); got != "ok\n" {
		t.Fatalf("push %q", got)
	}
	if got := ask(map[string]any{"op": "have", "kind": "tool", "name": "kubectl", "sha256": sum}); got != "ok\n" {
		t.Fatalf("have after install %q", got)
	}
	if got := ask(map[string]any{"op": "have", "kind": "tool", "name": "kubectl", "sha256": strings.Repeat("ab", 32)}); got == "ok\n" {
		t.Fatal("have with another digest")
	}
	if got := ask(map[string]any{"op": "have", "kind": "runtime", "name": "python", "version": "3.12"}); got == "ok\n" {
		t.Fatal("have a runtime never installed")
	}
	if got := ask(map[string]any{"op": "have", "kind": "runtime", "name": "python", "version": "../x"}); got == "ok\n" {
		t.Fatal("have with a path version")
	}
	if got := ask(map[string]any{"op": "have", "kind": "nope", "name": "x"}); got == "ok\n" {
		t.Fatal("unknown kind")
	}
}

// The shell op rejects sizes it cannot use and unknown fields.
func TestShellOpValidation(t *testing.T) {
	dir := t.TempDir()
	_, ln := servePlain(t, dir, 1<<20, &memDisk{})
	for _, hdr := range []string{
		`{"op":"shell","cols":0,"rows":24}`,
		`{"op":"shell","cols":80,"rows":5000}`,
		`{"op":"shell","cols":80,"rows":24,"argv":["sh"]}`,
	} {
		if got := exchange(t, dial(t, ln), hdr+"\n", nil, false); !strings.HasPrefix(got, "error ") {
			t.Fatalf("%s: %q", hdr, got)
		}
	}
}
