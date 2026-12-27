package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/dlebee/credential-vault/guest/supervisor"
	"github.com/dlebee/credential-vault/spec/wire"
)

// statusLogLines is how many recent daemon log lines status includes.
const statusLogLines = 50

// Status is the reply to {"op":"status"}.
type Status struct {
	// Vault is the vault name from Config or the supervisor.
	Vault string `json:"vault"`
	// Unlocked is true after a successful unlock in this process.
	Unlocked bool `json:"unlocked"`
	// Tools is the installed tool file names, sorted. It is empty, not null,
	// when the tools directory is empty or missing.
	Tools []string `json:"tools"`
	// Daemons is one entry per daemon. It is empty, not null, when no
	// supervisor is configured.
	Daemons []DaemonStatus `json:"daemons"`
}

// DaemonStatus is one daemon in a status reply.
type DaemonStatus struct {
	// Plugin is the plugin id.
	Plugin string `json:"plugin"`
	// Name is the daemon name.
	Name string `json:"name"`
	// PID is the current process. Zero means it is not running.
	PID int `json:"pid"`
	// Running is true while that process has been started and has not exited.
	Running bool `json:"running"`
	// Restarts counts exits that were followed by a restart delay.
	Restarts int `json:"restarts"`
	// Since is when the current or most recent process was started.
	Since time.Time `json:"since,omitempty"`
	// LastExit is the previous process's wait error, or "exited 0".
	// Empty means the daemon has not exited yet.
	LastExit string `json:"lastExit,omitempty"`
	// Logs is the most recent 50 captured lines, oldest first.
	Logs []LogEntry `json:"logs,omitempty"`
}

// LogEntry is one captured daemon output line in a status reply.
type LogEntry struct {
	// Stream is "stdout" or "stderr".
	Stream string `json:"stream"`
	// Text is the line without its trailing newline.
	Text string `json:"text"`
}

type adminRequest struct {
	Op  string
	Key string
	// New is the host saying the vault has not finished a first unlock:
	// its disk may be formatted (unlock).
	New      bool
	Name     string
	Plugin   string
	SHA      string
	Size     int64
	Kind     string
	Member   string
	Version  string
	Package  string
	Entry    string
	File     string
	Argv     []string
	Deps     []string
	Post     []string
	Launcher *toolLauncher
	// Manifest is the digest the host kept from the install (have).
	Manifest string
	// Env is the tool's manifest env, set each time the tool runs.
	Env     []string
	Daemons []startDaemon
	Cols    int
	Rows    int
	// Daemon, Channel and Label name a sealing key's channel; Sealed is
	// the box's sealed message (seal-key, unseal, seal-drop).
	Daemon  string
	Channel string
	Label   string
	Sealed  string
	// Tools and Layers are the host's whole list of what its plugins
	// need (expect).
	Tools  []string
	Layers []expectedLayer
	// Keep is the installed plugins (remove-others).
	Keep []string
}

type toolLauncher struct {
	Env  []string `json:"env"`
	Exec []string `json:"exec"`
}

type startDaemon struct {
	Plugin      string                  `json:"plugin"`
	Name        string                  `json:"name"`
	Channels    []string                `json:"channels"`
	Integration *supervisor.Integration `json:"integration,omitempty"`
}

func (a *Agent) serveAdmin(ctx context.Context, conn net.Conn, body *bufio.Reader, req adminRequest) {
	switch req.Op {
	case "unlock":
		key, err := base64.StdEncoding.Strict().DecodeString(req.Key)
		if err != nil || len(key) == 0 {
			_ = writeResult(conn, &wire.ReplyError{Reason: "invalid key"})
			return
		}
		err = a.unlock(ctx, key, req.New)
		_ = writeResult(conn, err)
	case "tool":
		reply, err := a.installTool(body, req)
		writeHave(conn, reply, err)
	case "wheel":
		_ = writeResult(conn, a.installWheelFile(body, req))
	case "runtime":
		_ = writeResult(conn, a.installRuntime(body, req))
	case "runtime-ready":
		reply, err := a.finishRuntime(req)
		writeHave(conn, reply, err)
	case "have":
		reply, err := a.have(req)
		writeHave(conn, reply, err)
	case "expect":
		reply, err := a.expect(req)
		if err != nil {
			_ = writeResult(conn, err)
			return
		}
		if writeResult(conn, nil) == nil {
			_ = json.NewEncoder(conn).Encode(reply)
		}
	case "drop-tool":
		_ = writeResult(conn, a.dropTool(req.Name))
	case "exec":
		a.serveExec(conn, req)
		return
	case "shell":
		a.serveShell(ctx, conn, body, req)
		return
	case "daemon":
		_ = writeResult(conn, a.installDaemon(body, req))
	case "start":
		_ = writeResult(conn, a.startDaemons(ctx, req))
	case "stop":
		_ = writeResult(conn, a.stopPlugin(req))
	case "remove", "remove-others":
		reply, err := a.removePlugins(req)
		if err != nil {
			_ = writeResult(conn, err)
			return
		}
		if writeResult(conn, nil) == nil {
			_ = json.NewEncoder(conn).Encode(reply)
		}
	case "seal-key":
		pub, err := a.newSealKey(req)
		if err != nil {
			_ = writeResult(conn, err)
			return
		}
		if writeResult(conn, nil) == nil {
			_ = json.NewEncoder(conn).Encode(map[string]string{"key": pub})
		}
	case "unseal":
		_ = writeResult(conn, a.unseal(ctx, req))
	case "seal-drop":
		a.dropSealKey(req.Key)
		_ = writeResult(conn, nil)
	case "status":
		enc := json.NewEncoder(conn)
		if err := enc.Encode(a.snapshot()); err != nil {
			return
		}
	default:
		_ = writeResult(conn, &wire.ReplyError{Reason: "unknown op"})
	}
}

func parseAdmin(fields map[string]json.RawMessage) (adminRequest, error) {
	op, err := jsonString(fields["op"])
	if err != nil || op == "" {
		return adminRequest{}, &wire.ReplyError{Reason: "invalid op"}
	}
	switch op {
	case "expect":
		if err := onlyFields(fields, "op", "tools", "runtimes"); err != nil {
			return adminRequest{}, err
		}
		return parseExpect(fields)
	case "unlock":
		if err := onlyFields(fields, "op", "key", "new"); err != nil {
			return adminRequest{}, err
		}
		key, err := jsonString(fields["key"])
		if err != nil || key == "" {
			return adminRequest{}, &wire.ReplyError{Reason: "invalid key"}
		}
		req := adminRequest{Op: op, Key: key}
		if raw, ok := fields["new"]; ok {
			if err := json.Unmarshal(raw, &req.New); err != nil {
				return adminRequest{}, &wire.ReplyError{Reason: "invalid request"}
			}
		}
		return req, nil
	case "tool":
		if err := onlyFields(fields, "op", "name", "sha256", "size", "kind", "member", "plugin", "version", "entry", "file", "launcher", "env"); err != nil {
			return adminRequest{}, err
		}
		name, err := jsonString(fields["name"])
		if err != nil {
			return adminRequest{}, &wire.ReplyError{Reason: "invalid tool name"}
		}
		sum, err := jsonString(fields["sha256"])
		if err != nil {
			return adminRequest{}, &wire.ReplyError{Reason: "invalid checksum"}
		}
		size, err := parseSize(fields["size"])
		if err != nil {
			return adminRequest{}, &wire.ReplyError{Reason: "invalid size"}
		}
		req := adminRequest{Op: op, Name: name, SHA: sum, Size: size}
		if raw, ok := fields["kind"]; ok {
			req.Kind, _ = jsonString(raw)
		}
		if raw, ok := fields["member"]; ok {
			req.Member, _ = jsonString(raw)
		}
		if raw, ok := fields["plugin"]; ok {
			req.Plugin, _ = jsonString(raw)
		}
		if raw, ok := fields["version"]; ok {
			req.Version, _ = jsonString(raw)
		}
		if raw, ok := fields["entry"]; ok {
			req.Entry, _ = jsonString(raw)
		}
		if raw, ok := fields["file"]; ok {
			req.File, _ = jsonString(raw)
		}
		if raw, ok := fields["launcher"]; ok {
			var l toolLauncher
			if err := json.Unmarshal(raw, &l); err != nil {
				return adminRequest{}, &wire.ReplyError{Reason: "invalid launcher"}
			}
			req.Launcher = &l
		}
		if raw, ok := fields["env"]; ok {
			if err := json.Unmarshal(raw, &req.Env); err != nil || len(req.Env) > 16 {
				return adminRequest{}, &wire.ReplyError{Reason: "invalid env"}
			}
		}
		return req, nil
	case "wheel":
		if err := onlyFields(fields, "op", "name", "file", "sha256", "size"); err != nil {
			return adminRequest{}, err
		}
		name, err := jsonString(fields["name"])
		if err != nil || !validToolName(name) {
			return adminRequest{}, &wire.ReplyError{Reason: "invalid tool name"}
		}
		file, err := jsonString(fields["file"])
		if err != nil || file == "" || strings.Contains(file, "/") || strings.Contains(file, "..") {
			return adminRequest{}, &wire.ReplyError{Reason: "invalid wheel"}
		}
		sum, err := jsonString(fields["sha256"])
		if err != nil {
			return adminRequest{}, &wire.ReplyError{Reason: "invalid checksum"}
		}
		size, err := parseSize(fields["size"])
		if err != nil {
			return adminRequest{}, &wire.ReplyError{Reason: "invalid size"}
		}
		return adminRequest{Op: op, Name: name, File: file, SHA: sum, Size: size}, nil
	case "runtime":
		if err := onlyFields(fields, "op", "name", "version", "package", "sha256", "size"); err != nil {
			return adminRequest{}, err
		}
		name, err := jsonString(fields["name"])
		if err != nil || !validToolName(name) {
			return adminRequest{}, &wire.ReplyError{Reason: "invalid runtime"}
		}
		ver, err := jsonString(fields["version"])
		if err != nil || !validVersion(ver) {
			return adminRequest{}, &wire.ReplyError{Reason: "invalid runtime"}
		}
		pkg, err := jsonString(fields["package"])
		if err != nil || pkg == "" || strings.Contains(pkg, "/") {
			return adminRequest{}, &wire.ReplyError{Reason: "invalid runtime"}
		}
		sum, err := jsonString(fields["sha256"])
		if err != nil {
			return adminRequest{}, &wire.ReplyError{Reason: "invalid checksum"}
		}
		size, err := parseSize(fields["size"])
		if err != nil {
			return adminRequest{}, &wire.ReplyError{Reason: "invalid size"}
		}
		return adminRequest{Op: op, Name: name, Version: ver, Package: pkg, SHA: sum, Size: size}, nil
	case "seal-key":
		if err := onlyFields(fields, "op", "plugin", "daemon", "channel", "label"); err != nil {
			return adminRequest{}, err
		}
		var req adminRequest
		req.Op = op
		var e1, e2, e3, e4 error
		req.Plugin, e1 = jsonString(fields["plugin"])
		req.Daemon, e2 = jsonString(fields["daemon"])
		req.Channel, e3 = jsonString(fields["channel"])
		req.Label, e4 = jsonString(fields["label"])
		if e1 != nil || e2 != nil || e3 != nil || e4 != nil || req.Plugin == "" || req.Daemon == "" || req.Channel == "" || !validLabel(req.Label) {
			return adminRequest{}, &wire.ReplyError{Reason: "invalid sealing key request"}
		}
		return req, nil
	case "unseal", "seal-drop":
		allow := []string{"op", "key"}
		if op == "unseal" {
			allow = append(allow, "sealed")
		}
		if err := onlyFields(fields, allow...); err != nil {
			return adminRequest{}, err
		}
		key, err := jsonString(fields["key"])
		if err != nil || key == "" {
			return adminRequest{}, &wire.ReplyError{Reason: "invalid key"}
		}
		req := adminRequest{Op: op, Key: key}
		if op == "unseal" {
			req.Sealed, err = jsonString(fields["sealed"])
			if err != nil || req.Sealed == "" {
				return adminRequest{}, &wire.ReplyError{Reason: "invalid sealed token"}
			}
		}
		return req, nil
	case "drop-tool":
		if err := onlyFields(fields, "op", "name"); err != nil {
			return adminRequest{}, err
		}
		name, err := jsonString(fields["name"])
		if err != nil || !validToolName(name) {
			return adminRequest{}, &wire.ReplyError{Reason: "invalid name"}
		}
		return adminRequest{Op: op, Name: name}, nil
	case "have":
		if err := onlyFields(fields, "op", "kind", "name", "version", "sha256", "env", "manifest"); err != nil {
			return adminRequest{}, err
		}
		kind, err := jsonString(fields["kind"])
		if err != nil || (kind != "tool" && kind != "runtime") {
			return adminRequest{}, &wire.ReplyError{Reason: "invalid kind"}
		}
		name, err := jsonString(fields["name"])
		if err != nil || !validToolName(name) {
			return adminRequest{}, &wire.ReplyError{Reason: "invalid name"}
		}
		req := adminRequest{Op: op, Kind: kind, Name: name}
		if raw, ok := fields["version"]; ok {
			req.Version, _ = jsonString(raw)
		}
		if raw, ok := fields["sha256"]; ok {
			req.SHA, _ = jsonString(raw)
		}
		if raw, ok := fields["env"]; ok {
			_ = json.Unmarshal(raw, &req.Env)
		}
		if raw, ok := fields["manifest"]; ok {
			sum, err := jsonString(raw)
			if raw, herr := hex.DecodeString(sum); err != nil || herr != nil || len(raw) != sha256.Size || sum != strings.ToLower(sum) {
				return adminRequest{}, &wire.ReplyError{Reason: "invalid manifest digest"}
			}
			req.Manifest = sum
		}
		return req, nil
	case "runtime-ready":
		if err := onlyFields(fields, "op", "name", "version", "deps", "post"); err != nil {
			return adminRequest{}, err
		}
		name, err := jsonString(fields["name"])
		if err != nil || !validToolName(name) {
			return adminRequest{}, &wire.ReplyError{Reason: "invalid runtime"}
		}
		ver, err := jsonString(fields["version"])
		if err != nil || !validVersion(ver) {
			return adminRequest{}, &wire.ReplyError{Reason: "invalid runtime"}
		}
		req := adminRequest{Op: op, Name: name, Version: ver}
		if raw, ok := fields["deps"]; ok {
			_ = json.Unmarshal(raw, &req.Deps)
		}
		if raw, ok := fields["post"]; ok {
			_ = json.Unmarshal(raw, &req.Post)
		}
		return req, nil
	case "shell":
		if err := onlyFields(fields, "op", "cols", "rows"); err != nil {
			return adminRequest{}, err
		}
		req := adminRequest{Op: op, Cols: 80, Rows: 24}
		if raw, ok := fields["cols"]; ok {
			if err := json.Unmarshal(raw, &req.Cols); err != nil || req.Cols < 1 || req.Cols > 1000 {
				return adminRequest{}, &wire.ReplyError{Reason: "invalid size"}
			}
		}
		if raw, ok := fields["rows"]; ok {
			if err := json.Unmarshal(raw, &req.Rows); err != nil || req.Rows < 1 || req.Rows > 1000 {
				return adminRequest{}, &wire.ReplyError{Reason: "invalid size"}
			}
		}
		return req, nil
	case "exec":
		if err := onlyFields(fields, "op", "argv"); err != nil {
			return adminRequest{}, err
		}
		var argv []string
		if err := json.Unmarshal(fields["argv"], &argv); err != nil || len(argv) == 0 {
			return adminRequest{}, &wire.ReplyError{Reason: "invalid check"}
		}
		return adminRequest{Op: op, Argv: argv}, nil
	case "status":
		if err := onlyFields(fields, "op"); err != nil {
			return adminRequest{}, err
		}
		return adminRequest{Op: op}, nil
	case "daemon":
		if err := onlyFields(fields, "op", "plugin", "name", "sha256", "size"); err != nil {
			return adminRequest{}, err
		}
		plugin, err := jsonString(fields["plugin"])
		if err != nil || !validToolName(plugin) {
			return adminRequest{}, &wire.ReplyError{Reason: "invalid plugin name"}
		}
		name, err := jsonString(fields["name"])
		if err != nil || !validToolName(name) {
			return adminRequest{}, &wire.ReplyError{Reason: "invalid daemon name"}
		}
		sum, err := jsonString(fields["sha256"])
		if err != nil {
			return adminRequest{}, &wire.ReplyError{Reason: "invalid checksum"}
		}
		size, err := parseSize(fields["size"])
		if err != nil {
			return adminRequest{}, &wire.ReplyError{Reason: "invalid size"}
		}
		return adminRequest{Op: op, Plugin: plugin, Name: name, SHA: sum, Size: size}, nil
	case "start":
		if err := onlyFields(fields, "op", "daemons"); err != nil {
			return adminRequest{}, err
		}
		raw, ok := fields["daemons"]
		if !ok {
			return adminRequest{}, &wire.ReplyError{Reason: "invalid request"}
		}
		var daemons []startDaemon
		if err := json.Unmarshal(raw, &daemons); err != nil {
			return adminRequest{}, &wire.ReplyError{Reason: "invalid daemons"}
		}
		for _, d := range daemons {
			if !validToolName(d.Plugin) || !validToolName(d.Name) {
				return adminRequest{}, &wire.ReplyError{Reason: "invalid daemons"}
			}
			for _, ch := range d.Channels {
				if !validToolName(ch) {
					return adminRequest{}, &wire.ReplyError{Reason: "invalid daemons"}
				}
			}
		}
		return adminRequest{Op: op, Daemons: daemons}, nil
	case "remove-others":
		if err := onlyFields(fields, "op", "plugins"); err != nil {
			return adminRequest{}, err
		}
		var keep []string
		if err := json.Unmarshal(fields["plugins"], &keep); err != nil || keep == nil {
			return adminRequest{}, &wire.ReplyError{Reason: "invalid plugins"}
		}
		for _, id := range keep {
			if !validToolName(id) {
				return adminRequest{}, &wire.ReplyError{Reason: "invalid plugin name"}
			}
		}
		return adminRequest{Op: op, Keep: keep}, nil
	case "stop", "remove":
		if err := onlyFields(fields, "op", "plugin"); err != nil {
			return adminRequest{}, err
		}
		plugin, err := jsonString(fields["plugin"])
		if err != nil || !validToolName(plugin) {
			return adminRequest{}, &wire.ReplyError{Reason: "invalid plugin name"}
		}
		return adminRequest{Op: op, Plugin: plugin}, nil
	default:
		return adminRequest{}, &wire.ReplyError{Reason: "unknown op"}
	}
}

func onlyFields(fields map[string]json.RawMessage, allow ...string) error {
	ok := make(map[string]struct{}, len(allow))
	for _, k := range allow {
		ok[k] = struct{}{}
	}
	for k := range fields {
		if _, yes := ok[k]; !yes {
			return &wire.ReplyError{Reason: "invalid request"}
		}
	}
	return nil
}

func jsonString(raw json.RawMessage) (string, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return "", errors.New("missing")
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", err
	}
	return s, nil
}

func parseSize(raw json.RawMessage) (int64, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] == '-' {
		return 0, errors.New("invalid size")
	}
	if raw[0] == '0' && len(raw) > 1 {
		return 0, errors.New("invalid size")
	}
	for _, c := range raw {
		if c < '0' || c > '9' {
			return 0, errors.New("invalid size")
		}
	}
	n, err := strconv.ParseInt(string(raw), 10, 64)
	if err != nil {
		return 0, errors.New("invalid size")
	}
	return n, nil
}

func (a *Agent) unlock(ctx context.Context, key []byte, isNew bool) error {
	defer func() {
		for i := range key {
			key[i] = 0
		}
	}()
	if a.disk == nil {
		return &wire.ReplyError{Reason: "disk is not configured"}
	}
	var err error
	if d, ok := a.disk.(NewDiskUnlocker); ok {
		err = d.UnlockDisk(ctx, key, isNew)
	} else {
		err = a.disk.Unlock(ctx, key)
	}
	if err != nil {
		return err
	}
	a.mu.Lock()
	a.unlocked = true
	a.mu.Unlock()
	// The root is not built here: nothing on the disk has been checked
	// yet. It is built from the runtime layers that pass the host's
	// check, as they pass and when the host sends its whole list.
	return nil
}

func drainBody(r io.Reader, size int64) {
	if size <= 0 {
		return
	}
	_, _ = io.CopyN(io.Discard, r, size)
}

// installTool takes a pushed tool, unpacks it, and records what it
// unpacked. Whatever was installed under that name before is removed
// first, so the record lists the pushed files and nothing else.
func (a *Agent) installTool(r io.Reader, req adminRequest) (haveReply, error) {
	if a.tools == "" {
		drainBody(r, req.Size)
		return haveReply{}, &wire.ReplyError{Reason: "tools directory is not configured"}
	}
	if !validToolName(req.Name) {
		drainBody(r, req.Size)
		return haveReply{}, &wire.ReplyError{Reason: "invalid tool name"}
	}
	sum, err := hex.DecodeString(req.SHA)
	if err != nil || len(sum) != sha256.Size {
		drainBody(r, req.Size)
		return haveReply{}, &wire.ReplyError{Reason: "invalid checksum"}
	}
	if req.Size > a.maxTool {
		drainBody(r, req.Size)
		return haveReply{}, &wire.ReplyError{Reason: "tool too large"}
	}
	a.toolMu.Lock()
	defer a.toolMu.Unlock()
	if err := os.MkdirAll(a.tools, 0o700); err != nil {
		drainBody(r, req.Size)
		return haveReply{}, fmt.Errorf("tools: %w", err)
	}
	part := filepath.Join(a.tools, req.Name+".part")
	f, err := os.OpenFile(part, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		drainBody(r, req.Size)
		return haveReply{}, fmt.Errorf("tools: %w", err)
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(f, h), io.LimitReader(r, req.Size))
	if copyErr != nil || n != req.Size {
		f.Close()
		os.Remove(part)
		if copyErr == nil {
			return haveReply{}, &wire.ReplyError{Reason: "short tool body"}
		}
		return haveReply{}, fmt.Errorf("tools: %w", copyErr)
	}
	got := h.Sum(nil)
	if subtle.ConstantTimeCompare(got, sum) != 1 {
		f.Close()
		os.Remove(part)
		return haveReply{}, &wire.ReplyError{Reason: "checksum mismatch"}
	}
	if err := f.Chmod(0o755); err != nil {
		f.Close()
		os.Remove(part)
		return haveReply{}, fmt.Errorf("tools: %w", err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(part)
		return haveReply{}, fmt.Errorf("tools: %w", err)
	}
	if err := f.Close(); err != nil {
		os.Remove(part)
		return haveReply{}, fmt.Errorf("tools: %w", err)
	}
	final := filepath.Join(a.tools, req.Name)
	rec := a.toolRecord(req.Name)
	a.forget(rec)
	if err := a.clearTool(req); err != nil {
		os.Remove(part)
		return haveReply{}, fmt.Errorf("tools: %w", err)
	}
	if req.Kind == "" || req.Kind == "binary" {
		if err := os.Rename(part, final); err != nil {
			os.Remove(part)
			return haveReply{}, fmt.Errorf("tools: %w", err)
		}
	} else {
		root := final + ".root"
		if req.Kind == "wheel" {
			if err := stageWheel(part, final, req.File); err != nil {
				os.Remove(part)
				return haveReply{}, fmt.Errorf("tools: %w", err)
			}
			if err := finishWheel(final, final+".wheels", req.Entry, req.Launcher); err != nil {
				return haveReply{}, fmt.Errorf("tools: %w", err)
			}
		} else if err := unpackTool(req.Kind, req.Member, part, final, root, req.Launcher); err != nil {
			os.Remove(part)
			return haveReply{}, fmt.Errorf("tools: %w", err)
		}
		_ = os.Remove(part)
	}
	if d, err := os.Open(a.tools); err == nil {
		_ = d.Sync()
		d.Close()
	}
	if len(req.Env) > 0 {
		if err := a.wrapEnv(final, req); err != nil {
			return haveReply{}, fmt.Errorf("tools: %w", err)
		}
	}
	reply, err := a.record(rec)
	if err != nil {
		return haveReply{}, fmt.Errorf("tools: %w", err)
	}
	a.markTool(req.Name, toolStamp(req))
	return reply, nil
}

// clearTool removes what an earlier install of the tool left, before the
// new one is unpacked. The wheels pushed for this install are kept; any
// other file in the wheels folder is not.
func (a *Agent) clearTool(req adminRequest) error {
	for _, p := range []string{
		filepath.Join(a.tools, req.Name),
		filepath.Join(a.tools, "."+req.Name+".bin"),
		filepath.Join(a.tools, req.Name+".root"),
		filepath.Join(a.tools, req.Name+".site"),
	} {
		if err := os.RemoveAll(p); err != nil {
			return err
		}
	}
	pushed := a.wheels[req.Name]
	delete(a.wheels, req.Name)
	wheels := filepath.Join(a.tools, req.Name+".wheels")
	if req.Kind != "wheel" {
		return os.RemoveAll(wheels)
	}
	ents, err := os.ReadDir(wheels)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	for _, e := range ents {
		if !pushed[e.Name()] {
			if err := os.RemoveAll(filepath.Join(wheels, e.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

// writeHave answers an install or a "have": the result line, then on
// success one JSON line with the manifest digest.
func writeHave(w io.Writer, reply haveReply, err error) {
	if err != nil {
		_ = writeResult(w, err)
		return
	}
	if writeResult(w, nil) == nil {
		_ = json.NewEncoder(w).Encode(reply)
	}
}

// toolStamp is what "have" compares: the pushed digest, plus the env, so
// a manifest that changes only a tool's env installs it again.
func toolStamp(req adminRequest) string {
	s := strings.ToLower(req.SHA)
	if len(req.Env) > 0 {
		h := sha256.Sum256([]byte(strings.Join(req.Env, "\n")))
		s += ":" + hex.EncodeToString(h[:8])
	}
	return s
}

// wrapEnv makes the installed tool start with its manifest env. $DATA
// becomes the plugin's data folder. A launcher script gets the env lines
// added; a plain binary moves to .<name>.bin behind a new launcher.
func (a *Agent) wrapEnv(final string, req adminRequest) error {
	if !validToolName(req.Plugin) || a.dataDir == "" {
		return fmt.Errorf("env for %s needs a plugin and a data folder", req.Name)
	}
	data := filepath.Join(a.dataDir, req.Plugin)
	var lines strings.Builder
	for _, kv := range req.Env {
		key, val, ok := strings.Cut(kv, "=")
		if !ok || key == "" || strings.ContainsAny(kv, "\x00\r\n") {
			return fmt.Errorf("invalid env line")
		}
		lines.WriteString("env " + key + "=" + strings.ReplaceAll(val, "$DATA", data) + "\n")
	}
	body, err := os.ReadFile(final)
	if err != nil {
		return err
	}
	const shebang = "#!/run/cv/cvexec\n"
	if strings.HasPrefix(string(body), shebang) {
		script := shebang + lines.String() + strings.TrimPrefix(string(body), shebang)
		return os.WriteFile(final, []byte(script), 0o755)
	}
	bin := filepath.Join(filepath.Dir(final), "."+filepath.Base(final)+".bin")
	if err := os.Rename(final, bin); err != nil {
		return err
	}
	script := shebang + lines.String() + "exec $HERE/" + filepath.Base(bin) + "\n"
	return os.WriteFile(final, []byte(script), 0o755)
}

// dropTool removes one installed tool from the vault: its entry, any
// unpacked root, wheels or wrapped binary, and its have marker. The tools
// folder is bound live into every shell and daemon root, so it is gone
// from them at once. A tool that is not there is not an error.
func (a *Agent) dropTool(name string) error {
	if a.tools == "" {
		return &wire.ReplyError{Reason: "tools directory is not configured"}
	}
	if !validToolName(name) {
		return &wire.ReplyError{Reason: "invalid tool name"}
	}
	a.toolMu.Lock()
	defer a.toolMu.Unlock()
	for _, p := range []string{
		filepath.Join(a.tools, name),
		filepath.Join(a.tools, "."+name+".bin"),
		filepath.Join(a.haveDir(), name),
	} {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("drop %s: %w", name, err)
		}
	}
	for _, p := range []string{filepath.Join(a.tools, name+".root"), filepath.Join(a.tools, name+".wheels"), filepath.Join(a.tools, name+".site")} {
		if err := os.RemoveAll(p); err != nil {
			return fmt.Errorf("drop %s: %w", name, err)
		}
	}
	a.forget(a.toolRecord(name))
	delete(a.wheels, name)
	return nil
}

// haveDir records, on the vault's encrypted disk, the digest each tool was
// installed from, so the engine can skip pushing it again on unlock.
func (a *Agent) haveDir() string { return filepath.Join(a.tools, ".have") }

func (a *Agent) markTool(name, sum string) {
	if err := os.MkdirAll(a.haveDir(), 0o700); err != nil {
		return
	}
	_ = os.WriteFile(filepath.Join(a.haveDir(), name), []byte(strings.ToLower(sum)), 0o600)
}

// have answers whether a tool (by name and digest) or a runtime layer (by
// name and version) is already installed. A missing one is an error reply.
//
// "Present" means more than a marker: the files are read and compared
// with the manifest written when they were unpacked, and with the manifest
// digest the host sends when it has one. Changed, missing or damaged
// files make the tool or layer missing, so the host installs it again.
func (a *Agent) have(req adminRequest) (haveReply, error) {
	missing := &wire.ReplyError{Reason: "missing"}
	switch req.Kind {
	case "tool":
		if a.tools == "" || req.SHA == "" {
			return haveReply{}, missing
		}
		a.toolMu.Lock()
		defer a.toolMu.Unlock()
		got, err := os.ReadFile(filepath.Join(a.haveDir(), req.Name))
		if err != nil || strings.TrimSpace(string(got)) != toolStamp(req) {
			return haveReply{}, missing
		}
		if _, err := os.Lstat(filepath.Join(a.tools, req.Name)); err != nil {
			return haveReply{}, missing
		}
		reply, err := a.check(a.toolRecord(req.Name), req.Manifest)
		if err != nil {
			return haveReply{}, missing
		}
		return reply, nil
	case "runtime":
		if a.runtimes == "" || !validToolName(req.Name) || !validVersion(req.Version) {
			return haveReply{}, missing
		}
		a.toolMu.Lock()
		defer a.toolMu.Unlock()
		dir := filepath.Join(a.runtimes, req.Name)
		if info, err := os.Lstat(filepath.Join(dir, req.Version, "runtime.json")); err != nil || !info.Mode().IsRegular() {
			return haveReply{}, missing
		}
		// The layer in use is the one "current" names.
		if cur, err := os.Readlink(filepath.Join(dir, "current")); err != nil || cur != req.Version {
			return haveReply{}, missing
		}
		reply, err := a.check(a.runtimeRecord(req.Name, req.Version), req.Manifest)
		if err != nil {
			return haveReply{}, missing
		}
		// Once the host's list has come, the root is built: a layer found
		// after that (a shell's, asked for when the shell opens) joins it.
		if a.listed {
			if err := a.rebuildRoot(); err != nil {
				return haveReply{}, err
			}
		}
		return reply, nil
	}
	return haveReply{}, missing
}

func stageWheel(part, dst, file string) error {
	dir := dst + ".wheels"
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	name := file
	if name == "" {
		name = "pkg.whl"
	}
	return os.Rename(part, filepath.Join(dir, name))
}

func (a *Agent) installWheelFile(r io.Reader, req adminRequest) error {
	if a.tools == "" {
		drainBody(r, req.Size)
		return &wire.ReplyError{Reason: "tools directory is not configured"}
	}
	sum, err := hex.DecodeString(req.SHA)
	if err != nil || len(sum) != sha256.Size {
		drainBody(r, req.Size)
		return &wire.ReplyError{Reason: "invalid checksum"}
	}
	if req.Size > a.maxTool {
		drainBody(r, req.Size)
		return &wire.ReplyError{Reason: "tool too large"}
	}
	dir := filepath.Join(a.tools, req.Name+".wheels")
	a.toolMu.Lock()
	defer a.toolMu.Unlock()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		drainBody(r, req.Size)
		return err
	}
	part := filepath.Join(dir, req.File+".part")
	f, err := os.OpenFile(part, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		drainBody(r, req.Size)
		return err
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(f, h), io.LimitReader(r, req.Size))
	if copyErr != nil || n != req.Size {
		f.Close()
		os.Remove(part)
		if copyErr == nil {
			return &wire.ReplyError{Reason: "short tool body"}
		}
		return copyErr
	}
	if subtle.ConstantTimeCompare(h.Sum(nil), sum) != 1 {
		f.Close()
		os.Remove(part)
		return &wire.ReplyError{Reason: "checksum mismatch"}
	}
	if err := f.Close(); err != nil {
		os.Remove(part)
		return err
	}
	if err := os.Rename(part, filepath.Join(dir, req.File)); err != nil {
		return err
	}
	if a.wheels[req.Name] == nil {
		a.wheels[req.Name] = map[string]bool{}
	}
	a.wheels[req.Name][req.File] = true
	return nil
}

func (a *Agent) installRuntime(r io.Reader, req adminRequest) error {
	if a.runtimes == "" {
		drainBody(r, req.Size)
		return &wire.ReplyError{Reason: "runtimes directory is not configured"}
	}
	sum, err := hex.DecodeString(req.SHA)
	if err != nil || len(sum) != sha256.Size {
		drainBody(r, req.Size)
		return &wire.ReplyError{Reason: "invalid checksum"}
	}
	if req.Size > a.maxTool {
		drainBody(r, req.Size)
		return &wire.ReplyError{Reason: "tool too large"}
	}
	if !validToolName(req.Name) || !validVersion(req.Version) {
		drainBody(r, req.Size)
		return &wire.ReplyError{Reason: "invalid runtime"}
	}
	a.toolMu.Lock()
	defer a.toolMu.Unlock()
	dir := filepath.Join(a.runtimes, req.Name, req.Version)
	// The first package of a layer starts it from nothing: what an earlier
	// install left there is not part of this one.
	rec := a.runtimeRecord(req.Name, req.Version)
	if !a.layers[rec.key] {
		a.forget(rec)
		if err := os.RemoveAll(dir); err != nil {
			drainBody(r, req.Size)
			return err
		}
		a.layers[rec.key] = true
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		drainBody(r, req.Size)
		return err
	}
	part := filepath.Join(dir, req.Package+".part")
	f, err := os.OpenFile(part, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		drainBody(r, req.Size)
		return err
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(f, h), io.LimitReader(r, req.Size))
	if copyErr != nil || n != req.Size {
		f.Close()
		os.Remove(part)
		if copyErr == nil {
			return &wire.ReplyError{Reason: "short tool body"}
		}
		return copyErr
	}
	if subtle.ConstantTimeCompare(h.Sum(nil), sum) != 1 {
		f.Close()
		os.Remove(part)
		return &wire.ReplyError{Reason: "checksum mismatch"}
	}
	if err := f.Close(); err != nil {
		os.Remove(part)
		return err
	}
	return a.installRuntimePkg(part, req)
}

func (a *Agent) installDaemon(r io.Reader, req adminRequest) error {
	if a.daemons == "" {
		drainBody(r, req.Size)
		return &wire.ReplyError{Reason: "daemons directory is not configured"}
	}
	if !validToolName(req.Plugin) || !validToolName(req.Name) {
		drainBody(r, req.Size)
		return &wire.ReplyError{Reason: "invalid daemon name"}
	}
	sum, err := hex.DecodeString(req.SHA)
	if err != nil || len(sum) != sha256.Size {
		drainBody(r, req.Size)
		return &wire.ReplyError{Reason: "invalid checksum"}
	}
	if req.Size > a.maxTool {
		drainBody(r, req.Size)
		return &wire.ReplyError{Reason: "daemon too large"}
	}
	dir := filepath.Join(a.daemons, req.Plugin)
	a.toolMu.Lock()
	defer a.toolMu.Unlock()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		drainBody(r, req.Size)
		return fmt.Errorf("daemons: %w", err)
	}
	part := filepath.Join(dir, req.Name+".part")
	f, err := os.OpenFile(part, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		drainBody(r, req.Size)
		return fmt.Errorf("daemons: %w", err)
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(f, h), io.LimitReader(r, req.Size))
	if copyErr != nil || n != req.Size {
		f.Close()
		os.Remove(part)
		if copyErr == nil {
			return &wire.ReplyError{Reason: "short daemon body"}
		}
		return fmt.Errorf("daemons: %w", copyErr)
	}
	got := h.Sum(nil)
	if subtle.ConstantTimeCompare(got, sum) != 1 {
		f.Close()
		os.Remove(part)
		return &wire.ReplyError{Reason: "checksum mismatch"}
	}
	if err := f.Chmod(0o755); err != nil {
		f.Close()
		os.Remove(part)
		return fmt.Errorf("daemons: %w", err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(part)
		return fmt.Errorf("daemons: %w", err)
	}
	if err := f.Close(); err != nil {
		os.Remove(part)
		return fmt.Errorf("daemons: %w", err)
	}
	final := filepath.Join(dir, req.Name)
	if err := os.Rename(part, final); err != nil {
		os.Remove(part)
		return fmt.Errorf("daemons: %w", err)
	}
	return nil
}

func (a *Agent) startDaemons(ctx context.Context, req adminRequest) error {
	if a.sup == nil {
		return &wire.ReplyError{Reason: "supervisor is not configured"}
	}
	if a.daemons == "" {
		return &wire.ReplyError{Reason: "daemons directory is not configured"}
	}
	specs := make([]supervisor.Daemon, 0, len(req.Daemons))
	for _, d := range req.Daemons {
		path := filepath.Join(a.daemons, d.Plugin, d.Name)
		specs = append(specs, supervisor.Daemon{
			Plugin:      d.Plugin,
			Name:        d.Name,
			Path:        path,
			Channels:    append([]string(nil), d.Channels...),
			Integration: d.Integration,
		})
	}
	if err := a.sup.Add(ctx, specs); err != nil {
		return err
	}
	if err := a.attachProxies(ctx, specs); err != nil {
		seen := map[string]struct{}{}
		for _, spec := range specs {
			if _, ok := seen[spec.Plugin]; ok {
				continue
			}
			seen[spec.Plugin] = struct{}{}
			a.closePluginProxies(spec.Plugin)
			_ = a.sup.StopPlugin(spec.Plugin)
		}
		return err
	}
	return nil
}

func (a *Agent) stopPlugin(req adminRequest) error {
	if a.sup == nil {
		return &wire.ReplyError{Reason: "supervisor is not configured"}
	}
	a.closePluginProxies(req.Plugin)
	// The engine sends "stop" when it replaces a plugin of an open vault. The
	// new version goes on with what the old one stored, so nothing is
	// deleted. A plugin that leaves the vault gets "remove".
	return a.sup.StopPlugin(req.Plugin)
}

// removeReply follows "ok" on a "remove" and a "remove-others".
type removeReply struct {
	// Removed is the plugins something was deleted of.
	Removed []string `json:"removed"`
}

// removePlugins stops a plugin that leaves the vault and deletes its data
// and its sign-in ("remove"), or does so for every plugin the host does not
// list ("remove-others").
func (a *Agent) removePlugins(req adminRequest) (removeReply, error) {
	reply := removeReply{Removed: []string{}}
	if a.sup == nil {
		return reply, &wire.ReplyError{Reason: "supervisor is not configured"}
	}
	if req.Op == "remove-others" {
		gone, err := a.sup.UninstallOthers(req.Keep)
		reply.Removed = append(reply.Removed, gone...)
		return reply, err
	}
	a.closePluginProxies(req.Plugin)
	gone, err := a.sup.Uninstall(req.Plugin)
	if gone {
		reply.Removed = append(reply.Removed, req.Plugin)
	}
	return reply, err
}

func proxyKey(plugin, daemon string) string {
	return plugin + "\x00" + daemon
}

func (a *Agent) attachProxies(ctx context.Context, specs []supervisor.Daemon) error {
	if a.dialHost == nil || a.sup == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	for _, spec := range specs {
		ln, err := a.sup.TakeProxyListener(spec.Plugin, spec.Name)
		if err != nil {
			return err
		}
		pctx, cancel := context.WithCancel(ctx)
		slot := &proxyServe{plugin: spec.Plugin, daemon: spec.Name, ln: ln, cancel: cancel}
		a.proxyMu.Lock()
		a.proxies[proxyKey(spec.Plugin, spec.Name)] = slot
		a.proxyMu.Unlock()
		go func() {
			_ = ServeProxy(pctx, ln, a.dialHost, spec.Plugin, spec.Name)
		}()
	}
	return nil
}

func (a *Agent) closePluginProxies(plugin string) {
	a.proxyMu.Lock()
	var slots []*proxyServe
	for key, slot := range a.proxies {
		if slot.plugin == plugin {
			slots = append(slots, slot)
			delete(a.proxies, key)
		}
	}
	a.proxyMu.Unlock()
	for _, slot := range slots {
		slot.cancel()
		_ = slot.ln.Close()
	}
}

func (a *Agent) closeProxies() {
	a.proxyMu.Lock()
	slots := make([]*proxyServe, 0, len(a.proxies))
	for key, slot := range a.proxies {
		slots = append(slots, slot)
		delete(a.proxies, key)
	}
	a.proxyMu.Unlock()
	for _, slot := range slots {
		slot.cancel()
		_ = slot.ln.Close()
	}
}

func validToolName(s string) bool {
	if len(s) < 1 || len(s) > 63 {
		return false
	}
	if s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
			continue
		}
		return false
	}
	return true
}

func (a *Agent) snapshot() Status {
	st := Status{
		Vault:    a.vault,
		Unlocked: a.isUnlocked(),
		Tools:    a.toolNames(),
		Daemons:  []DaemonStatus{},
	}
	if a.sup == nil {
		return st
	}
	for _, d := range a.sup.Status() {
		item := DaemonStatus{
			Plugin:   d.Plugin,
			Name:     d.Name,
			PID:      d.PID,
			Running:  d.Running,
			Restarts: d.Restarts,
			Since:    d.Since,
			LastExit: d.LastExit,
		}
		if lines, err := a.sup.Logs(d.Plugin, d.Name); err == nil {
			item.Logs = tailLogs(lines, statusLogLines)
		}
		st.Daemons = append(st.Daemons, item)
	}
	return st
}

func tailLogs(lines []supervisor.LogLine, n int) []LogEntry {
	if n <= 0 || len(lines) == 0 {
		return nil
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	out := make([]LogEntry, len(lines))
	for i, l := range lines {
		out[i] = LogEntry{Stream: l.Stream, Text: l.Text}
	}
	return out
}

func (a *Agent) toolNames() []string {
	names := []string{}
	if a.tools == "" {
		return names
	}
	ents, err := os.ReadDir(a.tools)
	if err != nil {
		return names
	}
	for _, e := range ents {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if len(name) > 5 && name[len(name)-5:] == ".part" {
			continue
		}
		if !validToolName(name) {
			continue
		}
		names = append(names, name)
	}
	for i := 1; i < len(names); i++ {
		j := i
		for j > 0 && names[j] < names[j-1] {
			names[j], names[j-1] = names[j-1], names[j]
			j--
		}
	}
	return names
}
