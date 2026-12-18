//go:build darwin

// Package vm runs a vault VM on Apple's Virtualization framework. The VM has
// no network card: its only channels are vsock ports to this process.
//
//	1023  the disk key, sent once at boot
//	1024  commands, output streamed back line by line
//	1028  admin (keys, kubeconfig import, plugin installs streamed from the Mac)
//	1029  git smart-HTTP proxy (the vault adds the git token)
//	3128  egress: the guest's HTTPS proxy traffic, checked against an allowlist
//
// Proven in lab experiments e01–e04.
package vm

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Code-Hex/vz/v3"
	"github.com/dlebee/credential-vault/src/core/runner"
)

// Images are the shared, read-only files every vault boots from. There is
// no base disk image (lab e16): the initramfs holds the agent, and plugins
// bring what they need onto the vault's encrypted disk.
type Images struct {
	Kernel, Initrd string
}

// Egress describes one connection attempt the guest made.
type Egress struct {
	Target   string
	Allowed  bool
	Sent     int64
	Received int64
	Duration time.Duration
	Err      string
}

// Config describes one vault VM.
type Config struct {
	Images    Images
	DataDisk  string   // the vault's encrypted data disk (created if missing)
	Allow     []string // host:port the guest may reach
	CPUs      uint
	MemoryMB  uint64
	OnEgress  func(Egress)
	OnCommand func(string) // each command run in a vault shell
	Console   io.Writer    // guest console, for debugging; may be nil
}

// VM is a running vault.
type VM struct {
	vm        *vz.VirtualMachine
	sock      *vz.VirtioSocketDevice
	ln        *vz.VirtioSocketListener
	cmdLn     *vz.VirtioSocketListener
	slotsOnce sync.Once
	slots     chan struct{}
	allowMu   sync.RWMutex
	allow     map[string]bool
	open      tunnels
	cfg       Config
	once      sync.Once
}

const dataDiskSize = 4 << 30 // sparse; only used blocks take space

// Start boots the vault and hands it diskKey (32 bytes). It returns once the
// guest has its key.
func Start(cfg Config, diskKey []byte) (*VM, error) {
	if len(diskKey) != 32 {
		return nil, errors.New("vm: disk key must be 32 bytes")
	}
	for _, p := range []string{cfg.Images.Kernel, cfg.Images.Initrd} {
		if _, err := os.Stat(p); err != nil {
			return nil, fmt.Errorf("vault image missing: %s", p)
		}
	}
	fresh := false
	if _, err := os.Stat(cfg.DataDisk); errors.Is(err, os.ErrNotExist) {
		fresh = true
		f, err := os.OpenFile(cfg.DataDisk, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, err
		}
		err = f.Truncate(dataDiskSize)
		f.Close()
		if err != nil {
			return nil, err
		}
	}
	if cfg.CPUs == 0 {
		cfg.CPUs = 2
	}
	if cfg.MemoryMB == 0 {
		cfg.MemoryMB = 1024
	}
	boot, err := vz.NewLinuxBootLoader(cfg.Images.Kernel, vz.WithInitrd(cfg.Images.Initrd), vz.WithCommandLine("console=hvc0 quiet"))
	if err != nil {
		return nil, err
	}
	c, err := vz.NewVirtualMachineConfiguration(boot, cfg.CPUs, cfg.MemoryMB*1024*1024)
	if err != nil {
		return nil, err
	}
	devnull, _ := os.Open(os.DevNull)
	out := devnull
	if cfg.Console != nil {
		r, w, _ := os.Pipe()
		out = w
		go io.Copy(cfg.Console, r)
	}
	att, err := vz.NewFileHandleSerialPortAttachment(devnull, out)
	if err != nil {
		return nil, err
	}
	con, _ := vz.NewVirtioConsoleDeviceSerialPortConfiguration(att)
	c.SetSerialPortsVirtualMachineConfiguration([]*vz.VirtioConsoleDeviceSerialPortConfiguration{con})
	dataAtt, err := vz.NewDiskImageStorageDeviceAttachment(cfg.DataDisk, false)
	if err != nil {
		return nil, err
	}
	b1, _ := vz.NewVirtioBlockDeviceConfiguration(dataAtt) // the guest's /dev/vda
	c.SetStorageDevicesVirtualMachineConfiguration([]vz.StorageDeviceConfiguration{b1})
	vs, _ := vz.NewVirtioSocketDeviceConfiguration()
	c.SetSocketDevicesVirtualMachineConfiguration([]vz.SocketDeviceConfiguration{vs})
	ent, _ := vz.NewVirtioEntropyDeviceConfiguration()
	c.SetEntropyDevicesVirtualMachineConfiguration([]*vz.VirtioEntropyDeviceConfiguration{ent})
	if ok, err := c.Validate(); !ok || err != nil {
		return nil, fmt.Errorf("vm config: %v", err)
	}
	machine, err := vz.NewVirtualMachine(c)
	if err != nil {
		return nil, err
	}
	if err := machine.Start(); err != nil {
		return nil, err
	}
	v := &VM{vm: machine, sock: machine.SocketDevices()[0], cfg: cfg, allow: map[string]bool{}}
	for _, a := range cfg.Allow {
		v.allow[a] = true
	}
	ln, err := v.sock.Listen(3128)
	if err != nil {
		v.Stop()
		return nil, err
	}
	v.ln = ln
	go v.serveEgress()
	if cl, err := v.sock.Listen(1026); err == nil {
		v.cmdLn = cl
		go v.serveCommandLog()
	}
	if err := v.sendKey(diskKey, fresh); err != nil {
		v.Stop()
		return nil, err
	}
	return v, nil
}

func (v *VM) sendKey(key []byte, fresh bool) error {
	deadline := time.Now().Add(30 * time.Second)
	for {
		if v.stopped() {
			return errStopped
		}
		c, err := v.connect(1023, 2*time.Second)
		if err == nil {
			defer c.Close()
			c.SetDeadline(time.Now().Add(10 * time.Second))
			msg, _ := json.Marshal(map[string]any{"key": hex.EncodeToString(key), "unix": time.Now().Unix(), "fresh": fresh})
			if _, err := c.Write(append(msg, '\n')); err != nil {
				return err
			}
			for i := range msg {
				msg[i] = 0
			}
			line, err := bufio.NewReader(c).ReadString('\n')
			if err != nil || strings.TrimSpace(line) != "ok" {
				return errors.New("vault did not accept its key")
			}
			return v.waitReady(time.Until(deadline))
		}
		if time.Now().After(deadline) {
			return errors.New("vault did not start in time")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (v *VM) stopped() bool {
	s := v.vm.State()
	return s == vz.VirtualMachineStateStopped || s == vz.VirtualMachineStateError
}

// connect dials a guest port, giving up if the VM stops or d passes.
func (v *VM) connect(port uint32, d time.Duration) (*vz.VirtioSocketConnection, error) {
	type res struct {
		c   *vz.VirtioSocketConnection
		err error
	}
	ch := make(chan res, 1)
	go func() { c, err := v.sock.Connect(port); ch <- res{c, err} }()
	t := time.NewTimer(d)
	defer t.Stop()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case r := <-ch:
			return r.c, r.err
		case <-tick.C:
			if v.stopped() {
				go func() {
					if r := <-ch; r.c != nil {
						r.c.Close()
					}
				}()
				return nil, errStopped
			}
		case <-t.C:
			go func() {
				if r := <-ch; r.c != nil {
					r.c.Close()
				}
			}()
			return nil, errors.New("vault did not answer in time")
		}
	}
}

var errStopped = errors.New("the vault stopped: it could not open its encrypted disk")

func (v *VM) waitReady(d time.Duration) error {
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		if v.stopped() {
			return errStopped
		}
		if c, err := v.connect(1024, 2*time.Second); err == nil {
			c.Close()
			return nil
		} else if errors.Is(err, errStopped) {
			return err
		}
		time.Sleep(50 * time.Millisecond)
	}
	return errors.New("vault did not finish starting")
}

// Run runs argv inside the vault, calling onLine for each output line.
func (v *VM) Run(argv []string, timeout time.Duration, onLine func(string)) (int, error) {
	c, err := v.connect(1024, 10*time.Second)
	if err != nil {
		return -1, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout + 15*time.Second))
	if err := json.NewEncoder(c).Encode(map[string]any{"argv": argv, "timeoutSeconds": int(timeout.Seconds())}); err != nil {
		return -1, err
	}
	dec := json.NewDecoder(c)
	for {
		var m struct {
			Line *string `json:"line"`
			Exit *int    `json:"exit"`
		}
		if err := dec.Decode(&m); err != nil {
			return -1, fmt.Errorf("vault stopped answering: %w", err)
		}
		if m.Line != nil && onLine != nil {
			onLine(*m.Line)
		}
		if m.Exit != nil {
			return *m.Exit, nil
		}
	}
}

// Stop locks the vault: it asks the guest to flush its disk (a VM stop is a
// hard power-off, and a token written just before would be lost; lab e12),
// then powers the VM off. The key lives only in guest memory, so stopping
// the VM is what locks it.
func (v *VM) Stop() {
	v.once.Do(func() {
		if !v.stopped() {
			v.Run([]string{"sync"}, 3*time.Second, nil)
		}
		if v.ln != nil {
			v.ln.Close()
		}
		if v.cmdLn != nil {
			v.cmdLn.Close()
		}
		if v.vm.CanStop() {
			v.vm.Stop()
		}
	})
}

// SetAllow replaces the allowlist. New connections use it at once, and
// open tunnels to targets it no longer allows are closed (lab e14, Q5).
func (v *VM) SetAllow(hosts []string) {
	m := map[string]bool{}
	for _, h := range hosts {
		m[h] = true
	}
	v.allowMu.Lock()
	v.allow = m
	v.allowMu.Unlock()
	for _, t := range v.open.cutUnless(v.allowed) {
		v.report(Egress{Target: t, Allowed: true, Err: "closed: its rule was removed"})
	}
}

// allowed matches exact host:port entries and "*.suffix:port" wildcards.

func (v *VM) allowed(target string) bool {
	v.allowMu.RLock()
	defer v.allowMu.RUnlock()
	for a := range v.allow {
		if MatchRule(a, target) {
			return true
		}
	}
	return false
}

// MatchRule is runner.Match (kept here for the vm tests).
func MatchRule(rule, target string) bool { return runner.Match(rule, target) }

// SSHAgent opens the vault's ssh-agent (vsock 1027): list and sign only.
func (v *VM) SSHAgent() (net.Conn, error) { return v.connect(1027, 10*time.Second) }

// Admin sends one request to the vault's admin service (vsock 1028), such
// as "keygen <name>", "pubkeys" or "kube-import\n<base64>", and returns the answer.
func (v *VM) Admin(op string) (string, error) {
	c, err := v.connect(1028, 10*time.Second)
	if err != nil {
		return "", err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := c.Write([]byte(op + "\n")); err != nil {
		return "", err
	}
	b, err := io.ReadAll(io.LimitReader(c, 256*1024))
	return string(b), err
}

// AdminStream sends op, then body, to the admin service, and returns the
// answer. The guest reads a body of the length its header announces.
func (v *VM) AdminStream(op string, body io.Reader, timeout time.Duration) (string, error) {
	c, err := v.connect(1028, 10*time.Second)
	if err != nil {
		return "", err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))
	if _, err := c.Write([]byte(op + "\n")); err != nil {
		return "", err
	}
	if _, err := io.Copy(c, body); err != nil {
		return "", fmt.Errorf("sending to the vault: %w", err)
	}
	b, err := io.ReadAll(io.LimitReader(c, 256*1024))
	return string(b), err
}

// GitHTTP opens the vault's git smart-HTTP proxy (vsock 1029).
func (v *VM) GitHTTP() (net.Conn, error) { return v.connect(1029, 10*time.Second) }

// Exec opens the vault's exec service (vsock 1030).
func (v *VM) Exec() (net.Conn, error) { return v.connect(1030, 10*time.Second) }

// Kube opens the vault's Kubernetes proxy (vsock 8443).
func (v *VM) Kube() (net.Conn, error) { return v.connect(8443, 10*time.Second) }

// Acquire reserves one of the vault's host-initiated connection slots
// (Kubernetes and shell); call the returned func when done.
func (v *VM) Acquire() (func(), bool) {
	v.slotsOnce.Do(func() { v.slots = make(chan struct{}, maxConns) })
	select {
	case v.slots <- struct{}{}:
		return func() { <-v.slots }, true
	default:
		return nil, false
	}
}

// Shell opens the vault's interactive shell service (vsock 1025).
func (v *VM) Shell() (io.ReadWriteCloser, error) {
	return v.connect(1025, 10*time.Second)
}

func (v *VM) serveCommandLog() {
	for {
		c, err := v.cmdLn.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			c.SetReadDeadline(time.Now().Add(5 * time.Second))
			b, _ := io.ReadAll(io.LimitReader(c, 64*1024))
			for _, l := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
				if l != "" && v.cfg.OnCommand != nil {
					v.cfg.OnCommand(l)
				}
			}
		}()
	}
}

// --- egress proxy -------------------------------------------------------------

// maxConns caps concurrent connections per vault. Apple's VM process uses a
// file handle per vsock connection and the VM dies near 256 (lab e12), so
// without a cap any local process could knock a vault over.
const maxConns = 64

func (v *VM) serveEgress() {
	sem := make(chan struct{}, maxConns)
	for {
		c, err := v.ln.Accept()
		if err != nil {
			return
		}
		select {
		case sem <- struct{}{}:
			go func() { defer func() { <-sem }(); v.egress(c) }()
		default:
			v.report(Egress{Target: "(over limit)", Err: "too many connections at once"})
			c.Close()
		}
	}
}

func (v *VM) report(e Egress) {
	if v.cfg.OnEgress != nil {
		v.cfg.OnEgress(e)
	}
}

func (v *VM) egress(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	c.SetReadDeadline(time.Now().Add(15 * time.Second))
	line, err := br.ReadString('\n')
	if err != nil {
		return
	}
	for {
		h, err := br.ReadString('\n')
		if err != nil || h == "\r\n" || h == "\n" {
			break
		}
	}
	c.SetReadDeadline(time.Time{})
	f := strings.Fields(line)
	if len(f) < 2 || f[0] != "CONNECT" {
		v.report(Egress{Target: "(plain HTTP)", Err: "only HTTPS through CONNECT is allowed"})
		c.Write([]byte("HTTP/1.1 403 Forbidden\r\n\r\n"))
		return
	}
	target := strings.ToLower(f[1])
	if !v.allowed(target) {
		v.report(Egress{Target: target, Err: "not on this vault's allowlist"})
		c.Write([]byte("HTTP/1.1 403 Forbidden\r\n\r\n"))
		return
	}
	up, err := net.DialTimeout("tcp", target, 10*time.Second)
	if err != nil {
		v.report(Egress{Target: target, Allowed: true, Err: err.Error()})
		c.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		return
	}
	defer up.Close()
	tun := v.open.add(target, c, up)
	// A rule removed between the check and here: cut it now.
	if !v.allowed(target) {
		v.open.cutUnless(v.allowed)
	}
	c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	t0 := time.Now()
	var sent, recv int64
	done := make(chan struct{})
	go func() {
		n, _ := io.Copy(up, br)
		atomic.AddInt64(&sent, n)
		up.(*net.TCPConn).CloseWrite()
		close(done)
	}()
	n, _ := io.Copy(c, up)
	atomic.AddInt64(&recv, n)
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
	}
	<-done
	g := Egress{Target: target, Allowed: true, Sent: sent, Received: recv, Duration: time.Since(t0)}
	if v.open.remove(tun) {
		g.Err = "closed: its rule was removed"
	}
	v.report(g)
}
