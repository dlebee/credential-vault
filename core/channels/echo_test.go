//go:build fakes

package channels_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/channels"
	fakevm "github.com/dlebee/credential-vault/core/fakes/vm"
	portvm "github.com/dlebee/credential-vault/core/ports/vm"
	"github.com/dlebee/credential-vault/core/sockend"
	"github.com/dlebee/credential-vault/spec/manifest"
	"github.com/dlebee/credential-vault/spec/protocol"
	"github.com/dlebee/credential-vault/spec/wire"
)

const payload = "sekret"

func TestPipe(t *testing.T) {
	tests := []struct {
		name    string
		kind    string
		tls     bool
		client  string
		locked  bool
		refuse  bool
		daemon  string
		channel string
	}{
		{name: "tcp", kind: manifest.ChannelTCP, daemon: "proxy", channel: "git"},
		{name: "tls", kind: manifest.ChannelTCP, tls: true, client: "good", daemon: "hellod", channel: "api"},
		{name: "tls wrong", kind: manifest.ChannelTCP, tls: true, client: "wrong", daemon: "hellod", channel: "api"},
		{name: "tls none", kind: manifest.ChannelTCP, tls: true, client: "none", daemon: "hellod", channel: "api"},
		{name: "unix", kind: manifest.ChannelUnix, daemon: "term", channel: "sh"},
		{name: "tcp locked", kind: manifest.ChannelTCP, locked: true, daemon: "proxy", channel: "git"},
		{name: "tls locked", kind: manifest.ChannelTCP, tls: true, client: "good", locked: true, daemon: "hellod", channel: "api"},
		{name: "unix locked", kind: manifest.ChannelUnix, locked: true, daemon: "term", channel: "sh"},
		{name: "refused", kind: manifest.ChannelTCP, refuse: true, daemon: "proxy", channel: "git"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sup := &supervisor{}
			if tt.refuse {
				sup.refuse = &wire.ReplyError{Reason: "no such channel"}
			}
			env := newEnv(t, sup)
			if tt.locked {
				if err := env.svc.SetLocked("v", true); err != nil {
					t.Fatal(err)
				}
			}
			got := env.start(oneDaemon(tt.daemon, tt.channel, tt.kind, tt.tls))
			ch := got[tt.channel]
			if ch.Address == "" {
				t.Fatalf("missing channel %s in %#v", tt.channel, got)
			}
			assertShape(t, ch, tt.kind, tt.tls)
			assertStartParams(t, got)

			switch {
			case tt.locked:
				expectClosed(t, ch)
				ev := env.wait(channels.KindRefuse)
				if ev.Fields[channels.FieldReason] != channels.ReasonLocked {
					t.Fatalf("reason %q", ev.Fields[channels.FieldReason])
				}
				if ev.Fields[channels.FieldToVault] != "0" || ev.Fields[channels.FieldFromVault] != "0" {
					t.Fatalf("counts %+v", ev.Fields)
				}
				if n := len(sup.snapshot().opens); n != 0 {
					t.Fatalf("supervisor saw %d opens", n)
				}
			case tt.client == "wrong" || tt.client == "none":
				// TLS 1.3 sends the server Finished before it reads the client
				// certificate, so Dial can return before the server rejects it.
				// The rejection still closes the pipe before any splice.
				c, dialErr := tlsConn(ch, tt.client)
				if dialErr == nil {
					defer c.Close()
					_ = c.SetDeadline(time.Now().Add(2 * time.Second))
					_, werr := c.Write([]byte(payload))
					n, rerr := c.Read(make([]byte, len(payload)))
					if werr == nil && rerr == nil && n > 0 {
						t.Fatal("bytes crossed without an accepted client certificate")
					}
				}
				ev := env.wait(channels.KindRefuse)
				if ev.Fields[channels.FieldReason] != channels.ReasonTLS {
					t.Fatalf("reason %q", ev.Fields[channels.FieldReason])
				}
				if n := len(sup.snapshot().opens); n != 0 {
					t.Fatalf("supervisor saw %d opens", n)
				}
			case tt.refuse:
				c := dialRaw(t, ch)
				defer c.Close()
				c.SetDeadline(time.Now().Add(2 * time.Second))
				buf := make([]byte, len(payload))
				if _, err := c.Write([]byte(payload)); err != nil {
					t.Fatal(err)
				}
				n, err := c.Read(buf)
				if n != 0 || err == nil {
					t.Fatalf("refused read n=%d err=%v", n, err)
				}
				ev := env.wait(channels.KindRefuse)
				if ev.Fields[channels.FieldReason] != channels.ReasonRefused {
					t.Fatalf("reason %q", ev.Fields[channels.FieldReason])
				}
				snap := sup.snapshot()
				if len(snap.opens) != 1 || snap.opens[0].Channel != tt.channel {
					t.Fatalf("opens %+v", snap.opens)
				}
				if len(snap.payload) != 0 {
					t.Fatalf("spliced %q after refusal", snap.payload)
				}
			default:
				c := dialAuto(t, ch)
				defer c.Close()
				roundTrip(t, c, payload)
				snap := sup.snapshot()
				if len(snap.opens) != 1 {
					t.Fatalf("opens %+v", snap.opens)
				}
				gotOpen := snap.opens[0]
				if gotOpen.Plugin != "p" || gotOpen.Daemon != tt.daemon || gotOpen.Channel != tt.channel || !gotOpen.IsChannel() {
					t.Fatalf("open %+v", gotOpen)
				}
				if string(snap.payload) != payload {
					t.Fatalf("payload %q", snap.payload)
				}
				if err := env.svc.Stop("v", "p"); err != nil {
					t.Fatal(err)
				}
				closes := env.entries(channels.KindClose)
				opens := env.entries(channels.KindOpen)
				if len(closes) != 1 || len(opens) != 1 {
					t.Fatalf("open %d close %d", len(opens), len(closes))
				}
				if opens[0].Fields[channels.FieldToVault] != "0" || opens[0].Fields[channels.FieldFromVault] != "0" {
					t.Fatalf("open counts %+v", opens[0].Fields)
				}
				if opens[0].Fields[channels.FieldDaemon] != tt.daemon || opens[0].Fields[channels.FieldChannel] != tt.channel {
					t.Fatalf("open fields %+v", opens[0].Fields)
				}
				if opens[0].Vault != "v" || opens[0].Plugin != "p" {
					t.Fatalf("open entry %+v", opens[0])
				}
				wantN := "6"
				if closes[0].Fields[channels.FieldToVault] != wantN || closes[0].Fields[channels.FieldFromVault] != wantN {
					t.Fatalf("close counts %+v", closes[0].Fields)
				}
				if _, ok := closes[0].Fields[channels.FieldReason]; ok {
					t.Fatalf("clean close has reason %+v", closes[0].Fields)
				}
				assertNoPayload(t, filepath.Join(env.root, "audit"), payload)
			}
		})
	}
}

func TestLockCutsPipe(t *testing.T) {
	sup := &supervisor{}
	env := newEnv(t, sup)
	got := env.start(oneDaemon("proxy", "git", manifest.ChannelTCP, false))
	c := dialRaw(t, got["git"])
	defer c.Close()
	roundTrip(t, c, payload)

	if err := env.svc.SetLocked("v", true); err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(2 * time.Second))
	n, err := c.Read(make([]byte, 1))
	if n != 0 || err == nil {
		t.Fatalf("read after lock n=%d err=%v", n, err)
	}
	ev := env.wait(channels.KindClose)
	if ev.Fields[channels.FieldToVault] != "6" || ev.Fields[channels.FieldFromVault] != "6" {
		t.Fatalf("counts %+v", ev.Fields)
	}

	blocked := dialRaw(t, got["git"])
	defer blocked.Close()
	blocked.SetDeadline(time.Now().Add(2 * time.Second))
	n, err = blocked.Read(make([]byte, 1))
	if n != 0 || err == nil {
		t.Fatalf("locked dial n=%d err=%v", n, err)
	}
	refused := env.wait(channels.KindRefuse)
	if refused.Fields[channels.FieldReason] != channels.ReasonLocked {
		t.Fatalf("reason %q", refused.Fields[channels.FieldReason])
	}
	if n := len(sup.snapshot().opens); n != 1 {
		t.Fatalf("opens after lock = %d", n)
	}

	if err := env.svc.SetLocked("v", false); err != nil {
		t.Fatal(err)
	}
	again := dialRaw(t, got["git"])
	defer again.Close()
	roundTrip(t, again, payload)
	if n := len(sup.snapshot().opens); n != 2 {
		t.Fatalf("opens after unlock = %d", n)
	}
}

func TestCrashCloses(t *testing.T) {
	env := newEnv(t, &supervisor{})
	got := env.start(oneDaemon("proxy", "git", manifest.ChannelTCP, false))
	c := dialRaw(t, got["git"])
	defer c.Close()
	roundTrip(t, c, payload)

	errc := make(chan error, 1)
	go func() {
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		_, err := c.Read(make([]byte, 1))
		errc <- err
	}()
	if err := env.mach.Crash(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-errc:
		if err == nil {
			t.Fatal("read succeeded after crash")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("connection stayed open after crash")
	}
	ev := env.wait(channels.KindClose)
	if ev.Fields[channels.FieldToVault] != "6" || ev.Fields[channels.FieldFromVault] != "6" {
		t.Fatalf("counts %+v", ev.Fields)
	}
	if ev.Fields[channels.FieldReason] != channels.ReasonReset {
		t.Fatalf("reason %q fields %+v", ev.Fields[channels.FieldReason], ev.Fields)
	}
}

func TestClientEOF(t *testing.T) {
	const body = "hello"
	tests := []struct {
		name    string
		kind    string
		tls     bool
		daemon  string
		channel string
	}{
		{name: "tcp", kind: manifest.ChannelTCP, daemon: "proxy", channel: "git"},
		{name: "tls", kind: manifest.ChannelTCP, tls: true, daemon: "hellod", channel: "api"},
		{name: "unix", kind: manifest.ChannelUnix, daemon: "term", channel: "sh"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sup := &supervisor{}
			env := newEnv(t, sup)
			got := env.start(oneDaemon(tt.daemon, tt.channel, tt.kind, tt.tls))
			// The client closes itself. Stop, lock, and crash are not what ends the pipe.
			c := dialAuto(t, got[tt.channel])
			roundTrip(t, c, body)
			if err := c.Close(); err != nil {
				t.Fatal(err)
			}
			open := env.wait(channels.KindOpen)
			if open.Fields[channels.FieldToVault] != "0" || open.Fields[channels.FieldFromVault] != "0" {
				t.Fatalf("open counts %+v", open.Fields)
			}
			ev := env.wait(channels.KindClose)
			want := strconv.Itoa(len(body))
			if ev.Fields[channels.FieldToVault] != want || ev.Fields[channels.FieldFromVault] != want {
				t.Fatalf("close counts %+v", ev.Fields)
			}
			if _, ok := ev.Fields[channels.FieldReason]; ok {
				t.Fatalf("clean close has reason %+v", ev.Fields)
			}
			if ev.Fields[channels.FieldDaemon] != tt.daemon || ev.Fields[channels.FieldChannel] != tt.channel {
				t.Fatalf("close fields %+v", ev.Fields)
			}
			if ev.Vault != "v" || ev.Plugin != "p" {
				t.Fatalf("close entry %+v", ev)
			}
			sup.waitClosed(t)
			if err := env.svc.Stop("v", "p"); err != nil {
				t.Fatal(err)
			}
			if rows := env.entries(channels.KindClose); len(rows) != 1 {
				t.Fatalf("close audits %d", len(rows))
			}
		})
	}
}

func TestStablePorts(t *testing.T) {
	sup := &supervisor{}
	env := newEnv(t, sup)
	mfest := fullManifest()
	first := env.start(mfest)
	assertStartParams(t, first)
	if portOf(t, first["api"].Address) == portOf(t, first["git"].Address) {
		t.Fatalf("api and git share %s", first["git"].Address)
	}
	if !strings.HasPrefix(first["api"].Address, "https://127.0.0.1:") {
		t.Fatalf("api address %s", first["api"].Address)
	}
	if !strings.HasPrefix(first["git"].Address, "127.0.0.1:") {
		t.Fatalf("git address %s", first["git"].Address)
	}
	for _, name := range []string{"api", "git", "sh"} {
		c := dialAuto(t, first[name])
		roundTrip(t, c, payload)
		c.Close()
	}
	same := env.start(mfest)
	for name, ch := range first {
		if same[name].Address != ch.Address || same[name].Cert != ch.Cert {
			t.Fatalf("running start changed %s: %+v -> %+v", name, ch, same[name])
		}
	}
	certBefore, err := os.ReadFile(first["api"].Cert)
	if err != nil {
		t.Fatal(err)
	}
	keyBefore, err := os.ReadFile(first["api"].Key)
	if err != nil {
		t.Fatal(err)
	}
	portPath := filepath.Join(env.root, "channels", "v", "p", "git", "port")
	portBody, err := os.ReadFile(portPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(portBody)) != portOf(t, first["git"].Address) {
		t.Fatalf("port file %q, address %s", portBody, first["git"].Address)
	}

	if err := env.svc.Stop("v", "p"); err != nil {
		t.Fatal(err)
	}
	restarted := env.start(mfest)
	for name, ch := range first {
		if restarted[name].Address != ch.Address {
			t.Fatalf("restart moved %s from %s to %s", name, ch.Address, restarted[name].Address)
		}
	}
	if err := env.svc.Stop("v", "p"); err != nil {
		t.Fatal(err)
	}
	hog, err := net.Listen("tcp", first["git"].Address)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.svc.Start("v", mfest); err == nil {
		hog.Close()
		t.Fatal("start bound a port that was taken")
	}
	if err := hog.Close(); err != nil {
		t.Fatal(err)
	}
	afterHog := env.start(mfest)
	if afterHog["git"].Address != first["git"].Address || afterHog["api"].Address != first["api"].Address {
		t.Fatalf("ports moved after the conflict: %+v", afterHog)
	}
	if err := env.svc.Close(); err != nil {
		t.Fatal(err)
	}

	svc2, err := channels.Open(env.root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc2.Close() })
	if err := svc2.SetAuditor("v", env.rec); err != nil {
		t.Fatal(err)
	}
	if err := svc2.SetMachine("v", env.mach); err != nil {
		t.Fatal(err)
	}
	fresh, err := svc2.Start("v", mfest)
	if err != nil {
		t.Fatal(err)
	}
	for name, ch := range first {
		if fresh[name].Address != ch.Address || fresh[name].CA != ch.CA || fresh[name].Cert != ch.Cert || fresh[name].Key != ch.Key {
			t.Fatalf("new service changed %s: %+v -> %+v", name, ch, fresh[name])
		}
	}
	certAfter, err := os.ReadFile(fresh["api"].Cert)
	if err != nil {
		t.Fatal(err)
	}
	keyAfter, err := os.ReadFile(fresh["api"].Key)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(certBefore, certAfter) || !bytes.Equal(keyBefore, keyAfter) {
		t.Fatal("client certificate changed across process restart")
	}
	c := dialAuto(t, fresh["api"])
	defer c.Close()
	roundTrip(t, c, payload)
	snap := sup.snapshot()
	if len(snap.opens) < 4 {
		t.Fatalf("opens %+v", snap.opens)
	}
	last := snap.opens[len(snap.opens)-1]
	if last.Plugin != "p" || last.Daemon != "hellod" || last.Channel != "api" {
		t.Fatalf("last open %+v", last)
	}
}

type env struct {
	t    *testing.T
	root string
	svc  *channels.Service
	log  *audit.Log
	rec  *recorder
	sup  *supervisor
	mach *fakevm.Machine
}

func newEnv(t *testing.T, sup *supervisor) *env {
	t.Helper()
	if sup == nil {
		sup = &supervisor{}
	}
	root := t.TempDir()
	svc, err := channels.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	log, err := audit.Open(filepath.Join(root, "audit"))
	if err != nil {
		t.Fatal(err)
	}
	rec := &recorder{next: log, ch: make(chan audit.Entry, 32)}
	if err := svc.SetAuditor("v", rec); err != nil {
		t.Fatal(err)
	}
	mach := boot(t, sup)
	if err := svc.SetMachine("v", mach); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc.Close() })
	return &env{t: t, root: root, svc: svc, log: log, rec: rec, sup: sup, mach: mach}
}

func (e *env) start(m *manifest.Manifest) map[string]protocol.Channel {
	e.t.Helper()
	got, err := e.svc.Start("v", m)
	if err != nil {
		e.t.Fatal(err)
	}
	return got
}

func (e *env) wait(kind string) audit.Entry {
	e.t.Helper()
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	for {
		select {
		case ev := <-e.rec.ch:
			if ev.Kind == kind {
				return ev
			}
		case <-timer.C:
			e.t.Fatalf("no audit %s", kind)
			return audit.Entry{}
		}
	}
}

func (e *env) entries(kind string) []audit.Entry {
	e.t.Helper()
	rows, err := e.log.Query(audit.Filter{Plugin: "p", Kind: kind}, 0)
	if err != nil {
		e.t.Fatal(err)
	}
	return rows
}

func boot(t *testing.T, sup *supervisor) *fakevm.Machine {
	t.Helper()
	h := fakevm.New()
	if err := h.SetGrace(0); err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	errc := make(chan error, 1)
	if err := h.SetGuest(func(g fakevm.GuestEnv) {
		ln, err := g.ListenVsock(channels.SupervisorPort)
		if err != nil {
			select {
			case errc <- err:
			default:
			}
			return
		}
		close(ready)
		go func() {
			<-g.Stopping()
			_ = ln.Close()
		}()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go sup.serve(c)
		}
	}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	got, err := h.Create(ctx, portvm.Spec{
		Vault:    "v",
		MemoryMB: 64,
		CPUs:     1,
		DiskPath: "disk.img",
		DiskKey:  bytes.Repeat([]byte{7}, 32),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Start(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-errc:
		t.Fatal(err)
	case <-ready:
	case <-time.After(2 * time.Second):
		t.Fatal("supervisor did not listen")
	}
	m := got.(*fakevm.Machine)
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = m.Stop(stopCtx)
	})
	return m
}

type recorder struct {
	next channels.Auditor
	ch   chan audit.Entry
}

func (r *recorder) Append(e audit.Entry) (audit.Entry, error) {
	got, err := r.next.Append(e)
	if err != nil {
		return got, err
	}
	select {
	case r.ch <- got:
	default:
	}
	return got, nil
}

type supervisorSession struct {
	c    net.Conn
	done chan struct{}
}

type supervisor struct {
	mu       sync.Mutex
	opens    []wire.Open
	payload  []byte
	refuse   error
	live     int
	sessions []supervisorSession
}

type shot struct {
	opens   []wire.Open
	payload []byte
}

func (s *supervisor) snapshot() shot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return shot{
		opens:   append([]wire.Open(nil), s.opens...),
		payload: append([]byte(nil), s.payload...),
	}
}

func (s *supervisor) waitClosed(t *testing.T) {
	t.Helper()
	s.mu.Lock()
	if len(s.sessions) == 0 {
		s.mu.Unlock()
		t.Fatal("supervisor accepted nothing")
	}
	sess := s.sessions[len(s.sessions)-1]
	s.mu.Unlock()
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	select {
	case <-sess.done:
	case <-timer.C:
		t.Fatal("supervisor connection stayed open")
	}
	s.mu.Lock()
	live := s.live
	s.mu.Unlock()
	if live != 0 {
		t.Fatalf("supervisor still has %d connections", live)
	}
	_ = sess.c.SetDeadline(time.Now().Add(100 * time.Millisecond))
	n, err := sess.c.Read(make([]byte, 1))
	if n != 0 || err == nil {
		t.Fatalf("supervisor read after close n=%d err=%v", n, err)
	}
}

func (s *supervisor) serve(c net.Conn) {
	done := make(chan struct{})
	s.mu.Lock()
	s.live++
	s.sessions = append(s.sessions, supervisorSession{c: c, done: done})
	s.mu.Unlock()
	defer func() {
		_ = c.Close()
		s.mu.Lock()
		s.live--
		s.mu.Unlock()
		close(done)
	}()
	opened, err := wire.ReadOpen(c)
	if err != nil {
		return
	}
	s.mu.Lock()
	s.opens = append(s.opens, opened)
	refuse := s.refuse
	s.mu.Unlock()
	if refuse != nil {
		_ = wire.WriteReply(c, refuse)
		return
	}
	if err := wire.WriteReply(c, nil); err != nil {
		return
	}
	buf := make([]byte, 32<<10)
	for {
		n, err := c.Read(buf)
		if n > 0 {
			s.mu.Lock()
			s.payload = append(s.payload, buf[:n]...)
			s.mu.Unlock()
			if _, werr := c.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func oneDaemon(daemon, channel, kind string, tls bool) *manifest.Manifest {
	return &manifest.Manifest{
		ID: "p",
		Daemons: map[string]manifest.Daemon{
			daemon: {Channels: map[string]manifest.Channel{
				channel: {Type: kind, TLS: tls},
			}},
		},
	}
}

func fullManifest() *manifest.Manifest {
	return &manifest.Manifest{
		ID: "p",
		Daemons: map[string]manifest.Daemon{
			"hellod": {Channels: map[string]manifest.Channel{
				"api": {Type: manifest.ChannelTCP, TLS: true},
			}},
			"proxy": {Channels: map[string]manifest.Channel{
				"git": {Type: manifest.ChannelTCP},
			}},
			"term": {Channels: map[string]manifest.Channel{
				"sh": {Type: manifest.ChannelUnix},
			}},
		},
	}
}

func assertShape(t *testing.T, ch protocol.Channel, kind string, useTLS bool) {
	t.Helper()
	if useTLS {
		if !strings.HasPrefix(ch.Address, "https://127.0.0.1:") {
			t.Fatalf("address %s", ch.Address)
		}
		for _, path := range []string{ch.CA, ch.Cert, ch.Key} {
			if path == "" {
				t.Fatalf("missing cert path in %+v", ch)
			}
			assertPerm(t, path, 0o600)
		}
		if !strings.HasSuffix(ch.CA, "/"+channels.CAFile) ||
			!strings.HasSuffix(ch.Cert, "/"+channels.CertFile) ||
			!strings.HasSuffix(ch.Key, "/"+channels.KeyFile) {
			t.Fatalf("cert names %+v", ch)
		}
		assertPerm(t, filepath.Dir(ch.CA), 0o700)
		assertSigned(t, ch)
		assertChannelDir(t, filepath.Dir(ch.CA))
		caKey := filepath.Join(filepath.Dir(filepath.Dir(filepath.Dir(ch.CA))), "ca.key")
		// channels/<vault>/ca.key sits beside the plugin directory.
		if _, err := os.Stat(caKey); err != nil {
			t.Fatal(err)
		}
		assertPerm(t, caKey, 0o600)
		return
	}
	if ch.CA != "" || ch.Cert != "" || ch.Key != "" {
		t.Fatalf("unexpected certs %+v", ch)
	}
	if kind == manifest.ChannelUnix {
		if strings.Contains(ch.Address, "://") {
			t.Fatalf("unix address %s", ch.Address)
		}
		assertPerm(t, ch.Address, 0o600)
		assertPerm(t, filepath.Dir(ch.Address), 0o700)
		if !strings.HasSuffix(ch.Address, "/sh.sock") && !strings.HasSuffix(ch.Address, ".sock") {
			t.Fatalf("socket %s", ch.Address)
		}
		return
	}
	if !strings.HasPrefix(ch.Address, "127.0.0.1:") {
		t.Fatalf("address %s", ch.Address)
	}
}

func assertChannelDir(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{
		"ca.pem": true, "cert.pem": true, "key.pem": true,
		"server.pem": true, "server.key": true, "port": true,
	}
	if len(entries) != len(want) {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("channel files %v", names)
	}
	for _, e := range entries {
		if !want[e.Name()] {
			t.Fatalf("unexpected file %s", e.Name())
		}
		if e.Name() == "ca.key" {
			t.Fatal("vault CA key is in the channel directory")
		}
		info, err := e.Info()
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode %o", e.Name(), info.Mode().Perm())
		}
	}
}

func assertSigned(t *testing.T, ch protocol.Channel) {
	t.Helper()
	caPEM, err := os.ReadFile(ch.CA)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, err := os.ReadFile(ch.Cert)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := parsePEMCert(t, caPEM)
	leaf, _ := parsePEMCert(t, certPEM)
	if !ca.IsCA {
		t.Fatal("ca.pem is not a CA")
	}
	if err := leaf.CheckSignatureFrom(ca); err != nil {
		t.Fatal(err)
	}
}

func parsePEMCert(t *testing.T, pemBytes []byte) (*x509.Certificate, []byte) {
	t.Helper()
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		t.Fatal("not pem")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert, block.Bytes
}

func assertStartParams(t *testing.T, got map[string]protocol.Channel) {
	t.Helper()
	params := protocol.StartParams{Vault: "v", Channels: got}
	raw, err := params.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := protocol.DecodeStartParams(raw); err != nil {
		t.Fatalf("start params: %v", err)
	}
}

func assertPerm(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != want {
		t.Fatalf("%s mode %o, want %o", path, info.Mode().Perm(), want)
	}
}

func assertNoPayload(t *testing.T, dir, secret string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), secret) {
			t.Fatalf("%s contains the channel payload", e.Name())
		}
	}
}

func portOf(t *testing.T, address string) string {
	t.Helper()
	address = strings.TrimPrefix(address, "https://")
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		t.Fatal(err)
	}
	return port
}

func dialAuto(t *testing.T, ch protocol.Channel) net.Conn {
	t.Helper()
	if strings.HasPrefix(ch.Address, "https://") {
		c, err := tlsConn(ch, "good")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	return dialRaw(t, ch)
}

func dialRaw(t *testing.T, ch protocol.Channel) net.Conn {
	t.Helper()
	var (
		c   net.Conn
		err error
	)
	if strings.HasPrefix(ch.Address, "127.0.0.1:") {
		c, err = net.Dial("tcp", ch.Address)
	} else {
		c, err = net.Dial("unix", ch.Address)
	}
	if err != nil {
		t.Fatal(err)
	}
	return sockend.Conn(c)
}

func expectClosed(t *testing.T, ch protocol.Channel) {
	t.Helper()
	if strings.HasPrefix(ch.Address, "https://") {
		if _, err := tlsConn(ch, "good"); err == nil {
			t.Fatal("locked tls dial succeeded")
		}
		return
	}
	c := dialRaw(t, ch)
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	n, err := c.Read(make([]byte, 8))
	if n != 0 || err == nil {
		t.Fatalf("locked read n=%d err=%v", n, err)
	}
}

func tlsConn(ch protocol.Channel, client string) (net.Conn, error) {
	pool := x509.NewCertPool()
	caPEM, err := os.ReadFile(ch.CA)
	if err != nil {
		return nil, err
	}
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, io.ErrUnexpectedEOF
	}
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    pool,
		ServerName: "127.0.0.1",
	}
	switch client {
	case "good":
		pair, err := tls.LoadX509KeyPair(ch.Cert, ch.Key)
		if err != nil {
			return nil, err
		}
		cfg.Certificates = []tls.Certificate{pair}
	case "wrong":
		cfg.Certificates = []tls.Certificate{mintClient()}
	case "none":
	default:
		return nil, io.ErrUnexpectedEOF
	}
	return tls.Dial("tcp", strings.TrimPrefix(ch.Address, "https://"), cfg)
}

func mintClient() tls.Certificate {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	now := time.Now()
	caTpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "wrong"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		panic(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		panic(err)
	}
	leafTpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "wrong-client"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTpl, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		panic(err)
	}
	return tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}
}

func roundTrip(t *testing.T, c net.Conn, body string) {
	t.Helper()
	// Generous: a loaded Windows runner has taken longer than two seconds.
	if err := c.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(c, body); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(body))
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != body {
		t.Fatalf("echo %q", buf)
	}
	if err := c.SetDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
}
