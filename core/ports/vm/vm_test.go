package vm_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/core/ports/vm"
)

func goodSpec() vm.Spec {
	return vm.Spec{
		Vault:    "prod",
		MemoryMB: 1024,
		CPUs:     2,
		DiskPath: "vault.img",
		DiskKey:  bytes.Repeat([]byte{0x11}, 32),
	}
}

func TestState(t *testing.T) {
	tests := []struct {
		name  string
		state vm.State
		valid bool
		text  string
	}{
		{name: "unset", text: "vm.State(unset)"},
		{name: "stopped", state: vm.Stopped, valid: true, text: "stopped"},
		{name: "starting", state: vm.Starting, valid: true, text: "starting"},
		{name: "running", state: vm.Running, valid: true, text: "running"},
		{name: "stopping", state: vm.Stopping, valid: true, text: "stopping"},
		{name: "unknown", state: "asleep", text: `vm.State("asleep")`},
	}
	seen := map[vm.State]string{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.state.Valid() != tt.valid {
				t.Fatalf("Valid %v, want %v", tt.state.Valid(), tt.valid)
			}
			if got := tt.state.String(); got != tt.text {
				t.Fatalf("String %q, want %q", got, tt.text)
			}
		})
		if !tt.valid {
			continue
		}
		if prev, ok := seen[tt.state]; ok {
			t.Fatalf("%s and %s share %s", prev, tt.name, tt.state)
		}
		seen[tt.state] = tt.name
	}
	if vm.Stopped == "" || vm.Stopped == vm.Running {
		t.Fatal("zero state must not be a running machine")
	}
}

func TestSpecValidate(t *testing.T) {
	longKey := bytes.Repeat([]byte{1}, vm.MaxDiskKey)
	tooLong := bytes.Repeat([]byte{1}, vm.MaxDiskKey+1)

	tests := []struct {
		name string
		spec vm.Spec
		want error
		text string
	}{
		{name: "ok", spec: goodSpec()},
		{name: "one byte key", spec: func() vm.Spec {
			s := goodSpec()
			s.DiskKey = []byte{0}
			return s
		}()},
		{name: "64 byte key", spec: func() vm.Spec {
			s := goodSpec()
			s.DiskKey = bytes.Repeat([]byte{2}, 64)
			return s
		}()},
		{name: "max key", spec: func() vm.Spec {
			s := goodSpec()
			s.DiskKey = longKey
			return s
		}()},
		{name: "empty vault", spec: func() vm.Spec {
			s := goodSpec()
			s.Vault = ""
			return s
		}(), want: vm.ErrEmptyVault},
		{name: "zero memory", spec: func() vm.Spec {
			s := goodSpec()
			s.MemoryMB = 0
			return s
		}(), want: vm.ErrResources, text: "memory 0"},
		{name: "negative memory", spec: func() vm.Spec {
			s := goodSpec()
			s.MemoryMB = -1
			return s
		}(), want: vm.ErrResources, text: "memory -1"},
		{name: "zero cpus", spec: func() vm.Spec {
			s := goodSpec()
			s.CPUs = 0
			return s
		}(), want: vm.ErrResources, text: "0 cpus"},
		{name: "negative cpus", spec: func() vm.Spec {
			s := goodSpec()
			s.CPUs = -2
			return s
		}(), want: vm.ErrResources, text: "-2 cpus"},
		{name: "empty disk", spec: func() vm.Spec {
			s := goodSpec()
			s.DiskPath = ""
			return s
		}(), want: vm.ErrEmptyDiskPath},
		{name: "nil key", spec: func() vm.Spec {
			s := goodSpec()
			s.DiskKey = nil
			return s
		}(), want: vm.ErrEmptyDiskKey},
		{name: "empty key", spec: func() vm.Spec {
			s := goodSpec()
			s.DiskKey = []byte{}
			return s
		}(), want: vm.ErrEmptyDiskKey},
		{name: "key too long", spec: func() vm.Spec {
			s := goodSpec()
			s.DiskKey = tooLong
			return s
		}(), want: vm.ErrDiskKeyTooLong, text: "4097 bytes"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.spec.Validate()
			if tt.want == nil {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if !errors.Is(err, tt.want) {
				t.Fatalf("got %v, want %v", err, tt.want)
			}
			if !strings.HasPrefix(err.Error(), "vm:") {
				t.Fatalf("error %q lacks vm context", err)
			}
			if tt.text != "" && !strings.Contains(err.Error(), tt.text) {
				t.Fatalf("error %q lacks %q", err, tt.text)
			}
		})
	}
}

func TestDiskKeyFrame(t *testing.T) {
	keys := [][]byte{
		{0x00},
		bytes.Repeat([]byte{0xab}, 32),
		bytes.Repeat([]byte{0xff}, 64),
		bytes.Repeat([]byte{0x7e}, vm.MaxDiskKey),
	}
	for _, key := range keys {
		key := bytes.Clone(key)
		t.Run(fmt.Sprintf("%d bytes", len(key)), func(t *testing.T) {
			a, b := net.Pipe()
			errc := make(chan error, 1)
			go func() {
				if err := vm.WriteDiskKey(a, key); err != nil {
					errc <- err
					return
				}
				errc <- vm.ReadDiskKeyAck(a)
			}()
			got, err := vm.ReadDiskKey(b)
			if err != nil {
				t.Fatal(err)
			}
			if err := vm.WriteDiskKeyAck(b); err != nil {
				t.Fatal(err)
			}
			if err := <-errc; err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, key) {
				t.Fatalf("key len %d mismatched", len(key))
			}
			got[0] ^= 0xff
			if key[0] == got[0] {
				t.Fatal("reader and writer share a buffer")
			}
			_ = a.Close()
			_ = b.Close()
		})
	}
}

func TestDiskKeyFrameRejects(t *testing.T) {
	tests := []struct {
		name string
		line string
		want error
	}{
		{name: "empty", line: "key \n", want: vm.ErrEmptyDiskKey},
		{name: "odd hex", line: "key abc\n"},
		{name: "not hex", line: "key zz\n"},
		{name: "wrong prefix", line: "disk aa\n"},
		{name: "carriage return", line: "key aa\r\n"},
		{name: "no newline", line: "key aa", want: io.ErrUnexpectedEOF},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := vm.ReadDiskKey(strings.NewReader(tt.line))
			if err == nil {
				t.Fatalf("read %x", got)
			}
			if tt.want != nil && !errors.Is(err, tt.want) {
				t.Fatalf("got %v, want %v", err, tt.want)
			}
		})
	}

	if err := vm.WriteDiskKey(io.Discard, nil); !errors.Is(err, vm.ErrEmptyDiskKey) {
		t.Fatalf("write nil key: %v", err)
	}
	if err := vm.WriteDiskKey(io.Discard, bytes.Repeat([]byte{1}, vm.MaxDiskKey+1)); !errors.Is(err, vm.ErrDiskKeyTooLong) {
		t.Fatalf("write long key: %v", err)
	}
	if err := vm.WriteDiskKey(nil, []byte{1}); err == nil {
		t.Fatal("nil writer")
	}
	if _, err := vm.ReadDiskKey(nil); err == nil {
		t.Fatal("nil reader")
	}
	if err := vm.ReadDiskKeyAck(strings.NewReader("no\n")); err == nil {
		t.Fatal("bad ack")
	}
	if err := vm.ReadDiskKeyAck(strings.NewReader("ok\n")); err != nil {
		t.Fatal(err)
	}
}

func TestDiskKeyLineCap(t *testing.T) {
	// One past the cap must stop the read. The extra 'A's stay unread.
	max := len("key ") + vm.MaxDiskKey*2
	body := strings.Repeat("A", max+10)
	r := &countReader{b: []byte(body)}
	_, err := vm.ReadDiskKey(r)
	if !errors.Is(err, vm.ErrLineTooLong) {
		t.Fatalf("got %v", err)
	}
	// The overflow byte is consumed. Nothing after it is.
	if r.n != max+1 {
		t.Fatalf("read %d bytes, want %d", r.n, max+1)
	}
}

type countReader struct {
	b []byte
	n int
}

func (r *countReader) Read(p []byte) (int, error) {
	if r.n >= len(r.b) {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	p[0] = r.b[r.n]
	r.n++
	return 1, nil
}
