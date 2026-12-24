package channels_test

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/channels"
	"github.com/dlebee/credential-vault/core/testlink"
	"github.com/dlebee/credential-vault/spec/manifest"
)

func TestReject(t *testing.T) {
	tcp := map[string]manifest.Daemon{
		"proxy": {Channels: map[string]manifest.Channel{
			"git": {Type: manifest.ChannelTCP},
		}},
	}
	tests := []struct {
		name    string
		vault   string
		m       *manifest.Manifest
		auditor bool
		want    string
	}{
		{name: "nil manifest", vault: "v", want: "nil manifest"},
		{name: "nil service", want: "nil service"},
		{name: "bad vault", vault: "V", m: &manifest.Manifest{ID: "p"}, want: "vault"},
		{name: "vault digit", vault: "1v", m: &manifest.Manifest{ID: "p"}, want: "vault"},
		{name: "vault dash", vault: "v-", m: &manifest.Manifest{ID: "p"}, want: "vault"},
		{name: "bad plugin", vault: "v", m: &manifest.Manifest{ID: "P"}, auditor: true, want: "plugin"},
		{name: "no auditor", vault: "v", m: &manifest.Manifest{ID: "p", Daemons: tcp}, want: "auditor"},
		{name: "bad type", vault: "v", auditor: true, want: "tcp or unix", m: &manifest.Manifest{
			ID: "p",
			Daemons: map[string]manifest.Daemon{
				"proxy": {Channels: map[string]manifest.Channel{"git": {Type: "udp"}}},
			},
		}},
		{name: "tls on unix", vault: "v", auditor: true, want: "tls", m: &manifest.Manifest{
			ID: "p",
			Daemons: map[string]manifest.Daemon{
				"term": {Channels: map[string]manifest.Channel{"sh": {Type: manifest.ChannelUnix, TLS: true}}},
			},
		}},
		{name: "duplicate channel", vault: "v", auditor: true, want: "both", m: &manifest.Manifest{
			ID: "p",
			Daemons: map[string]manifest.Daemon{
				"a": {Channels: map[string]manifest.Channel{"git": {Type: manifest.ChannelTCP}}},
				"b": {Channels: map[string]manifest.Channel{"git": {Type: manifest.ChannelTCP}}},
			},
		}},
		{name: "bad channel", vault: "v", auditor: true, want: "channel", m: &manifest.Manifest{
			ID: "p",
			Daemons: map[string]manifest.Daemon{
				"proxy": {Channels: map[string]manifest.Channel{"Git": {Type: manifest.ChannelTCP}}},
			},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.name == "nil service" {
				var svc *channels.Service
				if _, err := svc.Start("v", &manifest.Manifest{ID: "p"}); err == nil || !contains(err, tt.want) {
					t.Fatalf("Start err = %v", err)
				}
				return
			}
			svc, _ := openAudited(t, t.TempDir(), tt.auditor)
			_, err := svc.Start(tt.vault, tt.m)
			if err == nil || !contains(err, tt.want) {
				t.Fatalf("Start err = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestEmptyPlugin(t *testing.T) {
	svc, _ := openAudited(t, t.TempDir(), true)
	got, err := svc.Start("v", &manifest.Manifest{ID: "p"})
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || len(got) != 0 {
		t.Fatalf("channels = %#v", got)
	}
	again, err := svc.Start("v", &manifest.Manifest{ID: "p"})
	if err != nil {
		t.Fatal(err)
	}
	if len(again) != 0 {
		t.Fatalf("second start = %#v", again)
	}
	if err := svc.Stop("v", "p"); err != nil {
		t.Fatal(err)
	}
	if err := svc.Stop("v", "missing"); err != nil {
		t.Fatal(err)
	}
	if err := svc.Close(); err != nil {
		t.Fatal(err)
	}
	if err := svc.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestPortFile(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{name: "word", body: "nope\n"},
		{name: "zero", body: "0\n"},
		{name: "space", body: " 80\n"},
		{name: "high", body: "70000\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			svc, _ := openAudited(t, root, true)
			dir := filepath.Join(root, "channels", "v", "p", "git")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "port"), []byte(tt.body), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := svc.Start("v", &manifest.Manifest{
				ID: "p",
				Daemons: map[string]manifest.Daemon{
					"proxy": {Channels: map[string]manifest.Channel{
						"git": {Type: manifest.ChannelTCP},
					}},
				},
			})
			if err == nil || !contains(err, "port") {
				t.Fatalf("Start err = %v", err)
			}
		})
	}
}

func TestOpenRoot(t *testing.T) {
	if _, err := channels.Open(""); err == nil {
		t.Fatal("empty root accepted")
	}
	root := t.TempDir()
	file := filepath.Join(root, "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := channels.Open(file); err == nil {
		t.Fatal("file root accepted")
	}
	real := filepath.Join(root, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	testlink.Make(t, real, link)
	if _, err := channels.Open(link); err == nil {
		t.Fatal("symlink root accepted")
	}
	svc, err := channels.Open(real)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(real)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o700 {
		t.Fatalf("root mode %o", info.Mode().Perm())
	}
	if err := svc.SetAuditor("v", nil); err == nil {
		t.Fatal("nil auditor accepted")
	}
	var nilSvc *channels.Service
	if err := nilSvc.SetLocked("v", true); err == nil {
		t.Fatal("nil SetLocked accepted")
	}
}

func openAudited(t *testing.T, root string, withLog bool) (*channels.Service, *audit.Log) {
	t.Helper()
	svc, err := channels.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc.Close() })
	if !withLog {
		return svc, nil
	}
	log, err := audit.Open(filepath.Join(root, "audit"))
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.SetAuditor("v", log); err != nil {
		t.Fatal(err)
	}
	return svc, log
}

func contains(err error, part string) bool {
	return err != nil && strings.Contains(err.Error(), part)
}
