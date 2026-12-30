//go:build fakes && !windows

package kvod

import (
	"context"
	"errors"
	"os/user"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/dlebee/credential-vault/core/fakes/sshd"
)

// The login and a command with the real sshd, which runs as this user: that is
// as far as a user without sudo gets. The real sudo says no, or on a build
// machine yes.
func TestSSHWithOpenSSH(t *testing.T) {
	srv, err := sshd.Start()
	if errors.Is(err, sshd.ErrMissing) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	l := newSSHLab(t)
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	if me.Uid == "0" {
		t.Skip("this is root")
	}
	if err := srv.Authorize(string(ssh.MarshalAuthorizedKey(l.key.PublicKey()))); err != nil {
		t.Fatal(err)
	}
	host, err := srv.HostKey()
	if err != nil {
		t.Fatal(err)
	}
	to := func(in *sshLogin) {
		in.Host, in.Port, in.User, in.HostKey = "127.0.0.1", srv.Port, me.Username, host.Marshal()
	}
	// The test's SSH plugin has checked the server's signature.
	if why := l.over(to); why != me.Username+" needs sudo without a password on that machine, or give root@127.0.0.1" && !strings.Contains(why, "no Kevaso control plane on that machine") || l.signed != 1 {
		t.Fatalf("%q, %d signatures", why, l.signed)
	}
	in := sshLogin{ID: "x"}
	to(&in)
	c, err := l.d.logIn(context.Background(), in, host, l.key.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if out, _, err := runThere(context.Background(), c, "sh", factsScript); err != nil || !strings.HasPrefix(out, "== cv uid\n"+me.Uid+"\n") {
		t.Fatalf("%q %v", out, err)
	}
	if err := srv.Authorize(); err != nil {
		t.Fatal(err)
	}
	if why := l.over(to); !strings.Contains(why, "does not let that SSH key in as") {
		t.Fatal(why)
	}
}
