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

// The login, the script and the way to the admin socket with the real sshd,
// which runs as this user: that is as far as a user who is not root gets.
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
	if why := l.over(to); !strings.Contains(why, "is not root on that machine") || l.signed != 1 {
		t.Fatalf("%q, %d signatures", why, l.signed)
	}
	in := sshLogin{ID: "x"}
	to(&in)
	c, err := l.d.logIn(context.Background(), in, host, l.key.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := newLocalAdmin(c).do(context.Background(), "GET", "/admin/users", nil, &struct{}{}); err == nil || !strings.Contains(err.Error(), "is kevasod running?") {
		t.Fatalf("a socket that is not there: %v", err)
	}
	if err := srv.Authorize(); err != nil {
		t.Fatal(err)
	}
	if why := l.over(to); !strings.Contains(why, "does not let that SSH key in as") {
		t.Fatal(why)
	}
}
