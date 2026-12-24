//go:build windows

package appsock

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/dlebee/credential-vault/core/winsec"
)

// TestSocketRights: the socket file's access list decides who connects, and
// winsec.Connect gives just enough. A service relies on both (peerUID).
func TestSocketRights(t *testing.T) {
	dir, err := os.MkdirTemp("", "s")
	if err != nil {
		t.Fatal(err)
	}
	me, err := winsec.CurrentUser()
	if err != nil {
		t.Fatal(err)
	}
	allow := func(p, sddl string) {
		t.Helper()
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			t.Fatal(err)
		}
		acl, _, err := sd.DACL()
		if err != nil {
			t.Fatal(err)
		}
		if err := windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
			t.Fatal(err)
		}
	}
	all := "D:P(A;OICI;FA;;;" + me.String() + ")"
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	for name, c := range map[string]struct {
		sddl string
		ok   bool
	}{
		"guest": {"D:P(A;;0x12019b;;;" + me.String() + ")", true}, // what Connect gives a file
		"read":  {"D:P(A;;0x1200a9;;;" + me.String() + ")", false},
		"none":  {"D:P(A;;FA;;;SY)", false},
	} {
		p := filepath.Join(dir, name)
		ln, err := net.Listen("unix", p)
		if err != nil {
			t.Fatal(err)
		}
		allow(p, c.sddl)
		conn, err := net.Dial("unix", p)
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
		if err == nil {
			_ = conn.Close()
		}
		allow(p, all) // the owner may always put it back
		_ = ln.Close()
	}
}
