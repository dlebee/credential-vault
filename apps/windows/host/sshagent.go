//go:build windows

package host

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

const sshQueryWait = 2 * time.Second

// GitSSHSocket is the unix socket core/channels creates for the git plugin's
// ssh channel: <root>/sockets/<vault>/git/ssh.sock.
func GitSSHSocket(root, vault string) string {
	return filepath.Join(root, "sockets", vault, "git", "ssh.sock")
}

// AgentHoldsKey dials sock and asks the ssh-agent for its identities.
// publicKey is an authorized-keys line (type, base64, optional comment).
func AgentHoldsKey(ctx context.Context, sock, publicKey string) (bool, error) {
	if sock == "" || !filepath.IsAbs(sock) {
		return false, errors.New("ssh agent socket path is empty")
	}
	want, err := parsePublicKey(publicKey)
	if err != nil {
		return false, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	d := net.Dialer{Timeout: sshQueryWait}
	conn, err := d.DialContext(ctx, "unix", sock)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(sshQueryWait))
	}
	keys, err := agent.NewClient(conn).List()
	if err != nil {
		return false, err
	}
	wantBlob := want.Marshal()
	for _, k := range keys {
		if k == nil {
			continue
		}
		if bytes.Equal(k.Blob, wantBlob) {
			return true, nil
		}
	}
	return false, nil
}

func parsePublicKey(line string) (ssh.PublicKey, error) {
	line = strings.TrimSpace(line)
	if line == "" {
		return nil, errors.New("public key is empty")
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return nil, fmt.Errorf("public key: %w", err)
	}
	return pub, nil
}
