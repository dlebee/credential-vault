// Package toolcheck runs a plugin tool's check command inside a vault.
package toolcheck

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/dlebee/credential-vault/core/ports/vm"
	"github.com/dlebee/credential-vault/guest/agent"
)

const maxOut = 4 << 10

// maxReply is the largest reply read from the vault. The agent trims the
// output it sends; a vault that sends more is not believed.
const maxReply = 1 << 20

// maxWait is how long a check may take. A check prints a version.
const maxWait = 2 * time.Minute

// Run executes check inside vault through the guest agent. check is argv;
// argv[0] is the tool name. Combined output is trimmed to 4 KiB. A non-zero
// exit is an error. vault is accepted for the contract; the machine is
// already bound to one vault.
func Run(ctx context.Context, m vm.Machine, vault string, check []string) (string, error) {
	if ctx == nil {
		return "", errors.New("toolcheck: nil context")
	}
	if m == nil {
		return "", errors.New("toolcheck: nil machine")
	}
	if len(check) == 0 {
		return "", errors.New("toolcheck: empty check")
	}
	_ = vault
	c, err := m.Dial(ctx, agent.DefaultVsockPort)
	if err != nil {
		return "", fmt.Errorf("toolcheck: dial: %w", err)
	}
	defer c.Close()
	// The vault's answer is bounded in time and in size. It ends with ctx.
	_ = c.SetDeadline(time.Now().Add(maxWait))
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Now()) })
	defer stop()
	req, err := json.Marshal(map[string]any{"op": "exec", "argv": check})
	if err != nil {
		return "", err
	}
	if _, err := c.Write(append(req, '\n')); err != nil {
		return "", fmt.Errorf("toolcheck: write: %w", err)
	}
	var reply struct {
		Code   int    `json:"code"`
		Output string `json:"output"`
		Error  string `json:"error"`
	}
	dec := json.NewDecoder(io.LimitReader(c, maxReply))
	if err := dec.Decode(&reply); err != nil {
		return "", fmt.Errorf("toolcheck: reply: %w", err)
	}
	out := strings.TrimSpace(reply.Output)
	if len(out) > maxOut {
		out = out[:maxOut]
	}
	if reply.Error != "" {
		return out, fmt.Errorf("toolcheck: %s", reply.Error)
	}
	if reply.Code != 0 {
		if out == "" {
			return out, fmt.Errorf("toolcheck: %s exited %d", check[0], reply.Code)
		}
		return out, fmt.Errorf("toolcheck: %s exited %d: %s", check[0], reply.Code, out)
	}
	return out, nil
}
