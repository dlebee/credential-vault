package vz

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/dlebee/credential-vault/guest/agent"
)

const (
	bootTimeout  = 45 * time.Second
	connectRetry = 50 * time.Millisecond
)

// guestLink is the guest agent as key delivery uses it.
type guestLink interface {
	// agentStatus asks the agent for its status.
	agentStatus(ctx context.Context) (agent.Status, error)
	// agentSend writes one request line and reads the reply. The line is
	// the caller's: it is wiped when agentSend returns.
	agentSend(ctx context.Context, line []byte) error
	// guestStopped reports whether the VM has ended.
	guestStopped() bool
}

// deliverDiskKey waits for the guest agent and sends it the disk key.
// confirm, when set, runs once the agent has answered and before the key
// leaves: an error there stops the delivery. key is wiped before
// deliverDiskKey returns, whatever happens: the host keeps no copy of it
// past this call. opened is true only when this call sent the key and the
// guest then reported its disk open; a guest that says its disk is open
// already was sent nothing and has shown nothing.
func deliverDiskKey(ctx context.Context, g guestLink, key []byte, isNew bool, confirm func() error) (opened bool, err error) {
	defer wipe(key)
	deadline := time.Now().Add(bootTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	var last error
	for time.Now().Before(deadline) {
		if err := ctx.Err(); err != nil {
			return false, fmt.Errorf("vz: start: %w", err)
		}
		if g.guestStopped() {
			return false, errors.New("vz: guest stopped during boot")
		}
		st, err := g.agentStatus(ctx)
		if err != nil {
			last = err
			time.Sleep(connectRetry)
			continue
		}
		if st.Unlocked {
			return false, nil
		}
		if confirm != nil {
			if err := confirm(); err != nil {
				return false, fmt.Errorf("vz: images: %w", err)
			}
		}
		line := unlockLine(key, isNew)
		wipe(key)
		err = g.agentSend(ctx, line)
		wipe(line)
		if err != nil {
			return false, fmt.Errorf("vz: unlock: %w", err)
		}
		st, err = g.agentStatus(ctx)
		if err != nil {
			return false, fmt.Errorf("vz: status after unlock: %w", err)
		}
		if !st.Unlocked {
			return false, errors.New("vz: guest did not unlock its disk")
		}
		return true, nil
	}
	if last == nil {
		last = errors.New("guest agent did not answer")
	}
	return false, fmt.Errorf("vz: boot: %w", last)
}

// statusMax is the most bytes read of the guest agent's status reply. The
// guest is not trusted before its boot files are confirmed, nor after.
const statusMax = 1 << 20

// readStatus reads one status reply, and no more than statusMax of it.
func readStatus(r io.Reader) (agent.Status, error) {
	var st agent.Status
	if err := json.NewDecoder(io.LimitReader(r, statusMax)).Decode(&st); err != nil {
		return agent.Status{}, err
	}
	return st, nil
}

// unlockLine is the agent's unlock request, built in one buffer the caller
// wipes: the key is never in a string. "new" is sent only when true.
func unlockLine(key []byte, isNew bool) []byte {
	const head, tail, tailNew = `{"op":"unlock","key":"`, "\"}\n", "\",\"new\":true}\n"
	line := make([]byte, 0, len(head)+base64.StdEncoding.EncodedLen(len(key))+len(tailNew))
	line = append(line, head...)
	line = base64.StdEncoding.AppendEncode(line, key)
	if isNew {
		return append(line, tailNew...)
	}
	return append(line, tail...)
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
