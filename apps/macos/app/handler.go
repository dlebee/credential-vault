package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/dlebee/credential-vault/core/appsock"
	"github.com/dlebee/credential-vault/core/engine"
	"github.com/dlebee/credential-vault/core/mcp"
	"github.com/dlebee/credential-vault/core/ports/biometric"
)

// VaultStatus is one vault in a status reply.
type VaultStatus struct {
	Name  string `json:"name"`
	State string `json:"state"`
}

// Status is the appsock status payload.
type Status struct {
	Version string        `json:"version"`
	Vaults  []VaultStatus `json:"vaults"`
}

// EngineAPI is the slice of the vault engine the socket handler and
// the menu bar need.
type EngineAPI interface {
	ListVaults() ([]engine.Vault, error)
	Lock(vault string) error
	Unlock(ctx context.Context, vault, reason string, d time.Duration) error
	Close() error
}

// ShellEngine is the part of the engine `cv shell` needs. The real engine
// has it; a Handler whose Engine lacks it refuses shells.
type ShellEngine interface {
	Approve(ctx context.Context, vault, reason string) error
	OpenShell(ctx context.Context, vault string, cols, rows int, sink engine.ShellSink) (*engine.Shell, error)
}

// Handler serves MCP, SSHAgentFor, and Status for the helper socket.
type Handler struct {
	Root      string
	Version   string
	Engine    EngineAPI
	MCPServer *mcp.Server
	Approver  biometric.Approver

	mu sync.Mutex
}

// MCP runs core/mcp on stream with the pairing token.
func (h *Handler) MCP(ctx context.Context, token string, stream io.ReadWriteCloser) error {
	if h == nil || h.MCPServer == nil {
		return errors.New("mcp: server is not ready")
	}
	if stream == nil {
		return errors.New("mcp: nil stream")
	}
	defer stream.Close()
	if ctx == nil {
		ctx = context.Background()
	}
	return h.MCPServer.ServePeer(ctx, stream, stream, token, mcp.Peer{PID: appsock.PeerPID(stream)})
}

// SSHAgentFor returns the git ssh-agent socket of an open vault that holds
// publicKey. Locked vaults are skipped. The first matching open vault wins.
func (h *Handler) SSHAgentFor(ctx context.Context, publicKey string) (string, error) {
	if h == nil || h.Engine == nil {
		return "", errors.New("engine is not ready")
	}
	if _, err := parsePublicKey(publicKey); err != nil {
		return "", err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	list, err := h.Engine.ListVaults()
	if err != nil {
		return "", err
	}
	var last error
	for _, v := range list {
		if v.State != "open" {
			continue
		}
		sock := GitSSHSocket(h.Root, v.Name)
		held, err := AgentHoldsKey(ctx, sock, publicKey)
		if err != nil {
			last = err
			continue
		}
		if held {
			return sock, nil
		}
	}
	if last != nil {
		return "", fmt.Errorf("no open vault holds that key: %w", last)
	}
	return "", errors.New("no open vault holds that key")
}

// Status lists every vault and its state.
func (h *Handler) Status(ctx context.Context) (Status, error) {
	if h == nil || h.Engine == nil {
		return Status{}, errors.New("engine is not ready")
	}
	list, err := h.Engine.ListVaults()
	if err != nil {
		return Status{}, err
	}
	ver := h.Version
	if ver == "" {
		ver = appVersion
	}
	out := Status{Version: ver, Vaults: make([]VaultStatus, 0, len(list))}
	for _, v := range list {
		state := v.State
		if state == "" {
			state = "locked"
		}
		out.Vaults = append(out.Vaults, VaultStatus{Name: v.Name, State: state})
	}
	return out, nil
}

// Unlock opens vault through the engine. Touch ID is the engine's
// usual prompt. Duration 0 uses the vault's own unlock window.
func (h *Handler) Unlock(ctx context.Context, vault, reason string) error {
	if h == nil || h.Engine == nil {
		return errors.New("engine is not ready")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if reason == "" {
		reason = "unlock " + vault
	}
	return h.Engine.Unlock(ctx, vault, reason, 0)
}

// LockVault locks one vault. Used by the menu bar row.
func (h *Handler) LockVault(vault string) error {
	if h == nil || h.Engine == nil {
		return errors.New("engine is not ready")
	}
	return h.Engine.Lock(vault)
}

// LockAll locks every open vault. Used by the menu and by shutdown.
func (h *Handler) LockAll() error {
	if h == nil || h.Engine == nil {
		return errors.New("engine is not ready")
	}
	list, err := h.Engine.ListVaults()
	if err != nil {
		return err
	}
	var first error
	for _, v := range list {
		if v.State != "open" {
			continue
		}
		if err := h.Engine.Lock(v.Name); err != nil && first == nil {
			first = err
		}
	}
	return first
}
