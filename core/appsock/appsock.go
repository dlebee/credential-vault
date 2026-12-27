package appsock

import (
	"context"
	"io"
)

const (
	// MaxOpenLine is the maximum number of bytes in an open line,
	// not counting the terminating newline. Same cap as spec/wire.
	MaxOpenLine = 4 << 10

	// MaxStatusLine is the maximum number of bytes in a status reply,
	// not counting the terminating newline. Large enough for 200 vaults.
	MaxStatusLine = 64 << 10

	opMCP         = "mcp"
	opSSHAgentFor = "sshAgentFor"
	opStatus      = "status"
	opShell       = "shell"
)

// Handler is the app's side of the socket. The macOS app implements it
// on the engine and core/mcp.
type Handler interface {
	MCP(ctx context.Context, token string, stream io.ReadWriteCloser) error
	SSHAgentFor(ctx context.Context, publicKey string) (string, error)
	Status(ctx context.Context) (Status, error)
	// MCP serves one mcp connection. A stream with an Admitted() method
	// wants it called once the pairing code (token) has been accepted:
	// until then the connection has a few seconds in all.
	//
	// Shell is {"op":"shell","vault":"...","cols":80,"rows":24}: a
	// terminal in an open vault that allows shells. The app asks for Touch
	// ID before it answers. On success the server replies {} and calls run
	// with the connection, which then carries spec/wire shell frames until
	// the shell ends. An error is sent back as {"error":"..."}. When the
	// person was asked and did not approve, the error is ErrNotApproved:
	// the server asks for one shell at a time and pauses shell requests
	// after a few of those in a row.
	Shell(ctx context.Context, vault string, cols, rows int) (run func(stream io.ReadWriter) error, err error)
}

// Status is the answer to {"op":"status"}.
type Status struct {
	Version string  `json:"version"`
	Vaults  []Vault `json:"vaults"`
}

// Vault is one vault in a Status reply.
type Vault struct {
	Name  string `json:"name"`
	State string `json:"state"`
}

func (s Status) normalized() Status {
	if s.Vaults == nil {
		s.Vaults = []Vault{}
	}
	return s
}
