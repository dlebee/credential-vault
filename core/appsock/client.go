package appsock

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

const (
	dialWait  = 2 * time.Second
	replyWait = 10 * time.Second
)

// Client talks to a listening app socket. Each method opens its own
// connection, writes one open line, and (except MCP) reads one reply.
type Client struct {
	path string
}

// Dial prepares a client for the socket at path. It does not keep a
// connection open: MCP, SSHAgentFor and Status each dial with a timeout.
func Dial(path string) (*Client, error) {
	if path == "" {
		return nil, errors.New("appsock: path is empty")
	}
	if err := checkUnixPath(path); err != nil {
		return nil, err
	}
	return &Client{path: path}, nil
}

// MCP opens an mcp connection and returns the stream. The caller copies
// MCP stdio onto it and closes it when done.
func (c *Client) MCP(ctx context.Context, token string) (io.ReadWriteCloser, error) {
	if c == nil {
		return nil, errors.New("appsock: nil client")
	}
	if token == "" {
		return nil, errors.New("appsock: empty token")
	}
	conn, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	if err := writeOpen(ctx, conn, map[string]string{"op": opMCP, "token": token}); err != nil {
		conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// Shell opens a terminal in vault. The app asks for Touch ID first, so the
// reply can take as long as the person does; cancel with ctx. The returned
// stream carries spec/wire shell frames.
func (c *Client) Shell(ctx context.Context, vault string, cols, rows int) (io.ReadWriteCloser, error) {
	if c == nil {
		return nil, errors.New("appsock: nil client")
	}
	if vault == "" {
		return nil, errors.New("appsock: empty vault")
	}
	conn, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	if err := writeOpen(ctx, conn, map[string]any{"op": opShell, "vault": vault, "cols": cols, "rows": rows}); err != nil {
		conn.Close()
		return nil, err
	}
	// No fixed deadline: Touch ID is waiting on a person.
	_ = conn.SetDeadline(time.Time{})
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	line, err := readLimitedLine(conn, MaxOpenLine)
	stop()
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("appsock: shell: %w", err)
	}
	var reply sshAgentReply
	if err := json.Unmarshal(line, &reply); err != nil {
		conn.Close()
		return nil, fmt.Errorf("appsock: shell reply: %w", err)
	}
	if reply.Error != "" {
		conn.Close()
		return nil, errors.New(reply.Error)
	}
	return conn, nil
}

// SSHAgentFor asks which agent socket holds publicKey.
func (c *Client) SSHAgentFor(ctx context.Context, publicKey string) (string, error) {
	if c == nil {
		return "", errors.New("appsock: nil client")
	}
	if publicKey == "" {
		return "", errors.New("appsock: empty public key")
	}
	conn, err := c.dial(ctx)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	if err := writeOpen(ctx, conn, map[string]string{"op": opSSHAgentFor, "publicKey": publicKey}); err != nil {
		return "", err
	}
	line, err := readReply(ctx, conn)
	if err != nil {
		return "", err
	}
	return parseSSHAgentReply(line)
}

// Status asks the app for its version and vault list.
func (c *Client) Status(ctx context.Context) (Status, error) {
	if c == nil {
		return Status{}, errors.New("appsock: nil client")
	}
	conn, err := c.dial(ctx)
	if err != nil {
		return Status{}, err
	}
	defer conn.Close()
	if err := writeOpen(ctx, conn, map[string]string{"op": opStatus}); err != nil {
		return Status{}, err
	}
	line, err := readReplyMax(ctx, conn, MaxStatusLine)
	if err != nil {
		return Status{}, err
	}
	// An error reply is {"error":"..."}; a status reply has version.
	if fields, ferr := parseFields(line, []string{"error", "version", "vaults"}); ferr == nil {
		if raw, ok := fields["error"]; ok && fields["version"] == nil {
			msg, _ := decodeString(raw)
			if msg == "" {
				msg = "status refused"
			}
			return Status{}, errors.New(msg)
		}
	}
	return parseStatusReply(line)
}

func (c *Client) dial(ctx context.Context) (*net.UnixConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	d := net.Dialer{Timeout: dialWait}
	if deadline, ok := ctx.Deadline(); ok {
		d.Deadline = deadline
	}
	nc, err := d.DialContext(ctx, "unix", c.path)
	if err != nil {
		return nil, fmt.Errorf("appsock: dial: %w", err)
	}
	uc, ok := nc.(*net.UnixConn)
	if !ok {
		nc.Close()
		return nil, errors.New("appsock: not a unix connection")
	}
	return uc, nil
}

func writeOpen(ctx context.Context, conn net.Conn, v any) error {
	if err := setDeadline(ctx, conn, replyWait); err != nil {
		return err
	}
	if err := writeJSONLine(conn, v); err != nil {
		return fmt.Errorf("appsock: write open: %w", err)
	}
	return nil
}

func readReply(ctx context.Context, conn net.Conn) ([]byte, error) {
	return readReplyMax(ctx, conn, MaxOpenLine)
}

func readReplyMax(ctx context.Context, conn net.Conn, max int) ([]byte, error) {
	if err := setDeadline(ctx, conn, replyWait); err != nil {
		return nil, err
	}
	line, err := readLimitedLine(conn, max)
	if err != nil {
		return nil, fmt.Errorf("appsock: read reply: %w", err)
	}
	return line, nil
}

func setDeadline(ctx context.Context, conn net.Conn, fallback time.Duration) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	deadline := time.Now().Add(fallback)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	return conn.SetDeadline(deadline)
}
