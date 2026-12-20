package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestConfigFromEnv(t *testing.T) {
	t.Parallel()
	_, err := configFromEnv(func(k string) string {
		return map[string]string{"CV_VAULT": "prod", "CV_CONTROL_SOCKET": "c", "CV_CHANNEL_SSH_SOCKET": "s", "CV_DATA_DIR": "d"}[k]
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = configFromEnv(func(string) string { return "" })
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestMakeListSign(t *testing.T) {
	cfg, cancel, errc := startAgent(t, "prod")
	defer stopAgent(t, cancel, errc)

	made := rpc(t, cfg.ControlSocket, `{"jsonrpc":"2.0","id":1,"method":"makeKey","params":{"name":"work"}}`)
	var started struct {
		Result struct {
			Started bool `json:"started"`
		} `json:"result"`
	}
	if err := json.Unmarshal(made, &started); err != nil {
		t.Fatal(err)
	}
	if !started.Result.Started {
		t.Fatalf("makeKey %s", made)
	}
	created := waitKey(t, cfg.ControlSocket)
	if created.Type != "ed25519" || created.Public == "" || created.Private != "" {
		t.Fatalf("key %+v", created)
	}
	if created.Sign {
		t.Fatal("a new key must not sign until Use to sign commits")
	}

	listed := rpc(t, cfg.ControlSocket, `{"jsonrpc":"2.0","id":2,"method":"listKeys"}`)
	if strings.Contains(string(listed), `"private"`) {
		t.Fatalf("list leaked private: %s", listed)
	}
	rpc(t, cfg.ControlSocket, `{"jsonrpc":"2.0","id":3,"method":"useKey","params":{"id":"`+created.ID+`"}}`)

	conn := dialUnix(t, cfg.SSHSocket)
	defer conn.Close()
	if err := writeAgentMsg(conn, []byte{agentRequestIdentities}); err != nil {
		t.Fatal(err)
	}
	reply, err := readAgentMsg(conn)
	if err != nil {
		t.Fatal(err)
	}
	if len(reply) < 5 || reply[0] != agentIdentitiesAnswer {
		t.Fatalf("identities %v", reply)
	}
	n := binary.BigEndian.Uint32(reply[1:5])
	if n != 1 {
		t.Fatalf("identity count %d", n)
	}
	blob, rest, ok := parseBytes(reply[5:])
	if !ok {
		t.Fatal("blob")
	}
	_, _, ok = parseString(rest)
	if !ok {
		t.Fatal("comment")
	}

	payload := []byte("commit to sign")
	req := []byte{agentSignRequest}
	req = appendBytes(req, blob)
	req = appendBytes(req, payload)
	req = append(req, 0, 0, 0, 0)
	if err := writeAgentMsg(conn, req); err != nil {
		t.Fatal(err)
	}
	sigReply, err := readAgentMsg(conn)
	if err != nil {
		t.Fatal(err)
	}
	if len(sigReply) < 1 || sigReply[0] != agentSignResponse {
		t.Fatalf("sign reply %v", sigReply)
	}
	sigBlob, _, ok := parseBytes(sigReply[1:])
	if !ok {
		t.Fatal("sig blob")
	}
	_, sig, ok := parseBytes(sigBlob[afterString(sigBlob):])
	_ = sig
	algo, rest2, ok := parseString(sigBlob)
	if !ok || algo != "ssh-ed25519" {
		t.Fatalf("algo %q", algo)
	}
	rawSig, _, ok := parseBytes(rest2)
	if !ok {
		t.Fatal("raw sig")
	}
	pub := publicFromLine(t, created.Public)
	if !ed25519.Verify(pub, payload, rawSig) {
		t.Fatal("signature did not verify")
	}
}

func startAgent(t *testing.T, vault string) (config, context.CancelFunc, <-chan error) {
	t.Helper()
	dir := t.TempDir()
	cfg := config{
		Vault:         vault,
		ControlSocket: filepath.Join(dir, "c.sock"),
		SSHSocket:     filepath.Join(dir, "s.sock"),
		DataDir:       filepath.Join(dir, "data"),
		Now:           time.Now,
	}
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- serve(ctx, cfg) }()
	waitFile(t, cfg.ControlSocket)
	waitFile(t, cfg.SSHSocket)
	return cfg, cancel, errc
}

func stopAgent(t *testing.T, cancel context.CancelFunc, errc <-chan error) {
	t.Helper()
	cancel()
	select {
	case err := <-errc:
		if err != nil {
			t.Errorf("serve: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Error("serve did not stop")
	}
}

func rpc(t *testing.T, socket, line string) []byte {
	t.Helper()
	conn := dialUnix(t, socket)
	defer conn.Close()
	if _, err := fmt.Fprintf(conn, "%s\n", line); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	got, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		t.Fatal(err)
	}
	var resp struct {
		Error *rpcError `json:"error"`
	}
	if err := json.Unmarshal(got, &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Error != nil {
		t.Fatalf("rpc error %+v", resp.Error)
	}
	return got
}

func waitKey(t *testing.T, socket string) Key {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		listed := rpc(t, socket, `{"jsonrpc":"2.0","id":9,"method":"listKeys"}`)
		var body struct {
			Result struct {
				Keys []Key `json:"keys"`
			} `json:"result"`
		}
		if err := json.Unmarshal(listed, &body); err != nil {
			t.Fatal(err)
		}
		if len(body.Result.Keys) > 0 {
			return body.Result.Keys[0]
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out waiting for key")
	return Key{}
}

func waitFile(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", path)
}

func dialUnix(t *testing.T, path string) net.Conn {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	var last error
	for time.Now().Before(deadline) {
		conn, err := net.Dial("unix", path)
		if err == nil {
			return conn
		}
		last = err
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("dial %s: %v", path, last)
	return nil
}

func publicFromLine(t *testing.T, line string) ed25519.PublicKey {
	t.Helper()
	fields := strings.Fields(line)
	if len(fields) < 2 {
		t.Fatalf("public %q", line)
	}
	blob, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := parseString(blob)
	if !ok {
		t.Fatal("type")
	}
	raw, _, ok := parseBytes(rest)
	if !ok || len(raw) != ed25519.PublicKeySize {
		t.Fatal("raw pub")
	}
	return ed25519.PublicKey(raw)
}

func afterString(b []byte) int {
	if len(b) < 4 {
		return 0
	}
	n := binary.BigEndian.Uint32(b[:4])
	return 4 + int(n)
}
