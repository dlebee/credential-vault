//go:build fakes

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSecretWritesSink(t *testing.T) {
	dir := t.TempDir()
	sink := filepath.Join(dir, "secret.out")
	t.Setenv("CV_HELLO_TEST_SECRET_OUT", sink)
	cfg := config{
		Vault:         "prod",
		ControlSocket: filepath.Join(dir, "c.sock"),
		APISocket:     filepath.Join(dir, "a.sock"),
		SecretSocket:  filepath.Join(dir, "s.sock"),
		DataDir:       filepath.Join(dir, "data"),
		Now:           time.Now,
	}
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- serve(ctx, cfg) }()
	waitFile(t, cfg.ControlSocket)
	waitFile(t, cfg.APISocket)
	waitFile(t, cfg.SecretSocket)
	defer stopDaemon(t, cancel, errc)

	conn := dialUnix(t, cfg.SecretSocket)
	secret := []byte("s3cret-token")
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(secret)))
	if _, err := conn.Write(hdr[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(secret); err != nil {
		t.Fatal(err)
	}
	ack, err := bufio.NewReader(conn).ReadString('\n')
	conn.Close()
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(ack) != "ok" {
		t.Fatalf("ack %q", ack)
	}
	got, err := os.ReadFile(sink)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatalf("sink %q, want %q", got, secret)
	}
}
