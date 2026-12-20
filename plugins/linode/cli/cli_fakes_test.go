//go:build fakes

package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	inetfake "github.com/dlebee/credential-vault/core/fakes/internet"
)

func TestStandinAgainstFakeLinode(t *testing.T) {
	cfg := signedInFakeLinode(t, inetfake.Config{})
	st := rpcStatus(t, cfg.ControlSocket, "status")
	if !st.SignedIn || st.Email != inetfake.LinodeAccountEmail {
		t.Fatalf("status %+v", st)
	}
	if len(st.Clusters) != 1 || st.Clusters[0].Label != inetfake.LinodeClusterName {
		t.Fatalf("clusters %+v", st.Clusters)
	}
	raw := fmt.Sprintf("%+v", st)
	if strings.Contains(raw, inetfake.DefaultLinodeToken) {
		t.Fatal("token in status")
	}
}

// A token that signs in but has no Kubernetes scope gets 401 on LKE. Linode
// is still signed in; it lists no clusters and says why, plainly.
func TestTokenWithoutKubernetesAccess(t *testing.T) {
	cfg := signedInFakeLinode(t, inetfake.Config{LinodeNoLKE: true})
	st := rpcStatus(t, cfg.ControlSocket, "status")
	if !st.SignedIn || st.Email != inetfake.LinodeAccountEmail {
		t.Fatalf("status %+v", st)
	}
	if st.Error != "" || len(st.Clusters) != 0 || st.ClustersNote != noLKEAccess {
		t.Fatalf("status error=%q clusters=%v note=%q", st.Error, st.Clusters, st.ClustersNote)
	}
	list, err := cfg.clusterList(context.Background())
	if err != nil {
		t.Fatalf("cluster-list: %v", err)
	}
	if !list.SignedIn || len(list.Clusters) != 0 || list.Note != noLKEAccess {
		t.Fatalf("cluster-list %+v", list)
	}
	if _, err := cfg.kubeconfig(context.Background(), inetfake.LinodeClusterID); err == nil || err.Error() != noLKEAccess {
		t.Fatalf("kubeconfig err %v", err)
	}
}

// signedInFakeLinode runs the daemon with the stand-in linode-cli against
// the fake Linode API and signs in with the fake's token.
func signedInFakeLinode(t *testing.T, icfg inetfake.Config) *config {
	t.Helper()
	inet, err := inetfake.Start(icfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = inet.Close() })

	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, inet.CACertPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	proxy := startConnectProxy(t, inet)

	standin := buildStandin(t)
	dir := t.TempDir()
	cfg := &config{
		Vault:         "prod",
		ControlSocket: filepath.Join(dir, "c.sock"),
		SecretSocket:  filepath.Join(dir, "s.sock"),
		StateDir:      filepath.Join(dir, "state"),
		Runner:        execRunner{bin: standin},
		Getenv: func(k string) string {
			switch k {
			case "PATH":
				return os.Getenv("PATH")
			case "HTTPS_PROXY":
				return proxy
			case "SSL_CERT_FILE":
				return caFile
			case "CV_LINODE_STANDIN_NET":
				return "1"
			default:
				return ""
			}
		},
		Now: time.Now,
	}
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- serve(ctx, cfg) }()
	waitFile(t, cfg.ControlSocket)
	waitFile(t, cfg.SecretSocket)
	t.Cleanup(func() { stopDaemon(t, cancel, errc) })

	deliverSecret(t, cfg.SecretSocket, []byte(inetfake.DefaultLinodeToken))
	return cfg
}

func startConnectProxy(t *testing.T, inet *inetfake.Internet) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handleConnect(c, inet)
		}
	}()
	return "http://" + ln.Addr().String()
}

func handleConnect(c net.Conn, inet *inetfake.Internet) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	if req.Method != http.MethodConnect {
		_, _ = io.WriteString(c, "HTTP/1.1 405 Method Not Allowed\r\n\r\n")
		return
	}
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	up, err := inet.DialContext(context.Background(), "tcp", host)
	if err != nil {
		_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	defer up.Close()
	if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if n := br.Buffered(); n > 0 {
		buf := make([]byte, n)
		_, _ = io.ReadFull(br, buf)
		_, _ = up.Write(buf)
	}
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, c); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, up); done <- struct{}{} }()
	<-done
}
