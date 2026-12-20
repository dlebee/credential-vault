//go:build fakes

package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	inetfake "github.com/dlebee/credential-vault/core/fakes/internet"
)

func TestProxyFakeAKS(t *testing.T) {
	inet, err := inetfake.Start(inetfake.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = inet.Close() })

	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = proxyLn.Close() })
	go serveConnectProxy(proxyLn, inet)

	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, inet.CACertPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HTTPS_PROXY", "http://"+proxyLn.Addr().String())
	t.Setenv("SSL_CERT_FILE", caFile)

	kube := fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
- name: aks-prod
  cluster:
    certificate-authority-data: %s
    server: https://%s
users:
- name: aks-prod
  user:
    token: %s
contexts:
- name: aks-prod
  context:
    cluster: aks-prod
    user: aks-prod
current-context: aks-prod
`, base64.StdEncoding.EncodeToString(inet.CACertPEM()), inetfake.AKSHost, inetfake.DefaultAKSToken)

	cfg, cancel, errc := startDaemon(t, "prod", &fakeRunner{bins: map[string]bool{"kubectl": true}})
	defer stopDaemon(t, cancel, errc)
	conn := dialUnix(t, cfg.ControlSocket)
	defer conn.Close()
	rpc(t, conn, 1, "importKubeconfig", map[string]any{
		"contentBase64": encodeExport(kube),
		"name":          "aks-prod",
	})
	_ = waitNote(t, conn, "importDone")

	client := unixHTTPClient(cfg.KubeSocket)
	resp, err := client.Get("http://kubed/aks-prod/api/v1/namespaces")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), "default") {
		t.Fatalf("status %d body %s", resp.StatusCode, body)
	}
}

func serveConnectProxy(ln net.Listener, inet *inetfake.Internet) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			buf := make([]byte, 0, 256)
			tmp := make([]byte, 128)
			for {
				n, err := c.Read(tmp)
				if n > 0 {
					buf = append(buf, tmp[:n]...)
					if i := strings.Index(string(buf), "\r\n\r\n"); i >= 0 {
						head := string(buf[:i])
						host := connectHost(head)
						up, err := inet.DialContext(context.Background(), "tcp", host)
						if err != nil {
							_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
							return
						}
						defer up.Close()
						_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
						go func() { _, _ = io.Copy(up, c) }()
						_, _ = io.Copy(c, up)
						return
					}
				}
				if err != nil {
					return
				}
			}
		}(conn)
	}
}

func connectHost(head string) string {
	for _, line := range strings.Split(head, "\r\n") {
		if strings.HasPrefix(line, "CONNECT ") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				return fields[1]
			}
		}
	}
	return ""
}
