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

func TestProxyFakeCluster(t *testing.T) {
	inet, err := inetfake.Start(inetfake.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = inet.Close() })

	routeUpstream(t, inetfake.AKSHost+":443", func() (net.Conn, error) {
		return inet.DialContext(context.Background(), "tcp", inetfake.AKSHost+":443")
	})
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, inet.CACertPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", caFile)

	kube := fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
- name: cloud-prod
  cluster:
    certificate-authority-data: %s
    server: https://%s
users:
- name: cloud-prod
  user:
    token: %s
contexts:
- name: cloud-prod
  context:
    cluster: cloud-prod
    user: cloud-prod
current-context: cloud-prod
`, base64.StdEncoding.EncodeToString(inet.CACertPEM()), inetfake.AKSHost, inetfake.DefaultAKSToken)

	cfg, cancel, errc := startDaemon(t, "prod", &fakeRunner{bins: map[string]bool{"kubectl": true}})
	defer stopDaemon(t, cancel, errc)
	conn := dialUnix(t, cfg.ControlSocket)
	defer conn.Close()
	rpc(t, conn, 1, "importKubeconfig", map[string]any{
		"contentBase64": encodeExport(kube),
		"name":          "cloud-prod",
	})
	_ = waitNote(t, conn, "importDone")
	approveUnchecked(t, conn)

	client := unixHTTPClient(cfg.KubeSocket)
	resp, err := client.Get("http://kubed/cloud-prod/api/v1/namespaces")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), "default") {
		t.Fatalf("status %d body %s", resp.StatusCode, body)
	}
}
