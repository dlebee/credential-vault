//go:build fakes

package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	inetfake "github.com/dlebee/credential-vault/core/fakes/internet"
)

func TestStandinAgainstFakeDigitalOcean(t *testing.T) {
	inet, err := inetfake.Start(inetfake.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = inet.Close() })

	dir := shortTemp(t)
	caFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, inet.CACertPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	proxy := startConnectProxy(t, inet)
	t.Setenv("HTTPS_PROXY", proxy)
	t.Setenv("HTTP_PROXY", proxy)
	t.Setenv("SSL_CERT_FILE", caFile)
	t.Setenv("CV_DOCTL_CANNED", "")

	standin := buildStandin(t)
	cfg, cancel, errc := startDaemon(t, standin, false)
	defer stopDaemon(t, cancel, errc)

	token := []byte(inetfake.DefaultDigitalOceanToken)
	conn := dialUnix(t, cfg.ControlSocket)
	defer conn.Close()
	deliverSecret(t, cfg.SecretSocket, token)
	st := waitStatus(t, conn, func(st Status) bool { return st.SignedIn && !st.SigningIn })
	if !st.SignedIn || st.Email != inetfake.DOAccountEmail {
		t.Fatalf("status %+v", st)
	}
	if len(st.Clusters) != 1 || st.Clusters[0].Name != inetfake.DOClusterName {
		t.Fatalf("clusters %+v", st.Clusters)
	}
	if st.Clusters[0].Region != inetfake.DORegion || st.Clusters[0].Version != inetfake.DOVersion {
		t.Fatalf("cluster %+v", st.Clusters[0])
	}
}

func startConnectProxy(t *testing.T, inet *inetfake.Internet) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "connect only", http.StatusMethodNotAllowed)
			return
		}
		up, err := inet.DialContext(r.Context(), "tcp", r.Host)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			up.Close()
			http.Error(w, "hijack", http.StatusInternalServerError)
			return
		}
		conn, _, err := hj.Hijack()
		if err != nil {
			up.Close()
			return
		}
		_, _ = conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		go func() {
			_, _ = io.Copy(up, conn)
			_ = up.Close()
			_ = conn.Close()
		}()
		_, _ = io.Copy(conn, up)
		_ = up.Close()
		_ = conn.Close()
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	return "http://" + ln.Addr().String()
}
