//go:build fakes

package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	inetfake "github.com/dlebee/credential-vault/core/fakes/internet"
)

func TestDeviceLoginFakeInternet(t *testing.T) {
	standin := buildStandin(t)
	inet, err := inetfake.Start(inetfake.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = inet.Close() })

	cfg := testConfig(t, standin, "https://github.com")
	cfg.PollWait = 20 * time.Millisecond
	cfg.HTTP = &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				host, _, err := net.SplitHostPort(addr)
				if err != nil {
					host = addr
				}
				return inet.DialContext(ctx, network, net.JoinHostPort(host, "443"))
			},
			TLSClientConfig: &tls.Config{RootCAs: inet.CertPool(), MinVersion: tls.VersionTLS12},
		},
	}

	cfgSock, cancel, errc := startDaemon(t, cfg)
	defer stopDaemon(t, cancel, errc)
	conn := dialUnix(t, cfgSock.ControlSocket)
	defer conn.Close()

	login := rpcCall(t, conn, 1, "login", nil)
	loginObj, _ := login["login"].(map[string]any)
	if loginObj["code"] != inetfake.GitHubUserCode {
		t.Fatalf("login %+v", login)
	}
	for _, k := range []string{"expiresAt", "nextCheckAt"} {
		if v, _ := loginObj[k].(string); v == "" {
			t.Fatalf("login has no %s: %+v", k, loginObj)
		}
	}
	if every, _ := loginObj["every"].(float64); every < 1 {
		t.Fatalf("login has no check interval: %+v", loginObj)
	}

	st := rpcCall(t, conn, 2, "status", nil)
	if st["signedIn"] == true {
		t.Fatal("signed in while pending")
	}

	if err := inet.ApproveGitHub(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		st = rpcCall(t, conn, 3, "status", nil)
		if st["signedIn"] == true {
			raw, _ := json.Marshal(st)
			if strings.Contains(string(raw), inetfake.DefaultGitHubToken) {
				t.Fatal("token leaked into status")
			}
			tok := rpcCall(t, conn, 4, callGitCredential, map[string]string{"host": "github.com"})
			if tok["token"] != inetfake.DefaultGitHubToken {
				t.Fatalf("git-credential %+v", tok)
			}
			// The daemon pushed loginChanged when the sign-in ended, so the
			// page redraws without a Refresh.
			for i := 0; i < 100 && loginNotes.Load() == 0; i++ {
				_ = rpcCall(t, conn, 50+i, "status", nil)
				time.Sleep(10 * time.Millisecond)
			}
			if loginNotes.Load() == 0 {
				t.Fatal("no loginChanged notification after sign-in")
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("fake internet login did not complete: %+v", st)
}
