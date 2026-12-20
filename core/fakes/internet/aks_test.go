//go:build fakes

package internet

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestAKSAPI(t *testing.T) {
	t.Parallel()
	n := start(t)
	c := n.Client()
	tests := []struct {
		name string
		url  string
		tok  string
		want int
		snip string
	}{
		{"api", "https://" + AKSHost + "/api", DefaultAKSToken, http.StatusOK, `"v1"`},
		{"namespaces", "https://" + AKSHost + "/api/v1/namespaces", DefaultAKSToken, http.StatusOK, AKSNamespace},
		{"pods", "https://" + AKSHost + "/api/v1/namespaces/" + AKSNamespace + "/pods", DefaultAKSToken, http.StatusOK, AKSPodName},
		{"system pods", "https://" + AKSHost + "/api/v1/namespaces/kube-system/pods", DefaultAKSToken, http.StatusOK, `"items":[]`},
		{"missing ns", "https://" + AKSHost + "/api/v1/namespaces/nope/pods", DefaultAKSToken, http.StatusNotFound, "NotFound"},
		{"wrong token", "https://" + AKSHost + "/api", "wrong", http.StatusUnauthorized, "Unauthorized"},
		{"no token", "https://" + AKSHost + "/api/v1/namespaces", "", http.StatusUnauthorized, "Unauthorized"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, _, body := doReq(t, c, http.MethodGet, tt.url, tt.tok, "", nil)
			if code != tt.want || !strings.Contains(string(body), tt.snip) {
				t.Fatalf("status %d body %s", code, body)
			}
			if tt.name == "pods" && !strings.Contains(string(body), `"phase":"Running"`) {
				t.Fatalf("pod body %s", body)
			}
			if tt.name == "namespaces" && !strings.Contains(string(body), "kube-system") {
				t.Fatalf("namespaces %s", body)
			}
		})
	}
}

func TestAKSWatch(t *testing.T) {
	t.Parallel()
	n := start(t)
	c := n.Client()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+AKSHost+"/api/v1/namespaces/"+AKSNamespace+"/pods?watch=true", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+DefaultAKSToken)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	line, err := bufio.NewReader(resp.Body).ReadBytes('\n')
	if err != nil {
		t.Fatalf("read event: %v", err)
	}
	if !strings.Contains(string(line), `"type":"ADDED"`) || !strings.Contains(string(line), AKSPodName) {
		t.Fatalf("event %s", line)
	}
	cancel()
}

func TestAKSWatchCloseMidStream(t *testing.T) {
	t.Parallel()
	n := start(t)
	tests := []struct {
		name    string
		service string
	}{
		{"aks switch", ServiceAKS},
		{"all switch", ServiceAll},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := n.SetCloseMidStream(tt.service, true); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = n.SetCloseMidStream(tt.service, false) })
			c := n.Client()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+AKSHost+"/api/v1/namespaces/"+AKSNamespace+"/pods?watch=1", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+DefaultAKSToken)
			resp, err := c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err == nil || errors.Is(err, io.EOF) {
				t.Fatalf("stream ended cleanly (%v), body %s", err, body)
			}
			if !strings.Contains(string(body), `"type":"ADDED"`) {
				t.Fatalf("body %s err %v", body, err)
			}
		})
	}
}

func TestAKSSlow(t *testing.T) {
	t.Parallel()
	n := start(t)
	if err := n.SetDelay(ServiceAKS, 50*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	c := n.Client()
	startAt := time.Now()
	code, _, _ := doReq(t, c, http.MethodGet, "https://"+AKSHost+"/api", DefaultAKSToken, "", nil)
	if code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	if time.Since(startAt) < 50*time.Millisecond {
		t.Fatalf("took %s", time.Since(startAt))
	}
}
