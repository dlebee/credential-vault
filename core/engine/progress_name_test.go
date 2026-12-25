package engine

import (
	"net/http"
	"net/url"
	"testing"
)

func TestFileName(t *testing.T) {
	for _, c := range []struct{ url, disposition, want string }{
		{"https://x.example/a/kubectl-1.2.tar.gz?x=1", "", "kubectl-1.2.tar.gz"},
		{"https://blob.example/1/bb4ae561-86aa-4d11-80e8-01244a214b57", "attachment; filename=tools.tar.zst", "tools.tar.zst"},
		{"https://blob.example/1/bb4ae561-86aa-4d11-80e8-01244a214b57", "", ""},
		{"https://x.example/a", `attachment; filename="../../b.rpm"`, "b.rpm"},
	} {
		u, _ := url.Parse(c.url)
		got := fileName(&http.Response{Header: http.Header{"Content-Disposition": {c.disposition}}}, &http.Request{URL: u})
		if got != c.want {
			t.Errorf("%s: %q, want %q", c.url, got, c.want)
		}
	}
}
