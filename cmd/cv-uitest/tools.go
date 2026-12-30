//go:build fakes

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"

	"github.com/dlebee/credential-vault/core/fakes/kevaso"
	toolfake "github.com/dlebee/credential-vault/core/fakes/toolsrc"
	"github.com/dlebee/credential-vault/core/ports/toolsrc"
)

type toolServers struct {
	kube *httptest.Server
	gh   *httptest.Server
	py   *httptest.Server
}

func (t *toolServers) Close() {
	if t == nil {
		return
	}
	if t.kube != nil {
		t.kube.Close()
	}
	if t.gh != nil {
		t.gh.Close()
	}
	if t.py != nil {
		t.py.Close()
	}
}

func (t *toolServers) resolver() *toolsrc.Resolver {
	return &toolsrc.Resolver{
		KubeBase:  t.kube.URL,
		GitHubAPI: t.gh.URL,
		PyPIBase:  t.py.URL,
	}
}

func startToolServers() (*toolServers, error) {
	arch := runtime.GOARCH
	kube, err := toolfake.NewKubernetes([]toolfake.KubeBinary{
		{Version: "1.39.2", Arch: "arm64", Body: []byte("kubectl-standin-arm64")},
		{Version: "1.39.2", Arch: "amd64", Body: []byte("kubectl-standin-amd64")},
	})
	if err != nil {
		return nil, fmt.Errorf("cv-uitest: fake kubectl: %w", err)
	}
	py, err := toolfake.NewPyPI("linode-cli", []toolfake.PyDist{{
		Version:  "5.71.0",
		Filename: "linode_cli-5.71.0-py3-none-any.whl",
		Body:     []byte("linode-cli-wheel"),
	}})
	if err != nil {
		kube.Close()
		return nil, fmt.Errorf("cv-uitest: fake pypi: %w", err)
	}
	gh := newMultiGitHubTools(arch)
	return &toolServers{kube: kube, gh: gh, py: py}, nil
}

type ghToolRepo struct {
	owner, repo, tag, tool, version string
	body                            []byte
	assets                          []string // empty: named as most projects do
}

func (r ghToolRepo) files() []string {
	if len(r.assets) > 0 {
		return r.assets
	}
	var names []string
	for _, a := range []string{"arm64", "amd64"} {
		names = append(names, fmt.Sprintf("%s_%s_linux_%s.tar.gz", r.tool, r.version, a))
	}
	return names
}

func newMultiGitHubTools(arch string) *httptest.Server {
	_ = arch
	repos := []ghToolRepo{
		{owner: "Azure", repo: "azure-cli", tag: "v2.94.1", tool: "az", version: "2.94.1", body: []byte("az-standin-bytes")},
		{owner: "Azure", repo: "kubelogin", tag: "v0.2.22", tool: "kubelogin", version: "0.2.22", body: []byte("kubelogin-bytes")},
		{owner: "cli", repo: "cli", tag: "v2.108.0", tool: "gh", version: "2.108.0", body: []byte("gh-standin-bytes")},
		{owner: "git", repo: "git", tag: "v2.47.1", tool: "git", version: "2.47.1", body: []byte("git-standin-bytes")},
		{owner: "digitalocean", repo: "doctl", tag: "v2.62.0", tool: "doctl", version: "2.62.0", body: []byte("doctl-standin-bytes")},
		{owner: "dlebee", repo: "kevaso", tag: "v" + kevaso.Version, tool: "kvo", version: kevaso.Version, body: []byte("kvo-standin-bytes"), assets: kevaso.Assets()},
	}
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		for _, repo := range repos {
			list := "/repos/" + repo.owner + "/" + repo.repo + "/releases"
			if r.URL.Path == list {
				writeToolReleaseList(w, srv.URL, repo)
				return
			}
			prefix := list + "/download/" + repo.tag + "/"
			if strings.HasPrefix(r.URL.Path, prefix) {
				name := strings.TrimPrefix(r.URL.Path, prefix)
				serveToolAsset(w, repo, name)
				return
			}
		}
		http.NotFound(w, r)
	}))
	return srv
}

func writeToolReleaseList(w http.ResponseWriter, base string, repo ghToolRepo) {
	assets := []map[string]any{}
	var sums strings.Builder
	for _, name := range repo.files() {
		sum := sha256.Sum256(repo.body)
		fmt.Fprintf(&sums, "%s  %s\n", hex.EncodeToString(sum[:]), name)
		assets = append(assets, map[string]any{
			"name":                 name,
			"browser_download_url": base + "/repos/" + repo.owner + "/" + repo.repo + "/releases/download/" + repo.tag + "/" + name,
			"size":                 len(repo.body),
		})
	}
	sumBody := []byte(sums.String())
	assets = append(assets, map[string]any{
		"name":                 "SHA256SUMS",
		"browser_download_url": base + "/repos/" + repo.owner + "/" + repo.repo + "/releases/download/" + repo.tag + "/SHA256SUMS",
		"size":                 len(sumBody),
	})
	_ = json.NewEncoder(w).Encode([]map[string]any{{
		"tag_name":   repo.tag,
		"draft":      false,
		"prerelease": false,
		"assets":     assets,
	}})
}

func serveToolAsset(w http.ResponseWriter, repo ghToolRepo, name string) {
	if name == "SHA256SUMS" {
		var sums strings.Builder
		for _, n := range repo.files() {
			sum := sha256.Sum256(repo.body)
			fmt.Fprintf(&sums, "%s  %s\n", hex.EncodeToString(sum[:]), n)
		}
		_, _ = w.Write([]byte(sums.String()))
		return
	}
	for _, n := range repo.files() {
		if name == n {
			_, _ = w.Write(repo.body)
			return
		}
	}
	http.NotFound(w, nil)
}
