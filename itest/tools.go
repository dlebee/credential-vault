//go:build fakes

package itest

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
)

type toolRepo struct {
	owner, repo, tag, tool, version string
	body                            []byte
	extra                           []string
}

func startToolServers() error {
	arch := runtime.GOARCH
	repos := []toolRepo{
		{owner: "Azure", repo: "azure-cli", tag: "v2.94.1", tool: "az", version: "2.94.1", body: []byte("az-standin-bytes")},
		{owner: "Azure", repo: "kubelogin", tag: "v0.2.22", tool: "kubelogin", version: "0.2.22", body: []byte("kubelogin-bytes")},
		{owner: "cli", repo: "cli", tag: "v2.108.0", tool: "gh", version: "2.108.0", body: []byte("gh-standin-bytes")},
		{owner: "git", repo: "git", tag: "v2.47.1", tool: "git", version: "2.47.1", body: []byte("git-standin-bytes"), extra: []string{"git"}},
		{owner: "digitalocean", repo: "doctl", tag: "v2.62.0", tool: "doctl", version: "2.62.0", body: []byte("doctl-standin-bytes")},
		{owner: "dlebee", repo: "kevaso", tag: "v" + kevaso.Version, tool: "kvo", version: kevaso.Version, body: []byte("kvo-standin-bytes"), extra: kevaso.Assets()},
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
				writeReleaseList(w, srv.URL, repo)
				return
			}
			prefix := list + "/download/" + repo.tag + "/"
			if strings.HasPrefix(r.URL.Path, prefix) {
				serveToolAsset(w, repo, strings.TrimPrefix(r.URL.Path, prefix))
				return
			}
		}
		http.NotFound(w, r)
	}))
	toolGitHub = srv.URL
	toolServers = append(toolServers, srv.Close)

	kube, err := toolfake.NewKubernetes([]toolfake.KubeBinary{{
		Version: "1.39.2",
		Arch:    arch,
		Body:    []byte("kubectl-standin"),
	}})
	if err != nil {
		return err
	}
	kubeBase = kube.URL
	toolServers = append(toolServers, kube.Close)

	py, err := toolfake.NewPyPI("linode-cli", []toolfake.PyDist{{
		Version:  "5.71.0",
		Filename: "linode_cli-5.71.0-py3-none-any.whl",
		Body:     []byte("linode-cli-wheel"),
	}})
	if err != nil {
		return err
	}
	pypiBase = py.URL
	toolServers = append(toolServers, py.Close)
	return nil
}

func writeReleaseList(w http.ResponseWriter, base string, repo toolRepo) {
	assets := []map[string]any{}
	for _, arch := range []string{"arm64", "amd64"} {
		name := fmt.Sprintf("%s_%s_linux_%s.tar.gz", repo.tool, repo.version, arch)
		assets = append(assets, map[string]any{
			"name":                 name,
			"browser_download_url": base + "/repos/" + repo.owner + "/" + repo.repo + "/releases/download/" + repo.tag + "/" + name,
			"size":                 len(repo.body),
		})
	}
	for _, name := range repo.extra {
		assets = append(assets, map[string]any{
			"name":                 name,
			"browser_download_url": base + "/repos/" + repo.owner + "/" + repo.repo + "/releases/download/" + repo.tag + "/" + name,
			"size":                 len(repo.body),
		})
	}
	sums := toolSums(repo)
	assets = append(assets, map[string]any{
		"name":                 "SHA256SUMS",
		"browser_download_url": base + "/repos/" + repo.owner + "/" + repo.repo + "/releases/download/" + repo.tag + "/SHA256SUMS",
		"size":                 len(sums),
	})
	_ = json.NewEncoder(w).Encode([]map[string]any{{
		"tag_name": repo.tag,
		"draft":    false,
		"assets":   assets,
	}})
}

func serveToolAsset(w http.ResponseWriter, repo toolRepo, name string) {
	if name == "SHA256SUMS" {
		_, _ = w.Write([]byte(toolSums(repo)))
		return
	}
	for _, arch := range []string{"arm64", "amd64"} {
		want := fmt.Sprintf("%s_%s_linux_%s.tar.gz", repo.tool, repo.version, arch)
		if name == want {
			_, _ = w.Write(repo.body)
			return
		}
	}
	for _, extra := range repo.extra {
		if name == extra {
			_, _ = w.Write(repo.body)
			return
		}
	}
	http.Error(w, "not found", http.StatusNotFound)
}

func toolSums(repo toolRepo) string {
	sum := sha256.Sum256(repo.body)
	hexSum := hex.EncodeToString(sum[:])
	var b strings.Builder
	for _, arch := range []string{"arm64", "amd64"} {
		fmt.Fprintf(&b, "%s  %s_%s_linux_%s.tar.gz\n", hexSum, repo.tool, repo.version, arch)
	}
	for _, extra := range repo.extra {
		fmt.Fprintf(&b, "%s  %s\n", hexSum, extra)
	}
	return b.String()
}
