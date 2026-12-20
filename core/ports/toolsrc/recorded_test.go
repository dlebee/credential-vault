package toolsrc

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRecordedPyPISkipsBeta(t *testing.T) {
	t.Parallel()
	body, err := os.ReadFile(filepath.Join("testdata", "pypi-linode-cli.json"))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/pypi/linode-cli/json" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	p := &PyPI{BaseURL: srv.URL, Project: "linode-cli"}
	vers, err := p.Versions(context.Background(), "linode-cli")
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range vers {
		if v == "1.0.0b0" {
			t.Fatal("PEP 440 pre-release leaked into the version list")
		}
	}
	rng, err := ParseRange(">=5.71 <6")
	if err != nil {
		t.Fatal(err)
	}
	best, err := rng.Highest(vers)
	if err != nil {
		t.Fatal(err)
	}
	if best != "5.72.0" {
		t.Fatalf("highest = %s, want 5.72.0", best)
	}
}

func TestRecordedGitHubPatterns(t *testing.T) {
	t.Parallel()
	cases := []struct {
		file, owner, repo, tool, asset, sum, version string
	}{
		{"github-gh-releases.json", "cli", "cli", "gh", "gh_{version}_linux_{arch}.tar.gz", "gh_{version}_checksums.txt", "2.108.0"},
		{"github-doctl-releases.json", "digitalocean", "doctl", "doctl", "doctl-{version}-linux-{arch}.tar.gz", "doctl-{version}-checksums.sha256", "2.19.0"},
		{"github-kubelogin-releases.json", "Azure", "kubelogin", "kubelogin", "kubelogin-linux-{arch}.zip", "kubelogin-linux-{arch}.zip.sha256", "0.2.23"},
	}
	for _, tc := range cases {
		t.Run(tc.tool, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("testdata", tc.file))
			if err != nil {
				t.Fatal(err)
			}
			var rels []ghRelease
			if err := json.Unmarshal(raw, &rels); err != nil {
				t.Fatal(err)
			}
			g := &GitHub{Owner: tc.owner, Repo: tc.repo, AssetPattern: tc.asset, ChecksumPattern: tc.sum}
			vers, err := versionsFrom(g, rels)
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, v := range vers {
				if v == tc.version {
					found = true
				}
			}
			if !found {
				t.Fatalf("versions %v missing %s", vers, tc.version)
			}
			asset := expandPattern(tc.asset, tc.tool, tc.version, "v"+tc.version, "arm64")
			sum := expandPattern(tc.sum, tc.tool, tc.version, "v"+tc.version, "arm64")
			var rel *ghRelease
			for i := range rels {
				if g.canonTag(rels[i].TagName) == tc.version {
					rel = &rels[i]
					break
				}
			}
			if rel == nil {
				t.Fatal("release missing")
			}
			assets, err := matchAssets(rel.Assets, asset)
			if err != nil || len(assets) != 1 {
				t.Fatalf("asset %s: %v %#v", asset, err, assets)
			}
			sums, err := matchAssets(rel.Assets, sum)
			if err != nil || len(sums) != 1 {
				t.Fatalf("checksum %s: %v %#v", sum, err, sums)
			}
		})
	}
}

func versionsFrom(g *GitHub, rels []ghRelease) ([]string, error) {
	var out []string
	for _, rel := range rels {
		if rel.Draft {
			continue
		}
		v := g.canonTag(rel.TagName)
		if _, err := parseVersion(v); err != nil {
			continue
		}
		out = append(out, v)
	}
	return out, nil
}

func TestRecordedAZL3Primary(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile(filepath.Join("testdata", "primary-ms-oss-aarch64.xml"))
	if err != nil {
		t.Fatal(err)
	}
	pkgs, err := parsePrimary(raw, "azure-cli", "ms-oss", "aarch64")
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) == 0 {
		t.Fatal("no azure-cli packages")
	}
	found := false
	for _, p := range pkgs {
		if p.Ver == "2.94.1" || strings.HasPrefix(p.Ver, "2.9") {
			found = true
		}
		if p.SHA256 == "" || p.Href == "" {
			t.Fatalf("incomplete package %#v", p)
		}
	}
	if !found {
		t.Fatalf("packages %#v", pkgs)
	}
	base, err := os.ReadFile(filepath.Join("testdata", "primary-base-aarch64.xml"))
	if err != nil {
		t.Fatal(err)
	}
	git, err := parsePrimary(base, "git", "base", "aarch64")
	if err != nil {
		t.Fatal(err)
	}
	if len(git) == 0 {
		t.Fatal("no git packages")
	}
}

func TestRecordedChecksumFiles(t *testing.T) {
	t.Parallel()
	gh, err := os.ReadFile(filepath.Join("testdata", "gh_2.108.0_checksums.txt"))
	if err != nil {
		t.Fatal(err)
	}
	named, bare, err := parseSumFile(string(gh))
	if err != nil {
		t.Fatal(err)
	}
	hash, err := lookupSum(named, bare, "gh_2.108.0_linux_arm64.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	if hash != "46bb1b078dc84ce817b6a14dc1eeb3e1d7c7e6c16f61a84b73ed8a2f4466df02" {
		t.Fatalf("gh arm64 hash %s", hash)
	}
	doctl, err := os.ReadFile(filepath.Join("testdata", "doctl-2.19.0-checksums.sha256"))
	if err != nil {
		t.Fatal(err)
	}
	named, bare, err = parseSumFile(string(doctl))
	if err != nil {
		t.Fatal(err)
	}
	hash, err = lookupSum(named, bare, "doctl-2.19.0-linux-arm64.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	if hash != "5c3ed193c8ad4ac85f6e80de1b756511183ea6e0a7f8af66dbfc1465c911c162" {
		t.Fatalf("doctl arm64 hash %s", hash)
	}
	kube, err := os.ReadFile(filepath.Join("testdata", "kubelogin-linux-arm64.zip.sha256"))
	if err != nil {
		t.Fatal(err)
	}
	named, bare, err = parseSumFile(string(kube))
	if err != nil {
		t.Fatal(err)
	}
	hash, err = lookupSum(named, bare, "kubelogin-linux-arm64.zip")
	if err != nil {
		t.Fatal(err)
	}
	if hash != "b3c0bcf4b6aa87a6347dafb95049c8a28ca133ff0d2dbb384439511dbc151319" {
		t.Fatalf("kubelogin hash %s", hash)
	}
}

func TestAZL3LocateFromTestdata(t *testing.T) {
	t.Parallel()
	repomd := `<?xml version="1.0"?><repomd><data type="primary"><location href="repodata/primary.xml"/></data></repomd>`
	primary, err := os.ReadFile(filepath.Join("testdata", "primary-ms-oss-aarch64.xml"))
	if err != nil {
		t.Fatal(err)
	}
	basePrim, err := os.ReadFile(filepath.Join("testdata", "primary-base-aarch64.xml"))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/repodata/repomd.xml"):
			_, _ = w.Write([]byte(repomd))
		case strings.Contains(r.URL.Path, "/ms-oss/") && strings.HasSuffix(r.URL.Path, "/repodata/primary.xml"):
			_, _ = w.Write(primary)
		case strings.Contains(r.URL.Path, "/base/") && strings.HasSuffix(r.URL.Path, "/repodata/primary.xml"):
			_, _ = w.Write(basePrim)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	a := &AZL3{BaseURL: srv.URL, Package: "azure-cli"}
	vers, err := a.Versions(context.Background(), "az")
	if err != nil {
		t.Fatal(err)
	}
	if len(vers) == 0 {
		t.Fatal("no versions")
	}
}
