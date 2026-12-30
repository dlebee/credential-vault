//go:build fakes

package kevaso

import (
	"net/http/httptest"

	toolfake "github.com/dlebee/credential-vault/core/fakes/toolsrc"
)

// Version is the one the stand-in releases have.
const Version = "0.1.0-rc.31"

// Releases serves Kevaso's releases as GitHub does, with stand-ins for kvo and
// kvoadm.
func Releases() (*httptest.Server, error) {
	var assets []toolfake.GitAsset
	for _, name := range Assets() {
		assets = append(assets, toolfake.GitAsset{Name: name, Body: []byte(name)})
	}
	return toolfake.NewGitHub(toolfake.GitHubConfig{Owner: "dlebee", Repo: "kevaso", Releases: []toolfake.GitRelease{{Tag: "v" + Version, Assets: assets}}})
}

// Assets are the names of the tools' files in a release.
func Assets() (names []string) {
	for _, tool := range []string{"kvo", "kvoadm"} {
		for _, arch := range []string{"arm64", "amd64"} {
			names = append(names, tool+"-v"+Version+"-linux-"+arch+".tar.gz")
		}
	}
	return names
}
