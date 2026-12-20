package releases

import (
	"errors"
	"strings"
	"testing"
)

func TestCollectAndLatest(t *testing.T) {
	t.Parallel()
	git := Repo{Owner: "acme", Name: "plugins", Path: "plugins/git"}
	root := Repo{Owner: "acme", Name: "plugins"}
	rels := []ghRelease{
		{TagName: "v9.9.9", Draft: true},
		{TagName: "plugins/git/v0.1.0"},
		{TagName: "plugins/kubernetes/v0.4.0"},
		{TagName: "plugins/github/v9.0.0"},
		{TagName: "v5.0.0"},
		{TagName: "plugins/git/v0.2.0"},
		{TagName: "plugins/git/v0.3.0"},
		{TagName: "plugins/git/v0.4.0-rc.1"},
		{TagName: "nightly"},
		{TagName: "plugins/git/v1"},
	}

	cands, err := collect(git, rels)
	if err != nil {
		t.Fatal(err)
	}
	best, err := selectLatest(cands)
	if err != nil {
		t.Fatal(err)
	}
	if best.tag != "plugins/git/v0.4.0-rc.1" {
		t.Fatalf("git latest %s", best.tag)
	}

	cands, err = collect(root, rels)
	if err != nil {
		t.Fatal(err)
	}
	best, err = selectLatest(cands)
	if err != nil {
		t.Fatal(err)
	}
	if best.tag != "v5.0.0" {
		t.Fatalf("root latest %s", best.tag)
	}

	stable := []ghRelease{{TagName: "v1.2.0-rc.1"}, {TagName: "v1.2.0"}, {TagName: "v0.9.0"}}
	cands, err = collect(root, stable)
	if err != nil {
		t.Fatal(err)
	}
	best, err = selectLatest(cands)
	if err != nil {
		t.Fatal(err)
	}
	if best.tag != "v1.2.0" {
		t.Fatalf("stable latest %s", best.tag)
	}

	if _, err := selectLatest(nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("empty: %v", err)
	}
	dup := []ghRelease{{TagName: "v1.0.0"}, {TagName: "v1.0.0"}}
	if _, err := collect(root, dup); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("duplicate: %v", err)
	}
	tie := []ghRelease{{TagName: "v1.2.3+build.2"}, {TagName: "v1.2.3"}, {TagName: "v1.2.3+build.1"}}
	cands, err = collect(root, tie)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := selectLatest(cands); !errors.Is(err, ErrAmbiguous) {
		t.Fatalf("tie: %v", err)
	}
}

func TestMatchTag(t *testing.T) {
	t.Parallel()
	tests := []struct {
		path string
		tag  string
		ver  string
		ok   bool
	}{
		{tag: "v1.2.3", ver: "1.2.3", ok: true},
		{tag: "v1.2.3-rc.1", ver: "1.2.3-rc.1", ok: true},
		{tag: "v1.2.3+build.1", ver: "1.2.3+build.1", ok: true},
		{tag: "v1.2", ok: false},
		{tag: "V1.2.3", ok: false},
		{tag: "plugins/git/v1.2.3", ok: false},
		{tag: "nightly", ok: false},
		{path: "plugins/git", tag: "plugins/git/v0.3.0", ver: "0.3.0", ok: true},
		{path: "plugins/git", tag: "plugins/github/v9.0.0", ok: false},
		{path: "plugins/git", tag: "v0.3.0", ok: false},
		{path: "plugins/git", tag: "plugins/git/v0.3.0/extra", ok: false},
		{path: "plugin", tag: "plugins/v1.0.0", ok: false},
	}
	for _, tt := range tests {
		t.Run(tt.path+" "+tt.tag, func(t *testing.T) {
			t.Parallel()
			got, ok := matchTag(tagPrefix(Repo{Path: tt.path}), tt.tag)
			if ok != tt.ok || got != tt.ver {
				t.Fatalf("matchTag(%q, %q) = %q, %v", tt.path, tt.tag, got, ok)
			}
		})
	}
}

func TestValidateRepo(t *testing.T) {
	t.Parallel()
	ok := []Repo{
		{Owner: "acme", Name: "widgets"},
		{Owner: "acme", Name: "cv-hello", Path: "plugins/git"},
	}
	for _, repo := range ok {
		if err := validateRepo(repo); err != nil {
			t.Fatalf("%+v: %v", repo, err)
		}
	}
	bad := []Repo{
		{Owner: "", Name: "widgets"},
		{Owner: "acme", Name: "widgets.git"},
		{Owner: "acme", Name: "widgets", Path: "/plugins"},
		{Owner: "acme", Name: "widgets", Path: "plugins/../git"},
		{Owner: "acme", Name: "widgets", Path: "plugins//git"},
		{Owner: "-acme", Name: "widgets"},
	}
	for _, repo := range bad {
		if err := validateRepo(repo); err == nil {
			t.Fatalf("accepted %+v", repo)
		}
	}
}
