package releases

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

type tripper func(*http.Request) (*http.Response, error)

func (f tripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func answer(r *http.Request, status int, body string, h map[string]string) *http.Response {
	hdr := http.Header{}
	for k, v := range h {
		hdr.Set(k, v)
	}
	return &http.Response{StatusCode: status, Header: hdr, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body)), Request: r}
}

func usedUp(r *http.Request) *http.Response {
	reset := strconv.FormatInt(time.Now().Add(30*time.Minute).Unix(), 10)
	return answer(r, 403, "{}", map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": reset})
}

// api answers like api.github.com for acme/widgets with the given id. The
// release list has two pages, whose link names the repository by id.
func api(id int, seen *[]string) tripper {
	return func(r *http.Request) (*http.Response, error) {
		*seen = append(*seen, r.Method+" "+r.URL.String())
		switch r.URL.RequestURI() {
		case "/repos/acme/widgets":
			return answer(r, 200, `{"id":`+strconv.Itoa(id)+`,"full_name":"acme/widgets"}`, nil), nil
		case "/repos/acme/widgets/releases?per_page=100":
			return answer(r, 200, `[]`, map[string]string{"Link": `<https://api.github.com/repositories/1/releases?per_page=100&page=2>; rel="next"`}), nil
		case "/repositories/1/releases?per_page=100&page=2":
			return answer(r, 200, `[{"tag_name":"v1.0.0","immutable":true,"assets":[{"name":"a.bin","size":3,"state":"uploaded","browser_download_url":"https://github.com/a.bin"}]}]`, nil), nil
		}
		return answer(r, 404, "{}", nil), nil
	}
}

func githubWith(anonymous http.RoundTripper, routes ...http.RoundTripper) (*GitHub, *int) {
	asked := 0
	return &GitHub{
		Client:      &http.Client{Transport: anonymous},
		ExpectedIDs: map[string]int64{"acme/widgets": 1},
		SignedIn:    func() []http.RoundTripper { asked++; return routes },
	}, &asked
}

var widgets = Repo{Owner: "acme", Name: "widgets"}

func TestSignedInRouteIsNotUsedWhileAnonymousWorks(t *testing.T) {
	t.Parallel()
	var anon, vault []string
	g, asked := githubWith(api(1, &anon), api(1, &vault))
	if _, err := g.Get(context.Background(), widgets, "v1.0.0"); err != nil {
		t.Fatal(err)
	}
	if *asked != 0 || len(vault) != 0 || len(anon) != 3 {
		t.Fatalf("asked %d, vault %v, anonymous %v", *asked, vault, anon)
	}
	// Nor for a failure that is not the used-up allowance.
	for _, h := range []map[string]string{nil, {"Retry-After": "60"}} {
		g, asked = githubWith(tripper(func(r *http.Request) (*http.Response, error) { return answer(r, 403, "{}", h), nil }), api(1, &vault))
		_, err := g.Get(context.Background(), widgets, "v1.0.0")
		if err == nil || *asked != 0 || len(vault) != 0 || strings.Contains(err.Error(), "open a vault") {
			t.Fatalf("%v: asked %d, vault %v: %v", h, *asked, vault, err)
		}
	}
}

func TestSignedInRouteWhenRateLimited(t *testing.T) {
	t.Parallel()
	var tried, vault []string
	notSignedIn := tripper(func(r *http.Request) (*http.Response, error) {
		tried = append(tried, r.URL.Path)
		return answer(r, 401, "{}", nil), nil
	})
	gone := tripper(func(*http.Request) (*http.Response, error) { return nil, errors.New("no socket") })
	limited := 0
	anon := tripper(func(r *http.Request) (*http.Response, error) { limited++; return usedUp(r), nil })
	g, _ := githubWith(anon, gone, notSignedIn, api(1, &vault))
	rel, err := g.Get(context.Background(), widgets, "v1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if rel.RepoID != 1 || !rel.Immutable || len(rel.Assets) != 1 || limited != 3 || len(vault) != 3 || len(tried) != 3 {
		t.Fatalf("release %+v, limited %d, vault %v, tried %v", rel, limited, vault, tried)
	}
	// The files are still downloaded without it.
	if _, err := g.Open(context.Background(), rel.Assets[0]); err == nil || len(vault) != 3 {
		t.Fatalf("download: vault %v: %v", vault, err)
	}
}

// A lookup is several requests. Each one falls back by itself, so it still
// works when the allowance runs out after the first or the second.
func TestAllowanceRunsOutDuringALookup(t *testing.T) {
	t.Parallel()
	for left := range 4 {
		var anon, vault []string
		answers := api(1, &anon)
		n := 0
		g, _ := githubWith(tripper(func(r *http.Request) (*http.Response, error) {
			if n++; n > left {
				return usedUp(r), nil
			}
			return answers(r)
		}), api(1, &vault))
		rel, err := g.Get(context.Background(), widgets, "v1.0.0")
		if err != nil || rel.Tag != "v1.0.0" || len(anon) != left || len(vault) != 3-left {
			t.Fatalf("%d left: %+v, anonymous %v, vault %v: %v", left, rel, anon, vault, err)
		}
	}
}

func TestRateLimitedWithNoVault(t *testing.T) {
	t.Parallel()
	limited := tripper(func(r *http.Request) (*http.Response, error) { return usedUp(r), nil })
	g, asked := githubWith(limited)
	_, err := g.Latest(context.Background(), widgets)
	var limit *RateLimitError
	if !errors.As(err, &limit) || *asked != 1 {
		t.Fatalf("asked %d: %v", *asked, err)
	}
	if got := limit.Error(); !strings.Contains(got, "Try again after ") || !strings.Contains(got, "M. To use your own, higher limit, add the GitHub CLI plugin to a vault") {
		t.Fatal(got)
	}
}

func TestSignedInRouteKeepsTheChecks(t *testing.T) {
	t.Parallel()
	limited := tripper(func(r *http.Request) (*http.Response, error) { return usedUp(r), nil })
	var vault []string
	g, _ := githubWith(limited, api(2, &vault))
	if _, err := g.Get(context.Background(), widgets, "v1.0.0"); !errors.Is(err, ErrRepoID) {
		t.Fatalf("other repository id: %v", err)
	}
	// A redirect out of the release lookups is not followed.
	var asked []string
	g, _ = githubWith(limited, tripper(func(r *http.Request) (*http.Response, error) {
		asked = append(asked, r.URL.Path)
		return answer(r, 302, "", map[string]string{"Location": "https://api.github.com/user"}), nil
	}))
	if _, err := g.Get(context.Background(), widgets, "v1.0.0"); err == nil || len(asked) != 1 {
		t.Fatalf("redirect: asked %v: %v", asked, err)
	}
	// Any server but api.github.com stays anonymous.
	g, n := githubWith(limited, api(1, &vault))
	g.BaseURL = "https://api.example.test"
	if _, err := g.Get(context.Background(), widgets, "v1.0.0"); err == nil || *n != 0 {
		t.Fatalf("other server: asked %d: %v", *n, err)
	}
}

func TestSignedInOnlyPassesReleaseLookups(t *testing.T) {
	t.Parallel()
	passed := 0
	rt := signedInOnly{tripper(func(r *http.Request) (*http.Response, error) { passed++; return answer(r, 200, "", nil), nil })}
	for _, tc := range []struct {
		method, url string
		ok          bool
	}{
		{"GET", "https://api.github.com/repos/acme/widgets", true},
		{"GET", "https://api.github.com/repos/acme/widgets/releases?per_page=100", true},
		{"GET", "https://api.github.com/repositories/1", true},
		{"POST", "https://api.github.com/repos/acme/widgets/releases", false},
		{"GET", "https://api.github.com/repos/acme/widgets/actions/secrets", false},
		{"GET", "https://api.github.com/user", false},
		{"GET", "https://github.com/repos/acme/widgets", false},
		{"GET", "http://api.github.com/repos/acme/widgets", false},
	} {
		req, _ := http.NewRequest(tc.method, tc.url, nil)
		before := passed
		_, err := rt.RoundTrip(req)
		if (err == nil) != tc.ok || (passed > before) != tc.ok {
			t.Errorf("%s %s: %v", tc.method, tc.url, err)
		}
	}
}
