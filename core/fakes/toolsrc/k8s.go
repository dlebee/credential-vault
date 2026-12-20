//go:build fakes

// Package toolsrc serves httptest copies of the tool sites the resolver reads:
// dl.k8s.io, a GitHub releases API, and the PyPI JSON API.
package toolsrc

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path"
	"strings"

	port "github.com/dlebee/credential-vault/core/ports/toolsrc"
)

// KubeBinary is one linux kubectl build on the fake dl.k8s.io.
type KubeBinary struct {
	// Version is the kubectl version, with or without a leading v.
	Version string
	// Arch is the Go arch name, such as "arm64".
	Arch string
	// Body is the file bytes.
	Body []byte
	// Sum is the hex digest published in the .sha256 file. Empty publishes
	// the SHA-256 of Body. A digest that is not the hash of Body is the
	// wrong-checksum case.
	Sum string
	// MissingSum makes the .sha256 URL return 404.
	MissingSum bool
	// BareSum publishes the digest alone. Otherwise the file is
	// "<digest>  kubectl", which is what sha256sum writes.
	BareSum bool
}

// NewKubernetes serves stable.txt, stable-<minor>.txt, and
// /release/v<version>/bin/linux/<arch>/kubectl plus its .sha256.
// stable.txt is the highest version. Each stable-<minor>.txt is the highest
// patch of that minor. A minor that was not provided returns 404.
func NewKubernetes(bins []KubeBinary) (*httptest.Server, error) {
	cat := &kubeCat{
		minors: map[string]string{},
		files:  map[string]kubeFile{},
	}
	var versions []string
	seen := map[string]bool{}
	for _, b := range bins {
		canon, err := canonVersion(b.Version)
		if err != nil {
			return nil, fmt.Errorf("fakes: kubectl %q: %w", b.Version, err)
		}
		if !validArch(b.Arch) {
			return nil, fmt.Errorf("fakes: kubectl %s: bad arch %q", canon, b.Arch)
		}
		key := canon + "/" + b.Arch
		if _, ok := cat.files[key]; ok {
			return nil, fmt.Errorf("fakes: kubectl %s linux/%s listed twice", canon, b.Arch)
		}
		sum := b.Sum
		if sum == "" {
			digest := sha256.Sum256(b.Body)
			sum = hex.EncodeToString(digest[:])
		}
		cat.files[key] = kubeFile{body: append([]byte(nil), b.Body...), sum: sum, missing: b.MissingSum, bare: b.BareSum}
		if !seen[canon] {
			seen[canon] = true
			versions = append(versions, canon)
		}
	}
	if len(versions) == 0 {
		return nil, fmt.Errorf("fakes: kubectl catalog is empty")
	}
	best := versions[0]
	for _, v := range versions[1:] {
		cmp, err := port.Compare(v, best)
		if err != nil {
			return nil, err
		}
		if cmp > 0 {
			best = v
		}
	}
	cat.latest = "v" + best
	for _, v := range versions {
		minor, err := minorKey(v)
		if err != nil {
			return nil, err
		}
		cur, ok := cat.minors[minor]
		if !ok {
			cat.minors[minor] = "v" + v
			continue
		}
		cmp, err := port.Compare(v, strings.TrimPrefix(cur, "v"))
		if err != nil {
			return nil, err
		}
		if cmp > 0 {
			cat.minors[minor] = "v" + v
		}
	}
	return httptest.NewServer(cat), nil
}

type kubeFile struct {
	body    []byte
	sum     string
	missing bool
	bare    bool
}

type kubeCat struct {
	latest string
	minors map[string]string
	files  map[string]kubeFile
}

func (c *kubeCat) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	p := path.Clean(r.URL.Path)
	switch {
	case p == "/release/stable.txt":
		writeText(w, c.latest+"\n")
		return
	case strings.HasPrefix(p, "/release/stable-") && strings.HasSuffix(p, ".txt"):
		key := strings.TrimSuffix(strings.TrimPrefix(p, "/release/stable-"), ".txt")
		v, ok := c.minors[key]
		if !ok {
			http.NotFound(w, r)
			return
		}
		writeText(w, v+"\n")
		return
	}
	rest, ok := strings.CutPrefix(p, "/release/v")
	if !ok {
		http.NotFound(w, r)
		return
	}
	parts := strings.Split(rest, "/")
	if len(parts) != 5 || parts[1] != "bin" || parts[2] != "linux" {
		http.NotFound(w, r)
		return
	}
	file, ok := c.files[parts[0]+"/"+parts[3]]
	if !ok {
		http.NotFound(w, r)
		return
	}
	switch parts[4] {
	case "kubectl.sha256":
		if file.missing {
			http.NotFound(w, r)
			return
		}
		if file.bare {
			writeText(w, file.sum+"\n")
			return
		}
		writeText(w, file.sum+"  kubectl\n")
	case "kubectl":
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(file.body)
	default:
		http.NotFound(w, r)
	}
}

func canonVersion(v string) (string, error) {
	s := strings.TrimSpace(v)
	if _, err := port.Compare(s, s); err != nil {
		return "", err
	}
	if len(s) >= 2 && (s[0] == 'v' || s[0] == 'V') && s[1] >= '0' && s[1] <= '9' {
		s = s[1:]
	}
	return s, nil
}

func minorKey(canon string) (string, error) {
	core := canon
	if i := strings.IndexAny(core, "+-"); i >= 0 {
		core = core[:i]
	}
	parts := strings.Split(core, ".")
	if len(parts) == 0 || parts[0] == "" {
		return "", fmt.Errorf("fakes: bad version %q", canon)
	}
	minor := "0"
	if len(parts) > 1 && parts[1] != "" {
		minor = parts[1]
	}
	return parts[0] + "." + minor, nil
}

func validArch(arch string) bool {
	if arch == "" || len(arch) > 32 {
		return false
	}
	for _, c := range arch {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

func writeText(w http.ResponseWriter, s string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = ioWrite(w, s)
}

func ioWrite(w http.ResponseWriter, s string) (int, error) {
	return w.Write([]byte(s))
}
