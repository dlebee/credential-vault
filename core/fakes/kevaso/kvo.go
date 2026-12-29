//go:build fakes

package kevaso

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// Kvo is a stand-in for kvo with one proxied context (Kevaso ADR 0016): it
// finds it in config.d next to the config, and connects the same way. It
// stands in for kvoadm too (OpenKvoadm).
type Kvo struct {
	cluster string
	conns   *http.Transport
}

// OpenKvo reads the proxied context name.
func OpenKvo(config, name string) (*Kvo, error) {
	files, _ := filepath.Glob(filepath.Join(filepath.Dir(config), "config.d", "*.yaml"))
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		var cfg struct {
			Contexts map[string]struct {
				Proxy struct{ Socket, Cluster string }
			}
		}
		if err := yaml.Unmarshal(raw, &cfg); err != nil {
			return nil, err
		}
		if c, ok := cfg.Contexts[name]; ok {
			return through(c.Proxy.Socket, c.Proxy.Cluster), nil
		}
	}
	return nil, fmt.Errorf("no context %q", name)
}

func through(socket, cluster string) *Kvo {
	return &Kvo{cluster: cluster, conns: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}}
}

// OpenKvoadm is OpenKvo for kvoadm: it finds the proxy of a cluster folder in
// home's .kevaso/clusters.d, and takes it only when the entry has the folder's
// name and CA.
func OpenKvoadm(home, folder string) (*Kvo, error) {
	var here struct{ Cluster, CA string }
	raw, err := os.ReadFile(filepath.Join(folder, "cluster.yaml"))
	if err == nil {
		err = yaml.Unmarshal(raw, &here)
	}
	if err != nil {
		return nil, err
	}
	files, _ := filepath.Glob(filepath.Join(home, ".kevaso", "clusters.d", "*.yaml"))
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		var f struct {
			Clusters map[string]struct {
				Dir   string
				CA    string
				Proxy struct{ Socket, Cluster string }
			}
		}
		d := yaml.NewDecoder(bytes.NewReader(raw))
		d.KnownFields(true)
		if err := d.Decode(&f); err != nil {
			return nil, err
		}
		for name, c := range f.Clusters {
			if c.Dir != folder {
				continue
			}
			if block, _ := pem.Decode([]byte(here.CA)); name != here.Cluster || block == nil || c.CA != fmt.Sprintf("sha256:%x", sha256.Sum256(block.Bytes)) {
				return nil, errors.New("the entry is not for this cluster folder")
			}
			return through(c.Proxy.Socket, c.Proxy.Cluster), nil
		}
	}
	return nil, fmt.Errorf("no proxy for %s", folder)
}

func (k *Kvo) url(path string) string { return "http://kevaso-proxy/clusters/" + k.cluster + path }

// Post asks for a change in the cluster.
func (k *Kvo) Post(path, body string) (*http.Response, error) {
	return (&http.Client{Transport: k.conns}).Post(k.url(path), "application/json", strings.NewReader(body))
}

// Get asks for a path in the cluster.
func (k *Kvo) Get(path string) (*http.Response, error) {
	return (&http.Client{Transport: k.conns}).Get(k.url(path))
}

// Exec sends stdin to a command in a silo and returns what it printed.
func (k *Kvo) Exec(namespace, silo, stdin string) (string, error) {
	req, err := http.NewRequest(http.MethodPost, k.url("/apis/kevaso/v1/namespaces/"+namespace+"/silos/"+silo+"/exec"), strings.NewReader(`{"command":["cat"]}`))
	if err != nil {
		return "", err
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "kevaso-exec")
	resp, err := k.conns.RoundTrip(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	rw, ok := resp.Body.(io.ReadWriter)
	if resp.StatusCode != http.StatusSwitchingProtocols || !ok {
		return "", errors.New(resp.Status)
	}
	_, _ = rw.Write(append(binary.BigEndian.AppendUint32([]byte{1}, uint32(len(stdin))), stdin...))
	_, _ = rw.Write([]byte{4, 0, 0, 0, 0})
	r, out := bufio.NewReader(rw), ""
	for {
		var hdr [5]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return out, err
		}
		body := make([]byte, binary.BigEndian.Uint32(hdr[1:]))
		if _, err := io.ReadFull(r, body); err != nil {
			return out, err
		}
		if hdr[0] == 5 {
			return out, nil
		}
		out += string(body)
	}
}
