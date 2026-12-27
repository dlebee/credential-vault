package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/dlebee/credential-vault/core/ports/vm"
	"github.com/dlebee/credential-vault/core/resolver"
	"github.com/dlebee/credential-vault/spec/manifest"
)

type runtimeLayer struct {
	Name     string                  `json:"name"`
	Version  string                  `json:"version"`
	Deps     []string                `json:"deps"`
	Post     []string                `json:"post"`
	Packages map[string][]runtimePkg `json:"packages"`
}

type runtimePkg struct {
	Name   string `json:"name"`
	EVR    string `json:"evr"`
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// liveInstall is true when tools come from the public sites. Tests point
// Sources at local fakes; the real app passes a zero Resolver, which is
// also the public sites.
func (e *Engine) liveInstall() bool {
	if e.sources == nil {
		return true
	}
	s := e.sources
	return s.KubeBase == "" && s.GitHubAPI == "" && s.PyPIBase == "" && s.AZL3Base == ""
}

func (e *Engine) installRuntimes(ctx context.Context, vault string, machine vm.Machine, m *manifest.Manifest) error {
	if !e.liveInstall() || m == nil || len(m.Runtimes) == 0 {
		return nil
	}
	layers, err := e.neededLayers(m)
	if err != nil {
		return err
	}
	for _, layer := range layers {
		// The layer stays on the vault's encrypted disk between unlocks.
		if e.agentHas(ctx, vault, machine, "runtime", layer.Name, layer.Version, "", nil) {
			continue
		}
		pkgs := layer.Packages[e.arch]
		for _, pkg := range pkgs {
			body, err := e.download(ctx, pkg.URL, pkg.SHA256, pkg.Size)
			if err != nil {
				return fmt.Errorf("engine: runtime %s %s: %w", layer.Name, pkg.Name, err)
			}
			file := filepath.Base(pkg.URL)
			if err := e.agentPush(ctx, machine, "runtime", map[string]any{
				"name":    layer.Name,
				"version": layer.Version,
				"package": file,
			}, body); err != nil {
				return err
			}
		}
		digest, err := e.agentReady(ctx, machine, layer)
		if err != nil {
			return err
		}
		e.keepToolRecord(vault, toolRecordKey("runtime", layer.Name, layer.Version, "", nil), digest)
	}
	return nil
}

// neededLayers returns the runtime layers m asks for and their
// dependencies, in catalog order.
func (e *Engine) neededLayers(m *manifest.Manifest) ([]runtimeLayer, error) {
	if m == nil || len(m.Runtimes) == 0 {
		return nil, nil
	}
	layers, err := loadRuntimeLayers()
	if err != nil {
		return nil, err
	}
	need := map[string]bool{}
	var add func(string)
	add = func(name string) {
		if need[name] {
			return
		}
		need[name] = true
		for _, layer := range layers {
			if layer.Name == name {
				for _, d := range layer.Deps {
					add(d)
				}
			}
		}
	}
	for _, name := range m.Runtimes {
		add(name)
	}
	var out []runtimeLayer
	for _, layer := range layers {
		if need[layer.Name] {
			out = append(out, layer)
		}
	}
	return out, nil
}

func (e *Engine) agentReady(ctx context.Context, m vm.Machine, layer runtimeLayer) (string, error) {
	c, err := e.dialAgent(ctx, m)
	if err != nil {
		return "", err
	}
	defer c.Close()
	// Making a layer ready does work in the vault, as a push does.
	defer bound(ctx, c, agentPush)()
	if err := writeJSONLine(c, map[string]any{
		"op":      "runtime-ready",
		"name":    layer.Name,
		"version": layer.Version,
		"deps":    layer.Deps,
		"post":    layer.Post,
	}); err != nil {
		return "", err
	}
	if err := readOK(c); err != nil {
		return "", err
	}
	return installDigest(c), nil
}

func loadRuntimeLayers() ([]runtimeLayer, error) {
	var layers []runtimeLayer
	if err := json.Unmarshal(runtimeJSON, &layers); err != nil {
		return nil, fmt.Errorf("engine: runtimes.json: %w", err)
	}
	return layers, nil
}

func downloadChecked(ctx context.Context, client *http.Client, rawURL, want string, size int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "credential-vault")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: status %d", rawURL, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 128<<20+1))
	if err != nil {
		return nil, err
	}
	if size > 0 && int64(len(body)) != size {
		return nil, fmt.Errorf("size %d, published %d", len(body), size)
	}
	sum := sha256.Sum256(body)
	if hex.EncodeToString(sum[:]) != strings.ToLower(want) {
		return nil, fmt.Errorf("checksum mismatch")
	}
	return body, nil
}

func (e *Engine) pushLockedTool(ctx context.Context, vault string, machine vm.Machine, recPlugin string, m *manifest.Manifest, tool resolver.Locked) error {
	dir, err := os.MkdirTemp("", "cv-tool-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	// The tool stays on the vault's encrypted disk between unlocks.
	var env []string
	if m != nil {
		if t, ok := m.Tools[tool.Name]; ok {
			env = t.Env
		}
	}
	if e.liveInstall() && e.agentHas(ctx, vault, machine, "tool", tool.Name, "", tool.SHA256, env) {
		return nil
	}
	for _, extra := range tool.Files {
		body, err := e.fetchExtra(ctx, extra, dir, extra.Name)
		if err != nil {
			return err
		}
		if !e.liveInstall() {
			continue
		}
		if err := e.agentPush(ctx, machine, "wheel", map[string]any{
			"name": tool.Name,
			"file": extra.Name,
		}, body); err != nil {
			return err
		}
	}
	body, err := e.fetchLocked(ctx, tool, dir)
	if err != nil {
		return err
	}
	fields := map[string]any{"name": tool.Name}
	if e.liveInstall() {
		if tool.Kind != "" {
			fields["kind"] = tool.Kind
		}
		if tool.Member != "" {
			fields["member"] = tool.Member
		}
		if tool.Entry != "" {
			fields["entry"] = tool.Entry
		}
		fields["plugin"] = recPlugin
		fields["version"] = tool.Version
		if m != nil {
			if t, ok := m.Tools[tool.Name]; ok && t.Launcher != nil {
				fields["launcher"] = map[string]any{"env": t.Launcher.Env, "exec": t.Launcher.Exec}
			}
			if len(env) > 0 {
				fields["env"] = env
			}
		}
		if tool.Kind == "wheel" {
			fields["file"] = filepath.Base(tool.URL)
		}
	}
	digest, err := e.agentPushReply(ctx, machine, "tool", fields, body)
	if err != nil {
		return err
	}
	e.keepToolRecord(vault, toolRecordKey("tool", tool.Name, "", tool.SHA256, env), digest)
	return nil
}
