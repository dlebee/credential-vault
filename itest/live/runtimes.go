//go:build live

package live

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
)

// runtimePin is one RPM of a runtime layer.
type runtimePin struct {
	Name   string `json:"name"`
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type runtimeLayer struct {
	Name     string
	Version  string
	Deps     []string
	Post     []string
	Packages []runtimePin
}

// runtimeCatalogPath is the pin catalog the engine embeds.
const runtimeCatalogPath = "core/engine/runtimes.json"

func loadRuntimeCatalog(arch string) (map[string]runtimeLayer, string, error) {
	path := filepath.Join(repoRoot(), runtimeCatalogPath)
	layers, err := readRuntimeCatalog(path, arch)
	if err != nil {
		return nil, runtimeCatalogPath, err
	}
	return layers, runtimeCatalogPath, nil
}

func readRuntimeCatalog(path, arch string) (map[string]runtimeLayer, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var list []catalogLayer
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(list) == 0 {
		return nil, fmt.Errorf("%s: empty runtime catalog", path)
	}
	out := make(map[string]runtimeLayer, len(list))
	for _, rawLayer := range list {
		if rawLayer.Name == "" {
			return nil, fmt.Errorf("%s: layer with empty name", path)
		}
		pkgs, err := packagesForArch(rawLayer.Packages, rawLayer.Pins, arch)
		if err != nil {
			return nil, fmt.Errorf("%s layer %s: %w", path, rawLayer.Name, err)
		}
		out[rawLayer.Name] = runtimeLayer{
			Name:     rawLayer.Name,
			Version:  rawLayer.Version,
			Deps:     rawLayer.Deps,
			Post:     rawLayer.Post,
			Packages: pkgs,
		}
	}
	return out, nil
}

// catalogLayer accepts packages as an arch-keyed map (the engine catalog)
// or as a flat list (older pin files).
type catalogLayer struct {
	Name     string          `json:"name"`
	Version  string          `json:"version"`
	Deps     []string        `json:"deps"`
	Post     []string        `json:"post"`
	Packages json.RawMessage `json:"packages"`
	Pins     []runtimePin    `json:"pins"`
}

func packagesForArch(raw json.RawMessage, pins []runtimePin, arch string) ([]runtimePin, error) {
	if len(raw) == 0 || string(raw) == "null" {
		if len(pins) > 0 {
			return pins, nil
		}
		return nil, fmt.Errorf("no packages")
	}
	var byArch map[string][]runtimePin
	if err := json.Unmarshal(raw, &byArch); err == nil && len(byArch) > 0 {
		pkgs, ok := byArch[arch]
		if !ok || len(pkgs) == 0 {
			return nil, fmt.Errorf("no packages for %s", arch)
		}
		return pkgs, nil
	}
	var list []runtimePin
	if err := json.Unmarshal(raw, &list); err == nil && len(list) > 0 {
		return list, nil
	}
	return nil, fmt.Errorf("packages is neither an arch map nor a list")
}

func fetchRuntimeFile(ctx context.Context, client *http.Client, pin runtimePin, dst string) error {
	if pin.SHA256 != "" {
		if body, err := loadBlob(strings.ToLower(pin.SHA256)); err == nil {
			if err := checkPin(pin, body); err != nil {
				return err
			}
			return os.WriteFile(dst, body, 0o600)
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, pin.URL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "credential-vault")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: status %d", pin.URL, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCacheBody+1))
	if err != nil {
		return err
	}
	if err := checkPin(pin, body); err != nil {
		return err
	}
	sum := sha256.Sum256(body)
	_ = storeBlob(hex.EncodeToString(sum[:]), body)
	return os.WriteFile(dst, body, 0o600)
}

func checkPin(pin runtimePin, body []byte) error {
	if pin.Size > 0 && int64(len(body)) != pin.Size {
		return fmt.Errorf("%s: size %d, want %d", pin.Name, len(body), pin.Size)
	}
	sum := sha256.Sum256(body)
	got := hex.EncodeToString(sum[:])
	want := strings.ToLower(strings.TrimPrefix(pin.SHA256, "sha256:"))
	if want != "" && got != want {
		return fmt.Errorf("%s: sha256 %s, want %s", pin.Name, got, want)
	}
	return nil
}

func unpackRuntimeTree(ctx context.Context, client *http.Client, catalog map[string]runtimeLayer, name, arch, work, root string, seen map[string]bool) error {
	if seen[name] {
		return nil
	}
	seen[name] = true
	layer, ok := catalog[name]
	if !ok {
		return fmt.Errorf("runtime %s missing from catalog", name)
	}
	for _, dep := range layer.Deps {
		if err := unpackRuntimeTree(ctx, client, catalog, dep, arch, work, root, seen); err != nil {
			return err
		}
	}
	if len(layer.Packages) == 0 {
		return fmt.Errorf("runtime %s: catalog lists no packages", name)
	}
	for i, pin := range layer.Packages {
		dst := filepath.Join(work, fmt.Sprintf("%s-%d.rpm", name, i))
		if err := fetchRuntimeFile(ctx, client, pin, dst); err != nil {
			return fmt.Errorf("runtime %s package %s: %w", name, pin.Name, err)
		}
		if err := extractRPM(dst, root); err != nil {
			return fmt.Errorf("runtime %s unpack %s: %w", name, pin.Name, err)
		}
	}
	return nil
}

func assertRuntimeLayer(dir, name, arch string) error {
	var files int
	var elfs int
	err := filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil || info == nil || info.IsDir() {
			return nil
		}
		files++
		if isELF(p) {
			if err := assertELF(p, arch); err != nil {
				if strings.Contains(err.Error(), "machine") {
					return err
				}
			} else {
				elfs++
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if files == 0 {
		return fmt.Errorf("runtime %s: unpack wrote no files", name)
	}
	switch name {
	case "certs", "tzdata":
		return nil
	default:
		if elfs == 0 {
			return fmt.Errorf("runtime %s: no ELF for %s after unpack", name, arch)
		}
		return nil
	}
}
