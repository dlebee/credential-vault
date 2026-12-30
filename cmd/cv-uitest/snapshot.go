//go:build fakes

package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"unsafe"

	"github.com/dlebee/credential-vault/core/fakes/kevaso"
	sealfake "github.com/dlebee/credential-vault/core/fakes/sealer"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/resolver"
	"github.com/dlebee/credential-vault/core/wasmhost"
)

const snapshotFile = "cv-uitest-snapshot.json"

// snapshotMeta is the live fake state that is not on the engine disk:
// software-enclave keys, recovery codes shown at create, which vaults were
// open when the seed finished, and the fake Kevaso cluster.
type snapshotMeta struct {
	Seed          string        `json:"seed"`
	OpenVaults    []string      `json:"openVaults"`
	RecoveryCodes []string      `json:"recoveryCodes"`
	SealerGen     uint64        `json:"sealerGen"`
	SealerKeys    []snapshotKey `json:"sealerKeys"`
	Kevaso        *kevaso.State `json:"kevaso,omitempty"`
}

type snapshotKey struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Gen   uint64 `json:"gen"`
	Priv  []byte `json:"priv,omitempty"`
}

func seedSnapshot(seed, pluginsFlag, dest string) error {
	if dest == "" {
		return fmt.Errorf("cv-uitest: snapshot dir is empty")
	}
	abs, err := filepath.Abs(dest)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(abs, 0o700); err != nil {
		return fmt.Errorf("cv-uitest: snapshot dir: %w", err)
	}
	entries, err := os.ReadDir(abs)
	if err != nil {
		return err
	}
	if len(entries) != 0 {
		return fmt.Errorf("cv-uitest: snapshot dir %s is not empty", abs)
	}

	h, err := openHarness(harnessOpts{
		Seed:     seed,
		Plugins:  pluginsFlag,
		Root:     abs,
		KeepRoot: true,
	})
	if err != nil {
		return err
	}
	meta, err := collectSnapshot(h)
	if err != nil {
		_ = h.Close()
		return err
	}
	if h.Engine != nil {
		if err := h.Engine.Close(); err != nil {
			_ = h.Close()
			return fmt.Errorf("cv-uitest: snapshot close: %w", err)
		}
		h.Engine = nil
	}
	if err := writeSnapshot(abs, meta); err != nil {
		_ = h.Close()
		return err
	}
	return h.Close()
}

func collectSnapshot(h *harness) (snapshotMeta, error) {
	meta := snapshotMeta{Seed: h.Seed}
	if h.Engine != nil {
		list, err := h.Engine.ListVaults()
		if err != nil {
			return snapshotMeta{}, err
		}
		for _, v := range list {
			if v.State == "open" {
				meta.OpenVaults = append(meta.OpenVaults, v.Name)
			}
		}
	}
	if h.Prompt != nil {
		for _, code := range h.Prompt.ShownCodes() {
			meta.RecoveryCodes = append(meta.RecoveryCodes, string(code))
		}
	}
	if h.Sealer != nil {
		gen, keys, err := exportSealer(h.Sealer)
		if err != nil {
			return snapshotMeta{}, err
		}
		meta.SealerGen = gen
		meta.SealerKeys = keys
	}
	if h.Kevaso != nil {
		st, err := h.Kevaso.State()
		if err != nil {
			return snapshotMeta{}, err
		}
		meta.Kevaso = &st
	}
	return meta, nil
}

func writeSnapshot(root string, meta snapshotMeta) error {
	b, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(root, snapshotFile), b, 0o600)
}

func readSnapshot(root string) (snapshotMeta, error) {
	b, err := os.ReadFile(filepath.Join(root, snapshotFile))
	if err != nil {
		return snapshotMeta{}, fmt.Errorf("cv-uitest: snapshot: %w", err)
	}
	var meta snapshotMeta
	if err := json.Unmarshal(b, &meta); err != nil {
		return snapshotMeta{}, fmt.Errorf("cv-uitest: snapshot: %w", err)
	}
	if !validSeed(meta.Seed) {
		return snapshotMeta{}, fmt.Errorf("cv-uitest: snapshot seed %q", meta.Seed)
	}
	return meta, nil
}

func restoreSnapshot(h *harness, meta snapshotMeta) error {
	if err := importSealer(h.Sealer, meta.SealerGen, meta.SealerKeys); err != nil {
		return err
	}
	// The copy moved paths and retargeted tool locks, so the files no
	// longer match their MACs: trust them as they are now, as a person
	// would with Settings, Recovery, Trust changed files.
	// A seed whose sign-in key is invalidated (the recovery seed) cannot
	// unwrap: there is nothing to trust until it is recovered.
	usable := false
	for _, k := range meta.SealerKeys {
		if len(k.Priv) > 0 && k.Gen == meta.SealerGen {
			usable = true
		}
	}
	if done, err := h.Engine.SetupDone(); err == nil && done && usable {
		if err := h.Bio.Script(biometric.Approved); err != nil {
			return err
		}
		if _, err := h.Engine.TrustState(context.Background()); err != nil {
			return fmt.Errorf("cv-uitest: trust restored files: %w", err)
		}
	}
	for _, code := range meta.RecoveryCodes {
		if err := h.Prompt.ShowRecoveryCode(context.Background(), []byte(code)); err != nil {
			return fmt.Errorf("cv-uitest: restore recovery code: %w", err)
		}
	}
	for _, name := range meta.OpenVaults {
		if err := h.unlockVault(name); err != nil {
			return err
		}
	}
	return nil
}

func copyDir(src, dst string) error {
	return filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(target, info.Mode())
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		return copyFile(path, target, info.Mode())
	})
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, in)
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}

func exportSealer(enc *sealfake.Enclave) (uint64, []snapshotKey, error) {
	if enc == nil {
		return 0, nil, fmt.Errorf("cv-uitest: nil sealer")
	}
	v := reflect.ValueOf(enc).Elem()
	unlock := lockUnexportedMutex(v.FieldByName("mu"))
	defer unlock()
	gen := v.FieldByName("gen").Uint()
	keysVal := unexportedValue(v.FieldByName("keys"))
	var out []snapshotKey
	for _, id := range keysVal.MapKeys() {
		rec := keysVal.MapIndex(id).Elem()
		item := snapshotKey{
			ID:    id.String(),
			Label: rec.FieldByName("label").String(),
			Gen:   rec.FieldByName("gen").Uint(),
		}
		priv := unexportedValue(rec.FieldByName("priv"))
		if !priv.IsNil() {
			key, ok := priv.Interface().(*ecdh.PrivateKey)
			if !ok || key == nil {
				return 0, nil, fmt.Errorf("cv-uitest: sealer key %s", item.ID)
			}
			item.Priv = append([]byte(nil), key.Bytes()...)
		}
		out = append(out, item)
	}
	return gen, out, nil
}

func importSealer(enc *sealfake.Enclave, gen uint64, keys []snapshotKey) error {
	if enc == nil {
		return fmt.Errorf("cv-uitest: nil sealer")
	}
	v := reflect.ValueOf(enc).Elem()
	unlock := lockUnexportedMutex(v.FieldByName("mu"))
	defer unlock()
	unexportedValue(v.FieldByName("gen")).SetUint(gen)
	keysField := v.FieldByName("keys")
	mapType := keysField.Type()
	fresh := reflect.MakeMap(mapType)
	elemType := mapType.Elem().Elem()
	for _, item := range keys {
		rec := reflect.New(elemType)
		unexportedValue(rec.Elem().FieldByName("label")).SetString(item.Label)
		unexportedValue(rec.Elem().FieldByName("gen")).SetUint(item.Gen)
		if len(item.Priv) > 0 {
			priv, err := ecdh.P256().NewPrivateKey(item.Priv)
			if err != nil {
				return fmt.Errorf("cv-uitest: restore sealer key %s: %w", item.ID, err)
			}
			unexportedValue(rec.Elem().FieldByName("priv")).Set(reflect.ValueOf(priv))
		}
		fresh.SetMapIndex(reflect.ValueOf(item.ID), rec)
	}
	unexportedValue(keysField).Set(fresh)
	return nil
}

func unexportedValue(f reflect.Value) reflect.Value {
	return reflect.NewAt(f.Type(), unsafe.Pointer(f.UnsafeAddr())).Elem()
}

var (
	caMu     sync.Mutex
	caBundle string
	pathOnce sync.Once
	pathErr  error
)

func addProcessCA(pemBytes []byte) error {
	caMu.Lock()
	defer caMu.Unlock()
	if caBundle == "" {
		caBundle = filepath.Join("/tmp", fmt.Sprintf("cv-uitest-ca-bundle-%d.pem", os.Getpid()))
	}
	f, err := os.OpenFile(caBundle, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(pemBytes); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Setenv("SSL_CERT_FILE", caBundle)
}

func ensurePluginPath(plugs *pluginSet) error {
	pathOnce.Do(func() {
		pathErr = os.Setenv("PATH", plugs.BinDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	})
	return pathErr
}

func lockUnexportedMutex(f reflect.Value) func() {
	mu := (*sync.Mutex)(unsafe.Pointer(f.UnsafeAddr()))
	mu.Lock()
	return mu.Unlock
}

// warmPluginCache compiles every installed plugin.wasm into the process
// wazero cache before unlock. Restore then starts plugins without paying
// a cold compile on the Playwright binary path.
func warmPluginCache(root string) error {
	dir := filepath.Join(root, "plugins")
	if _, err := os.Stat(dir); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var files []string
	if err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.Mode().IsRegular() && info.Name() == "plugin.wasm" {
			files = append(files, path)
		}
		return nil
	}); err != nil {
		return fmt.Errorf("cv-uitest: warm plugin cache: %w", err)
	}
	return warmPluginFiles(files)
}

// warmPluginDists compiles every built plugin.wasm from the plugin cache.
func warmPluginDists(plugs *pluginSet) error {
	if plugs == nil {
		return nil
	}
	files := make([]string, 0, len(pluginIDs))
	for _, id := range pluginIDs {
		p, ok := plugs.Plugins[id]
		if !ok {
			continue
		}
		files = append(files, filepath.Join(p.Dist, "plugin.wasm"))
	}
	return warmPluginFiles(files)
}

func warmPluginFiles(files []string) error {
	if len(files) == 0 {
		return nil
	}
	errCh := make(chan error, len(files))
	var wg sync.WaitGroup
	for _, path := range files {
		wg.Add(1)
		go func(path string) {
			defer wg.Done()
			body, err := os.ReadFile(path)
			if err != nil {
				errCh <- fmt.Errorf("cv-uitest: warm plugin cache: %w", err)
				return
			}
			p, err := wasmhost.Load(context.Background(), body, wasmhost.Limits{})
			if err != nil {
				errCh <- fmt.Errorf("cv-uitest: warm plugin cache: %w", err)
				return
			}
			if err := p.Close(); err != nil {
				errCh <- fmt.Errorf("cv-uitest: warm plugin cache: %w", err)
			}
		}(path)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			return err
		}
	}
	return nil
}

// forgetChannelPorts drops remembered TCP ports so a private snapshot
// copy can bind free ports. Parallel restores of one seed would otherwise
// all try the seed-time Git and Kubernetes ports and those plugins would
// fail to start.
func forgetChannelPorts(root string) error {
	dir := filepath.Join(root, "channels")
	if _, err := os.Stat(dir); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	return filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.Mode().IsRegular() && info.Name() == "port" {
			return os.Remove(path)
		}
		return nil
	})
}

func rewriteRootPaths(root, oldRoot, newRoot string) error {
	if oldRoot == "" || oldRoot == newRoot {
		return nil
	}
	return filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.IndexByte(body, 0) >= 0 || !bytes.Contains(body, []byte(oldRoot)) {
			return nil
		}
		next := bytes.ReplaceAll(body, []byte(oldRoot), []byte(newRoot))
		return os.WriteFile(path, next, info.Mode())
	})
}

func retargetToolLocks(root string, tools *toolServers) error {
	if tools == nil {
		return nil
	}
	return filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() || info.Name() != "tools.lock" {
			return nil
		}
		lock, err := resolver.Load(path)
		if err != nil {
			return err
		}
		changed := false
		for i, tool := range lock.Tools {
			next, err := retargetToolURL(tool.URL, tool.VerifiedBy, tools)
			if err != nil {
				return err
			}
			if next != tool.URL {
				lock.Tools[i].URL = next
				changed = true
			}
		}
		if !changed {
			return nil
		}
		return resolver.Save(path, lock)
	})
}

func retargetToolURL(raw, verifiedBy string, tools *toolServers) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	base := ""
	switch {
	case verifiedBy == "dl.k8s.io" || strings.HasPrefix(u.Path, "/release/"):
		base = tools.kube.URL
	case strings.HasPrefix(verifiedBy, "pypi:") || strings.HasPrefix(u.Path, "/packages/"):
		base = tools.py.URL
	case strings.HasPrefix(verifiedBy, "github:") || strings.Contains(u.Path, "/repos/"):
		base = tools.gh.URL
	default:
		return raw, nil
	}
	next, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	u.Scheme = next.Scheme
	u.Host = next.Host
	return u.String(), nil
}
