package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/ports/vm"
	"github.com/dlebee/credential-vault/core/resolver"
	"github.com/dlebee/credential-vault/spec/wire"
)

// The download cache keeps every tool and runtime package the engine has
// fetched, under <root>/cache/downloads/<sha256>. A file is used only when
// its bytes still hash to its name, so a damaged entry is downloaded again.
// Without it every unlock downloaded each plugin's tools and runtimes from
// the internet (hundreds of MB for az and its Python runtime).

func (e *Engine) cacheDir() string {
	if e.root == "" {
		return ""
	}
	return filepath.Join(e.root, "cache", "downloads")
}

func validSum(sum string) bool {
	if len(sum) != 64 {
		return false
	}
	_, err := hex.DecodeString(sum)
	return err == nil && strings.ToLower(sum) == sum
}

// cached returns the cached bytes for sum, or nil.
func (e *Engine) cached(sum string) []byte {
	dir := e.cacheDir()
	sum = strings.ToLower(sum)
	if dir == "" || !validSum(sum) {
		return nil
	}
	e.dropURLNotes()
	body, err := os.ReadFile(filepath.Join(dir, sum))
	if err != nil {
		return nil
	}
	got := sha256.Sum256(body)
	if hex.EncodeToString(got[:]) != sum {
		_ = os.Remove(filepath.Join(dir, sum))
		return nil
	}
	return body
}

// keep stores body under its own digest. Errors are ignored: the cache is
// an optimization.
func (e *Engine) keep(body []byte) {
	dir := e.cacheDir()
	if dir == "" {
		return
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	e.dropURLNotes()
	sum := sha256.Sum256(body)
	name := hex.EncodeToString(sum[:])
	dst := filepath.Join(dir, name)
	if _, err := os.Stat(dst); err == nil {
		return
	}
	tmp, err := os.CreateTemp(dir, name+".part-*")
	if err != nil {
		return
	}
	if _, err := tmp.Write(body); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return
	}
	if err := os.Rename(tmp.Name(), dst); err != nil {
		os.Remove(tmp.Name())
	}
}

// download returns a runtime package's bytes from the cache, or downloads
// and checks them and keeps a copy.
func (e *Engine) download(ctx context.Context, rawURL, want string, size int64) ([]byte, error) {
	if body := e.cached(want); body != nil {
		return body, nil
	}
	body, err := downloadChecked(ctx, e.httpClient(), rawURL, want, size)
	if err != nil {
		return nil, err
	}
	e.keep(body)
	return body, nil
}

// fetchLocked returns a locked tool's bytes from the cache, or fetches them
// (resolver.Fetch checks size and digest) and keeps a copy.
func (e *Engine) fetchLocked(ctx context.Context, tool resolver.Locked, dir string) ([]byte, error) {
	if body := e.cached(tool.SHA256); body != nil {
		return body, nil
	}
	dst := filepath.Join(dir, tool.Name)
	if err := resolver.Fetch(ctx, tool, dst); err != nil {
		return nil, err
	}
	body, err := os.ReadFile(dst)
	if err != nil {
		return nil, err
	}
	e.keep(body)
	return body, nil
}

func (e *Engine) fetchExtra(ctx context.Context, file resolver.LockedFile, dir, name string) ([]byte, error) {
	if body := e.cached(file.SHA256); body != nil {
		return body, nil
	}
	dst := filepath.Join(dir, name)
	if err := resolver.FetchFile(ctx, file, dst); err != nil {
		return nil, err
	}
	body, err := os.ReadFile(dst)
	if err != nil {
		return nil, err
	}
	e.keep(body)
	return body, nil
}

// agentHas asks the vault whether a runtime layer (name and version) or a
// tool (name and the digest of what was pushed) is already installed on
// its encrypted disk. Any error means no, so the caller pushes again. A
// "no" for something the app has a record of is written to the vault's
// activity log as tool.changed.
func (e *Engine) agentHas(ctx context.Context, vault string, m vm.Machine, kind, name, version, sum string, env []string) bool {
	c, err := e.dialAgent(ctx, m)
	if err != nil {
		return false
	}
	defer c.Close()
	defer bound(ctx, c, agentQuick)()
	req := map[string]any{"op": "have", "kind": kind, "name": name}
	if version != "" {
		req["version"] = version
	}
	if sum != "" {
		req["sha256"] = strings.ToLower(sum)
	}
	if len(env) > 0 {
		req["env"] = env
	}
	// The digest of the file list the vault gave when it installed this:
	// it answers yes only when its files still are the ones on that list.
	key := toolRecordKey(kind, name, version, sum, env)
	kept := e.toolRecord(vault, key)
	if kept != "" {
		req["manifest"] = kept
	}
	if err := writeJSONLine(c, req); err != nil {
		return false
	}
	if err := wire.ReadReply(c); err != nil {
		var no *wire.ReplyError
		if kept != "" && errors.As(err, &no) {
			// The app saw this installed and the vault no longer has
			// exactly that: say so before it is installed again.
			e.auditToolChanged(vault, kind, name, version)
		}
		return false
	}
	if kept == "" {
		// Installed before the app kept digests: keep what it reports now.
		e.keepToolRecord(vault, key, installDigest(c))
	}
	return true
}

func (e *Engine) auditToolChanged(vault, kind, name, version string) {
	fields := map[string]string{"kind": kind, "name": name, "action": "installed again"}
	if version != "" {
		fields["version"] = version
	}
	e.appendLog(LogLine{Vault: vault, Level: "warn", Message: "the vault's copy of " + kind + " " + name + " is missing or is not what was installed; it is installed again"})
	if log, err := e.logFor(vault); err == nil {
		_, _ = log.Append(audit.Entry{Vault: vault, Kind: KindToolChanged, Fields: fields})
	}
}
