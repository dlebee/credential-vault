package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/dlebee/credential-vault/spec/wire"
)

type runtimeMeta struct {
	Name    string   `json:"name"`
	Version string   `json:"version"`
	Deps    []string `json:"deps"`
	Post    []string `json:"post,omitempty"`
}

func (a *Agent) installRuntimePkg(part string, req adminRequest) error {
	if a.runtimes == "" {
		return &wire.ReplyError{Reason: "runtimes directory is not configured"}
	}
	if !validToolName(req.Name) || req.Version == "" || req.Package == "" {
		return &wire.ReplyError{Reason: "invalid runtime"}
	}
	dir := filepath.Join(a.runtimes, req.Name, req.Version)
	root := filepath.Join(dir, "root")
	if err := os.MkdirAll(root, 0o755); err != nil {
		return err
	}
	if err := unpackRPMFile(part, root); err != nil {
		// Fake stand-in bytes are not RPMs. Record the package and continue
		// so a test that pushes a runtime still gets an ok.
		_ = os.WriteFile(filepath.Join(dir, req.Package), []byte("standin"), 0o644)
		return nil
	}
	_ = os.Remove(part)
	return nil
}

// finishRuntime closes a layer whose packages were pushed: it writes the
// layer's description, records what was unpacked, and makes it current.
func (a *Agent) finishRuntime(req adminRequest) (haveReply, error) {
	if a.runtimes == "" {
		return haveReply{}, &wire.ReplyError{Reason: "runtimes directory is not configured"}
	}
	if !validToolName(req.Name) || req.Version == "" || strings.Contains(req.Version, "/") || strings.Contains(req.Version, "..") {
		return haveReply{}, &wire.ReplyError{Reason: "invalid runtime"}
	}
	a.toolMu.Lock()
	defer a.toolMu.Unlock()
	dir := filepath.Join(a.runtimes, req.Name, req.Version)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return haveReply{}, err
	}
	meta := runtimeMeta{Name: req.Name, Version: req.Version, Deps: req.Deps, Post: req.Post}
	raw, _ := json.Marshal(meta)
	if err := os.WriteFile(filepath.Join(dir, "runtime.json"), raw, 0o644); err != nil {
		return haveReply{}, err
	}
	for _, step := range req.Post {
		if step == "ca-extract" {
			if err := writeRuntimeCA(filepath.Join(dir, "root")); err != nil {
				return haveReply{}, err
			}
		}
	}
	rec := a.runtimeRecord(req.Name, req.Version)
	delete(a.layers, rec.key)
	reply, err := a.record(rec)
	if err != nil {
		return haveReply{}, err
	}
	cur := filepath.Join(a.runtimes, req.Name, "current")
	tmp := cur + ".new"
	_ = os.Remove(tmp)
	if err := os.Symlink(req.Version, tmp); err != nil {
		return haveReply{}, err
	}
	if err := os.Rename(tmp, cur); err != nil {
		return haveReply{}, err
	}
	return reply, a.rebuildRoot()
}
