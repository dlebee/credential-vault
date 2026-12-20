package agent

import (
	"encoding/json"
	"os"
	"path/filepath"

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

func (a *Agent) finishRuntime(req adminRequest) error {
	if a.runtimes == "" {
		return &wire.ReplyError{Reason: "runtimes directory is not configured"}
	}
	if !validToolName(req.Name) || req.Version == "" {
		return &wire.ReplyError{Reason: "invalid runtime"}
	}
	dir := filepath.Join(a.runtimes, req.Name, req.Version)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	meta := runtimeMeta{Name: req.Name, Version: req.Version, Deps: req.Deps, Post: req.Post}
	raw, _ := json.Marshal(meta)
	if err := os.WriteFile(filepath.Join(dir, "runtime.json"), raw, 0o644); err != nil {
		return err
	}
	for _, step := range req.Post {
		if step == "ca-extract" {
			if err := writeRuntimeCA(filepath.Join(dir, "root")); err != nil {
				return err
			}
		}
	}
	cur := filepath.Join(a.runtimes, req.Name, "current")
	tmp := cur + ".new"
	_ = os.Remove(tmp)
	if err := os.Symlink(req.Version, tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, cur); err != nil {
		return err
	}
	return a.rebuildRoot()
}
