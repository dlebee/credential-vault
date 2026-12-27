package engine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/dlebee/credential-vault/core/device"
	"github.com/dlebee/credential-vault/core/installer"
	"github.com/dlebee/credential-vault/core/ports/releases"
	"github.com/dlebee/credential-vault/core/statemac"
	"github.com/dlebee/credential-vault/core/vaults"
	"github.com/dlebee/credential-vault/spec/manifest"
)

// Reasons shown when files on disk are trusted as they are. Both name the
// unlock rule being trusted: a weaker rule put back by another program is
// then in front of the person. Neither depends on a file that program
// could remove.
func adoptReason(info vaults.TrustInfo) string {
	return "Trust the vault settings, plugins and network rules on " + device.This + " as they are now? Unlock rule: " + info.Rule + ". If you did not just update Credential Vault, cancel"
}

func trustReason(info vaults.TrustInfo) string {
	return "Trust the changed plugin, network rule and settings files on " + device.This + " as they are now? Unlock rule: " + info.Rule
}

// StateKeys returns the keyring that authenticates the data files. The
// app opens its MCP pairings and settings with it.
func (e *Engine) StateKeys() *statemac.Keyring {
	if e == nil {
		return nil
	}
	return e.keys
}

// reportRefusal writes a state.refused audit entry and a log line.
func (e *Engine) reportRefusal(r statemac.Refusal) {
	fields := map[string]string{"file": r.File, "reason": r.Reason}
	_ = e.vaults.Audit(r.Vault, statemac.KindRefused, fields)
	line := LogLine{Vault: r.Vault, Level: "error", Message: "refused " + r.File + ": " + r.Reason}
	go e.appendLog(line)
}

// checkUnlockState runs at unlock right after Touch ID, when the state key
// is in memory and before the vault starts. It adopts the files of an
// installation made before state MACs (one more Touch ID), runs the
// caller's gate, and checks the vault's rules and installed list. Plugin
// files are checked per plugin when they are read.
func (e *Engine) checkUnlockState(ctx context.Context, vault string) error {
	if err := statemac.RunGate(ctx); err != nil {
		return err
	}
	if !e.keys.Adopted() {
		if err := e.adoptState(ctx, vault); err != nil {
			return err
		}
	}
	if err := e.rules.Verify(vault); err != nil {
		return fmt.Errorf("engine: unlock %s: %w", vault, err)
	}
	if err := e.installer.Verify(vault); err != nil {
		return fmt.Errorf("engine: unlock %s: %w", vault, err)
	}
	return nil
}

// adoptState trusts the files already on disk, once, after a Touch ID
// approval that says so, and marks the installation adopted.
func (e *Engine) adoptState(ctx context.Context, vault string) error {
	info, err := e.vaults.TrustInfo()
	if err != nil {
		return fmt.Errorf("engine: trust files: %w", err)
	}
	if err := e.vaults.ApproveTrust(ctx, vault, adoptReason(info), info); err != nil {
		return fmt.Errorf("engine: the files on "+device.This+" were not trusted, so the vault stays locked: %w", err)
	}
	files, err := e.sealAll()
	if err != nil {
		return fmt.Errorf("engine: trust files: %w", err)
	}
	if err := e.vaults.MarkAdopted(); err != nil {
		return fmt.Errorf("engine: trust files: %w", err)
	}
	fields := map[string]string{"files": strings.Join(files, ", ")}
	_ = e.vaults.Audit("", statemac.KindAdopted, fields)
	if vault != "" {
		_ = e.vaults.Audit(vault, statemac.KindAdopted, fields)
	}
	return nil
}

// TrustState is the way out after a refusal: after a Touch ID approval it
// writes new MACs for every state file as it is now. It is audited.
func (e *Engine) TrustState(ctx context.Context) ([]string, error) {
	if e == nil {
		return nil, errors.New("engine: nil engine")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ok, err := e.SetupDone(); err != nil || !ok {
		return nil, errors.New("engine: set up Credential Vault first")
	}
	// One prompt: the unwrap is the approval, and it puts the key in memory.
	info, err := e.vaults.TrustInfo()
	if err != nil {
		return nil, err
	}
	if err := e.vaults.ApproveTrust(ctx, "", trustReason(info), info); err != nil {
		return nil, err
	}
	files, err := e.sealAll()
	if err != nil {
		return nil, err
	}
	e.keys.ClearRefused(files)
	if !e.keys.Adopted() {
		if err := e.vaults.MarkAdopted(); err != nil {
			return nil, err
		}
	}
	fields := map[string]string{"files": strings.Join(files, ", ")}
	_ = e.vaults.Audit("", statemac.KindTrusted, fields)
	list, _ := e.vaults.List()
	for _, v := range list {
		_ = e.vaults.Audit(v.Name, statemac.KindTrusted, fields)
	}
	return files, nil
}

// RefusedFiles lists the state files refused since the app started and
// not trusted or restored since, sorted. Settings, Recovery shows them
// before Trust changed files asks for Touch ID.
func (e *Engine) RefusedFiles() []string {
	if e == nil || e.keys == nil {
		return nil
	}
	return e.keys.Refused()
}

// sealAll writes MACs for every state file as it is now. The key must be
// in memory.
func (e *Engine) sealAll() ([]string, error) {
	var files []string
	add := func(f []string, err error) error {
		files = append(files, f...)
		return err
	}
	if err := add(e.vaults.AdoptVaults()); err != nil {
		return files, err
	}
	names, err := e.installer.Vaults()
	if err != nil {
		return files, err
	}
	for _, v := range names {
		if err := add(e.installer.Adopt(v)); err != nil {
			return files, err
		}
	}
	if err := add(e.installer.AdoptPublishers()); err != nil {
		return files, err
	}
	if err := add(e.rules.Adopt()); err != nil {
		return files, err
	}
	if err := add(e.keys.RunAdopters()); err != nil {
		return files, err
	}
	sort.Strings(files)
	return files, nil
}

// pluginFiles checks the bytes of one installed plugin's files as the
// engine reads them: against the digests in the checked installed list,
// and plugin.wasm and the daemons also against the release's SHA256SUMS
// and the asset digests in the installed cvplugin.yaml. Read cvplugin.yaml
// (manifest) before the code files.
type pluginFiles struct {
	e       *Engine
	vault   string
	rec     installer.Record
	want    map[string]string
	sums    map[string]string
	assets  map[string]string
	bundled map[string]string
	// rerecord is set when a file matched the app's bundled build instead
	// of the record (dev builds refresh installed plugins from the bundle).
	rerecord bool
}

func (e *Engine) pluginFiles(vault string, rec installer.Record) (*pluginFiles, error) {
	pf := &pluginFiles{e: e, vault: vault, rec: rec}
	want, err := e.installer.Files(vault, rec.ID)
	if err != nil {
		return nil, err
	}
	pf.want = want
	if e.bundled != "" {
		if b, err := digestFiles(filepath.Join(e.bundled, rec.ID)); err == nil {
			pf.bundled = b
		}
	}
	dir := e.pluginDir(vault, rec.ID, rec.Version)
	raw, err := os.ReadFile(filepath.Join(dir, releases.SumsName))
	if err != nil {
		return nil, pf.refuse(releases.SumsName, err)
	}
	if err := pf.check(releases.SumsName, raw); err != nil {
		return nil, err
	}
	sums, err := releases.ParseSums(raw)
	if err != nil {
		return nil, pf.refuse(releases.SumsName, err)
	}
	pf.sums = sums
	return pf, nil
}

func (pf *pluginFiles) file(name string) string {
	return "plugins/" + pf.vault + "/" + pf.rec.ID + "/" + pf.rec.Version + "/" + name
}

func (pf *pluginFiles) refuse(name string, cause error) error {
	return pf.e.keys.Refuse(pf.vault, pf.file(name), cause)
}

// check compares body, the bytes just read of file name, with the
// installed list (when it has digests) and, for code, SHA256SUMS.
func (pf *pluginFiles) check(name string, body []byte) error {
	got := installer.Digest(body)
	if pf.want != nil {
		want, ok := pf.want[name]
		switch {
		case ok && want == got:
		case pf.bundled != nil && pf.bundled[name] == got:
			pf.rerecord = true
		case !ok:
			return pf.refuse(name, statemac.ErrMissing)
		default:
			return pf.refuse(name, statemac.ErrMismatch)
		}
	}
	if pf.sums != nil && isCode(name) {
		if want, ok := pf.sums[name]; !ok || !strings.EqualFold(want, got) {
			return pf.refuse(name, fmt.Errorf("does not match the release's %s", releases.SumsName))
		}
	}
	if pf.assets != nil && isCode(name) {
		if want, ok := pf.assets[name]; !ok || !strings.EqualFold(strings.TrimPrefix(want, "sha256:"), got) {
			return pf.refuse(name, errors.New("does not match the digest in the installed cvplugin.yaml"))
		}
	}
	return nil
}

// read reads and checks one installed file.
func (pf *pluginFiles) read(name string) ([]byte, error) {
	body, err := os.ReadFile(filepath.Join(pf.e.pluginDir(pf.vault, pf.rec.ID, pf.rec.Version), name))
	if err != nil {
		return nil, err
	}
	if err := pf.check(name, body); err != nil {
		return nil, err
	}
	return body, nil
}

// manifest reads, checks and parses cvplugin.yaml.
func (pf *pluginFiles) manifest() (*manifest.Manifest, error) {
	raw, err := pf.read("cvplugin.yaml")
	if err != nil {
		return nil, err
	}
	m, err := manifest.Parse(raw)
	if err != nil {
		return nil, err
	}
	pf.assets = m.Assets
	return m, nil
}

// done records the bundled build's digests after a dev refresh.
func (pf *pluginFiles) done() {
	if pf.rerecord {
		_ = pf.e.installer.RecordFiles(pf.vault, pf.rec.ID)
	}
}

func isCode(name string) bool {
	return name == "plugin.wasm" || strings.Contains(name, "-linux-")
}

func digestFiles(dir string) (map[string]string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, e := range ents {
		if !e.Type().IsRegular() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		out[e.Name()] = installer.Digest(b)
	}
	return out, nil
}

// refusePlugin records that a plugin was not started because its files
// or records were refused.
func (e *Engine) refusePlugin(vault, id string, err error) {
	e.auditStartFailure(vault, id, err)
}

// SetFolderCheck sets what says whether installing from a folder is on
// (the app's authenticated switch). The installer asks it before a first
// install from a folder and before every update of one.
func (e *Engine) SetFolderCheck(check func(context.Context) error) {
	if e == nil {
		return
	}
	e.mu.Lock()
	e.folderCheck = check
	e.mu.Unlock()
}

// folderAllowed answers the installer. Without a check, a release build
// refuses: nothing vouches for the switch.
func (e *Engine) folderAllowed(ctx context.Context, appVersion string) error {
	e.mu.Lock()
	check := e.folderCheck
	e.mu.Unlock()
	if check != nil {
		return check(ctx)
	}
	if appVersion != "" && appVersion != "dev" {
		return installer.ErrFolderOff
	}
	return nil
}
