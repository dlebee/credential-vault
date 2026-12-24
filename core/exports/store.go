package exports

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/spec/manifest"
)

const (
	// MaxFileBytes is the largest export body this package will read or write.
	MaxFileBytes int64 = 1 << 20

	// KindWrite is the audit kind for a file that was written.
	KindWrite = "export.write"
	// KindRemove is the audit kind for a file that was removed.
	KindRemove = "export.remove"
	// KindRefuse is the audit kind for an export the store rejected.
	KindRefuse = "export.refuse"

	// FieldName is the audit field holding the export path relative to the
	// plugin directory, with slash separators.
	FieldName = "name"
	// FieldSize is the audit field holding the file size in bytes, decimal.
	// Writes record the number of bytes written. Removals record the size
	// before the file was deleted. Refusals record the length of the body
	// the caller offered. The field is never the file contents.
	FieldSize = "size"
	// FieldReason is the audit field on a refusal. It is a short fixed
	// phrase. It is not set on writes or removals.
	FieldReason = "reason"

	maxRelBytes  = 64 << 10
	maxNameBytes = 1024
)

// Errors returned by [Store], wrapped with the export name.
var (
	// ErrTraversal means the name is absolute, empty, too long, or leaves
	// the plugin directory.
	ErrTraversal = errors.New("exports: path escapes the plugin directory")
	// ErrUndeclared means the name is not an expanded per-vault export for
	// this vault.
	ErrUndeclared = errors.New("exports: name is not a declared per-vault export")
	// ErrShared means the plugin asked to write a shared export. Only merge
	// writes those files.
	ErrShared = errors.New("exports: shared export is written by merge")
	// ErrSymlink means a path component is a symbolic link. The link is not
	// followed and not replaced.
	ErrSymlink = errors.New("exports: refuses a symlink")
	// ErrTooLarge means a body is larger than [MaxFileBytes].
	ErrTooLarge = errors.New("exports: file exceeds 1 MiB")
	// ErrNoAuditor means the vault has no audit log registered.
	ErrNoAuditor = errors.New("exports: no auditor")
	// ErrNoMerger means a shared export has to be rebuilt and no Merger was given.
	ErrNoMerger = errors.New("exports: no merger")
	// ErrAmbiguous means the manifest has a shared export and more than one
	// per-vault export, so one file per vault cannot feed merge.
	ErrAmbiguous = errors.New("exports: merge needs exactly one per-vault export")
	// ErrFanOut means the per-vault export expands to more than one file for
	// a vault, so merge cannot take a single body for that vault.
	ErrFanOut = errors.New("exports: per-vault export expands to more than one file")
)

var vaultNameRE = regexp.MustCompile(`^[A-Za-z0-9-]+$`)

// Auditor records one export event. *[audit.Log] implements Auditor.
type Auditor interface {
	// Append adds one entry and returns it with the log's timestamp.
	Append(audit.Entry) (audit.Entry, error)
}

// Merger builds one shared export. files maps a vault name to that vault's
// per-vault file. name is the shared path being written, such as "kube/config".
//
// Merge is called with the store lock for that plugin held. It must not call
// back into the [Store]. The map and the slices are valid only for the call.
// Iteration order of files is not significant. A vault with no file yet is
// omitted. Merge is not called when no vault has a file; the shared file is
// removed instead.
type Merger interface {
	// Merge returns the bytes to write at name.
	Merge(name string, files map[string][]byte) ([]byte, error)
}

// MergerFunc adapts a function to a [Merger]. A nil MergerFunc returns [ErrNoMerger].
type MergerFunc func(name string, files map[string][]byte) ([]byte, error)

// Merge calls f.
func (f MergerFunc) Merge(name string, files map[string][]byte) ([]byte, error) {
	if f == nil {
		return nil, ErrNoMerger
	}
	return f(name, files)
}

// Vault is one vault's variable values, used to expand export names.
type Vault struct {
	// Name is the vault name: letters, digits, and dashes.
	Name string
	// Vars maps each declared variable to its values for this vault.
	// Nil means the manifest's exports use no variables.
	Vars map[string][]string
}

// Store is the export directory. Share one Store across goroutines.
// Do not copy a Store.
type Store struct {
	mu       sync.Mutex
	root     string
	auditors map[string]Auditor
	plugins  map[string]*sync.Mutex
	changed  func(plugin string)
}

// Open opens the export directory at root, creating it at mode 0700 if
// needed. root must not be a symbolic link. A root that already exists
// must be a directory.
func Open(root string) (*Store, error) {
	if strings.TrimSpace(root) == "" {
		return nil, errors.New("exports: root is empty")
	}
	root = filepath.Clean(root)
	info, err := os.Lstat(root)
	switch {
	case errors.Is(err, os.ErrNotExist):
		if err := os.MkdirAll(root, 0o700); err != nil {
			return nil, fmt.Errorf("exports: mkdir %s: %w", root, err)
		}
		info, err = os.Lstat(root)
		if err != nil {
			return nil, fmt.Errorf("exports: stat %s: %w", root, err)
		}
	case err != nil:
		return nil, fmt.Errorf("exports: stat %s: %w", root, err)
	}
	if isLink(info) {
		return nil, fmt.Errorf("%w: root", ErrSymlink)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("exports: %s is not a directory", root)
	}
	if err := os.Chmod(root, 0o700); err != nil {
		return nil, fmt.Errorf("exports: chmod %s: %w", root, err)
	}
	return &Store{
		root:     root,
		auditors: map[string]Auditor{},
		plugins:  map[string]*sync.Mutex{},
	}, nil
}

// SetAuditor registers the audit log for vault. Later writes, removals,
// and refusals for vault are appended to it. vault is letters, digits,
// and dashes. a must not be nil.
func (s *Store) SetAuditor(vault string, a Auditor) error {
	if s == nil {
		return errors.New("exports: nil store")
	}
	if !vaultNameRE.MatchString(vault) {
		return fmt.Errorf("exports: vault name %q must be letters, digits, and dashes", vault)
	}
	if a == nil {
		return errors.New("exports: nil auditor")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.auditors[vault] = a
	return nil
}

// Put writes one per-vault export and rebuilds the plugin's shared exports.
//
// name is the expanded relative path from the plugin's export host call.
// vaults is every vault whose per-vault file belongs in the shared merge,
// including vault. The variable values for vault are taken from that entry.
// content is the file body. It is not an audit field.
//
// merge may be nil only when the manifest declares no shared export.
// On success the per-vault file and each shared file are mode 0600, and
// directories along the path are mode 0700.
func (s *Store) Put(m *manifest.Manifest, vault, name string, content []byte, vaults []Vault, merge Merger) error {
	if s == nil {
		return errors.New("exports: nil store")
	}
	if err := checkManifest(m); err != nil {
		return err
	}
	mu := s.lockPlugin(m.ID)
	defer mu.Unlock()
	err := s.put(m, vault, name, content, vaults, merge)
	s.notify(m.ID)
	return err
}

// RemoveVault deletes vault's per-vault exports and rebuilds shared exports
// from remain. removed must not appear in remain. A vault that never wrote
// a file is a no-op for that file. When no per-vault file remains, shared
// files are removed and merge is not called.
func (s *Store) RemoveVault(m *manifest.Manifest, removed Vault, remain []Vault, merge Merger) error {
	if s == nil {
		return errors.New("exports: nil store")
	}
	if err := checkManifest(m); err != nil {
		return err
	}
	mu := s.lockPlugin(m.ID)
	defer mu.Unlock()
	err := s.removeVault(m, removed, remain, merge)
	s.notify(m.ID)
	return err
}

// RemovePlugin deletes the plugin directory. Every regular file under it is
// removed. vaults supplies the variable values used to name per-vault files
// in the audit log. A symbolic link anywhere under the directory is left in
// place and RemovePlugin returns [ErrSymlink] before deleting anything.
// Merge is not called: a removed plugin has no shared file to rebuild.
func (s *Store) RemovePlugin(m *manifest.Manifest, vaults []Vault) error {
	if s == nil {
		return errors.New("exports: nil store")
	}
	if err := checkManifest(m); err != nil {
		return err
	}
	mu := s.lockPlugin(m.ID)
	defer mu.Unlock()
	err := s.removePlugin(m, vaults)
	s.notify(m.ID)
	return err
}

// OnChange has fn called after each Put, RemoveVault and RemovePlugin, also a
// failed one, which may have changed some files. Set it before first use. fn
// must not call the Store.
func (s *Store) OnChange(fn func(plugin string)) { s.changed = fn }

func (s *Store) notify(plugin string) {
	if s.changed != nil {
		s.changed(plugin)
	}
}

func checkManifest(m *manifest.Manifest) error {
	if m == nil {
		return errors.New("exports: nil manifest")
	}
	if err := m.Validate(); err != nil {
		return fmt.Errorf("exports: %w", err)
	}
	return nil
}

func (s *Store) lockPlugin(id string) *sync.Mutex {
	s.mu.Lock()
	mu := s.plugins[id]
	if mu == nil {
		mu = &sync.Mutex{}
		s.plugins[id] = mu
	}
	s.mu.Unlock()
	mu.Lock()
	return mu
}

func (s *Store) auditor(vault string) Auditor {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.auditors[vault]
}

func (s *Store) put(m *manifest.Manifest, vault, name string, content []byte, vaults []Vault, merge Merger) error {
	indexed, err := indexVaults(vaults)
	if err != nil {
		return err
	}
	cur, ok := indexed[vault]
	if !ok {
		return fmt.Errorf("exports: put %s: vault %q is not in the vault list", m.ID, vault)
	}
	if err := safeRel(name); err != nil {
		return s.refuse(vault, m.ID, name, len(content), err)
	}
	per, shared, err := splitExports(m.Exports)
	if err != nil {
		return fmt.Errorf("exports: put %s: %w", m.ID, err)
	}
	if len(shared) > 0 && len(per) > 1 {
		return s.refuse(vault, m.ID, name, len(content), ErrAmbiguous)
	}
	if err := expandAll(m, vaultList(indexed)); err != nil {
		return fmt.Errorf("exports: put %s: %w", m.ID, err)
	}
	allowed, err := expandTemplates(m, vault, cur.Vars, per)
	if err != nil {
		return fmt.Errorf("exports: put %s: %w", m.ID, err)
	}
	sharedNow, err := expandTemplates(m, vault, cur.Vars, shared)
	if err != nil {
		return fmt.Errorf("exports: put %s: %w", m.ID, err)
	}
	if slices.Contains(sharedNow, name) {
		return s.refuse(vault, m.ID, name, len(content), ErrShared)
	}
	if !slices.Contains(allowed, name) {
		return s.refuse(vault, m.ID, name, len(content), ErrUndeclared)
	}
	if int64(len(content)) > MaxFileBytes {
		return s.refuse(vault, m.ID, name, len(content), ErrTooLarge)
	}
	if s.auditor(vault) == nil {
		return fmt.Errorf("exports: put %s/%s: %w", m.ID, name, ErrNoAuditor)
	}
	if _, err := s.chain(m.ID, name, true); err != nil {
		if errors.Is(err, ErrSymlink) {
			return s.refuse(vault, m.ID, name, len(content), err)
		}
		return fmt.Errorf("exports: put %s/%s: %w", m.ID, name, err)
	}

	body := cloneBytes(content)
	ops, err := s.planShared(m, vault, name, body, vaultList(indexed), per, shared, merge)
	if err != nil {
		if errors.Is(err, ErrSymlink) || errors.Is(err, ErrTooLarge) || errors.Is(err, ErrFanOut) {
			return s.refuse(vault, m.ID, name, len(content), err)
		}
		return fmt.Errorf("exports: put %s/%s: %w", m.ID, name, err)
	}
	full, err := s.full(m.ID, name)
	if err != nil {
		return fmt.Errorf("exports: put %s/%s: %w", m.ID, name, err)
	}
	if err := writeAtomic(full, body); err != nil {
		return fmt.Errorf("exports: put %s/%s: %w", m.ID, name, err)
	}
	if err := s.record(vault, m.ID, KindWrite, name, int64(len(body)), ""); err != nil {
		return err
	}
	return s.apply(m.ID, vault, ops)
}

func (s *Store) removeVault(m *manifest.Manifest, removed Vault, remain []Vault, merge Merger) error {
	if !vaultNameRE.MatchString(removed.Name) {
		return fmt.Errorf("exports: vault name %q must be letters, digits, and dashes", removed.Name)
	}
	rest, err := indexVaults(remain)
	if err != nil {
		return err
	}
	if _, ok := rest[removed.Name]; ok {
		return fmt.Errorf("exports: remove %s: vault %q is still in the remaining list", m.ID, removed.Name)
	}
	if s.auditor(removed.Name) == nil {
		return fmt.Errorf("exports: remove %s/%s: %w", m.ID, removed.Name, ErrNoAuditor)
	}
	per, shared, err := splitExports(m.Exports)
	if err != nil {
		return fmt.Errorf("exports: remove %s: %w", m.ID, err)
	}
	if len(shared) > 0 && len(per) > 1 {
		return fmt.Errorf("exports: remove %s: %w", m.ID, ErrAmbiguous)
	}
	if _, err := m.ExpandExports(removed.Name, m.ID, removed.Vars); err != nil {
		return fmt.Errorf("exports: remove %s: %w", m.ID, err)
	}
	if err := expandAll(m, vaultList(rest)); err != nil {
		return fmt.Errorf("exports: remove %s: %w", m.ID, err)
	}
	names, err := expandTemplates(m, removed.Name, removed.Vars, per)
	if err != nil {
		return fmt.Errorf("exports: remove %s: %w", m.ID, err)
	}
	// Plan the shared rebuild before deleting, so a merge error leaves this
	// vault's files in place. The removed vault is not in rest, so its file
	// is not an input.
	ops, err := s.planShared(m, removed.Name, "", nil, vaultList(rest), per, shared, merge)
	if err != nil {
		return fmt.Errorf("exports: remove %s: %w", m.ID, err)
	}
	// Shared names that only the removed vault expanded must be deleted too.
	oldShared, err := expandTemplates(m, removed.Name, removed.Vars, shared)
	if err != nil {
		return fmt.Errorf("exports: remove %s: %w", m.ID, err)
	}
	keeping := map[string]struct{}{}
	for _, op := range ops {
		keeping[op.name] = struct{}{}
	}
	for _, name := range oldShared {
		if _, ok := keeping[name]; ok {
			continue
		}
		ops = append(ops, sharedOp{name: name, remove: true})
	}
	// Write the rebuilt shared files before deleting. Deleting first can
	// remove a directory that the shared write still needs.
	if err := s.apply(m.ID, removed.Name, ops); err != nil {
		return err
	}
	for _, name := range names {
		if err := s.deleteAndRecord(m.ID, removed.Name, name); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) removePlugin(m *manifest.Manifest, vaults []Vault) error {
	indexed, err := indexVaults(vaults)
	if err != nil {
		return err
	}
	for name := range indexed {
		if s.auditor(name) == nil {
			return fmt.Errorf("exports: remove plugin %s: vault %s: %w", m.ID, name, ErrNoAuditor)
		}
	}
	base := filepath.Join(s.root, m.ID)
	info, err := os.Lstat(base)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("exports: remove plugin %s: %w", m.ID, err)
	}
	if isLink(info) {
		return fmt.Errorf("exports: remove plugin %s: %w", m.ID, ErrSymlink)
	}
	if !info.IsDir() {
		return fmt.Errorf("exports: remove plugin %s: not a directory", m.ID)
	}
	files, err := s.pluginFiles(m.ID)
	if err != nil {
		return fmt.Errorf("exports: remove plugin %s: %w", m.ID, err)
	}
	per, shared, err := splitExports(m.Exports)
	if err != nil {
		return fmt.Errorf("exports: remove plugin %s: %w", m.ID, err)
	}
	owners := map[string][]string{}
	for _, v := range vaultList(indexed) {
		names, err := expandTemplates(m, v.Name, v.Vars, per)
		if err != nil {
			return fmt.Errorf("exports: remove plugin %s: %w", m.ID, err)
		}
		for _, name := range names {
			owners[name] = append(owners[name], v.Name)
		}
		sharedNames, err := expandTemplates(m, v.Name, v.Vars, shared)
		if err != nil {
			return fmt.Errorf("exports: remove plugin %s: %w", m.ID, err)
		}
		for _, name := range sharedNames {
			owners[name] = append(owners[name], v.Name)
		}
	}
	allVaults := make([]string, 0, len(indexed))
	for name := range indexed {
		allVaults = append(allVaults, name)
	}
	slices.Sort(allVaults)

	type item struct {
		rel   string
		full  string
		size  int64
		audit []string
	}
	var items []item
	for _, f := range files {
		who := uniq(owners[f.rel])
		if len(who) == 0 {
			who = allVaults
		}
		if len(who) == 0 {
			return fmt.Errorf("exports: remove plugin %s: %s: %w", m.ID, f.rel, ErrNoAuditor)
		}
		items = append(items, item{rel: f.rel, full: f.full, size: f.size, audit: who})
	}
	// Deepest paths first so a directory is empty when it is removed.
	slices.SortFunc(items, func(a, b item) int {
		da := strings.Count(a.rel, "/")
		db := strings.Count(b.rel, "/")
		if da != db {
			return db - da
		}
		return strings.Compare(b.rel, a.rel)
	})
	for _, it := range items {
		if err := os.Remove(it.full); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("exports: remove plugin %s: %s: %w", m.ID, it.rel, err)
		}
		for _, vault := range it.audit {
			if err := s.record(vault, m.ID, KindRemove, it.rel, it.size, ""); err != nil {
				return err
			}
		}
	}
	if err := removeEmptyTree(base); err != nil {
		return fmt.Errorf("exports: remove plugin %s: %w", m.ID, err)
	}
	return nil
}

type diskFile struct {
	rel  string
	full string
	size int64
}

// pluginFiles lists regular files under the plugin directory. A symlink
// anywhere in the tree returns [ErrSymlink] and does not follow it.
func (s *Store) pluginFiles(plugin string) ([]diskFile, error) {
	base := filepath.Join(s.root, plugin)
	var out []diskFile
	err := filepath.WalkDir(base, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == base {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if isLink(info) {
			return fmt.Errorf("%w: %s", ErrSymlink, path)
		}
		if info.IsDir() {
			return nil
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("exports: %s is not a regular file", path)
		}
		rel, err := filepath.Rel(base, path)
		if err != nil {
			return err
		}
		if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return ErrTraversal
		}
		out = append(out, diskFile{
			rel:  filepath.ToSlash(rel),
			full: path,
			size: info.Size(),
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

type sharedOp struct {
	name   string
	data   []byte
	remove bool
}

// planShared decides the shared writes and removals for one plugin.
// overlayName is the per-vault file about to be written. An empty overlay
// name means that vault contributes no file (it is being removed).
func (s *Store) planShared(m *manifest.Manifest, trigger, overlayName string, overlay []byte, vaults []Vault, per, shared []string, merge Merger) ([]sharedOp, error) {
	if len(shared) == 0 {
		return nil, nil
	}
	if len(per) != 1 {
		return nil, ErrAmbiguous
	}
	files, err := s.collect(m, per[0], vaults, trigger, overlayName, overlay)
	if err != nil {
		return nil, err
	}
	var targets []string
	seen := map[string]struct{}{}
	for _, tmpl := range shared {
		names, err := expandUnion(m, tmpl, vaults)
		if err != nil {
			return nil, err
		}
		for _, name := range names {
			if _, ok := seen[name]; ok {
				continue
			}
			seen[name] = struct{}{}
			targets = append(targets, name)
		}
	}
	if len(files) == 0 {
		ops := make([]sharedOp, 0, len(targets))
		for _, name := range targets {
			ops = append(ops, sharedOp{name: name, remove: true})
		}
		return ops, nil
	}
	if len(targets) == 0 {
		return nil, nil
	}
	if merge == nil {
		return nil, ErrNoMerger
	}
	for _, name := range targets {
		if _, err := s.chain(m.ID, name, true); err != nil {
			return nil, err
		}
	}
	ops := make([]sharedOp, 0, len(targets))
	for _, name := range targets {
		got, err := merge.Merge(name, cloneFiles(files))
		if err != nil {
			return nil, fmt.Errorf("merge %s: %w", name, err)
		}
		if int64(len(got)) > MaxFileBytes {
			return nil, fmt.Errorf("%w: merge %s returned %d bytes", ErrTooLarge, name, len(got))
		}
		ops = append(ops, sharedOp{name: name, data: cloneBytes(got)})
	}
	return ops, nil
}

func (s *Store) collect(m *manifest.Manifest, tmpl string, vaults []Vault, overlayVault, overlayName string, overlay []byte) (map[string][]byte, error) {
	files := map[string][]byte{}
	for _, v := range vaults {
		names, err := expandTemplates(m, v.Name, v.Vars, []string{tmpl})
		if err != nil {
			return nil, err
		}
		if len(names) == 0 {
			continue
		}
		if len(names) > 1 {
			return nil, fmt.Errorf("%w: %q for vault %s", ErrFanOut, tmpl, v.Name)
		}
		name := names[0]
		if v.Name == overlayVault && name == overlayName {
			files[v.Name] = cloneBytes(overlay)
			continue
		}
		body, err := s.readExport(m.ID, name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		files[v.Name] = body
	}
	return files, nil
}

func (s *Store) apply(plugin, vault string, ops []sharedOp) error {
	for _, op := range ops {
		if op.remove {
			if err := s.deleteAndRecord(plugin, vault, op.name); err != nil {
				return err
			}
			continue
		}
		full, err := s.full(plugin, op.name)
		if err != nil {
			return fmt.Errorf("exports: write %s/%s: %w", plugin, op.name, err)
		}
		if err := writeAtomic(full, op.data); err != nil {
			return fmt.Errorf("exports: write %s/%s: %w", plugin, op.name, err)
		}
		if err := s.record(vault, plugin, KindWrite, op.name, int64(len(op.data)), ""); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) deleteAndRecord(plugin, vault, name string) error {
	size, existed, err := s.removeExport(plugin, name)
	if err != nil {
		return fmt.Errorf("exports: remove %s/%s: %w", plugin, name, err)
	}
	if !existed {
		return nil
	}
	return s.record(vault, plugin, KindRemove, name, size, "")
}

func (s *Store) record(vault, plugin, kind, name string, size int64, reason string) error {
	a := s.auditor(vault)
	if a == nil {
		return fmt.Errorf("exports: %s: %w", vault, ErrNoAuditor)
	}
	fields := map[string]string{
		FieldName: clip(name),
		FieldSize: strconv.FormatInt(size, 10),
	}
	if reason != "" {
		fields[FieldReason] = clip(reason)
	}
	if _, err := a.Append(audit.Entry{
		Vault:  vault,
		Plugin: plugin,
		Kind:   kind,
		Fields: fields,
	}); err != nil {
		return fmt.Errorf("exports: audit %s: %w", kind, err)
	}
	return nil
}

func (s *Store) refuse(vault, plugin, name string, size int, cause error) error {
	if vaultNameRE.MatchString(vault) && s.auditor(vault) != nil {
		if err := s.record(vault, plugin, KindRefuse, name, int64(size), cause.Error()); err != nil {
			return fmt.Errorf("exports: %s: %w (audit: %v)", clip(name), cause, err)
		}
	}
	return fmt.Errorf("exports: %s: %w", clip(name), cause)
}

func indexVaults(vaults []Vault) (map[string]Vault, error) {
	out := make(map[string]Vault, len(vaults))
	for _, v := range vaults {
		if !vaultNameRE.MatchString(v.Name) {
			return nil, fmt.Errorf("exports: vault name %q must be letters, digits, and dashes", v.Name)
		}
		if _, ok := out[v.Name]; ok {
			return nil, fmt.Errorf("exports: vault %q is listed twice", v.Name)
		}
		out[v.Name] = v
	}
	return out, nil
}

func vaultList(indexed map[string]Vault) []Vault {
	names := make([]string, 0, len(indexed))
	for name := range indexed {
		names = append(names, name)
	}
	slices.Sort(names)
	out := make([]Vault, 0, len(names))
	for _, name := range names {
		out = append(out, indexed[name])
	}
	return out
}

func splitExports(exports []string) (per, shared []string, err error) {
	for _, name := range exports {
		// {{vault}} is the whole placeholder. {{vaulted}} does not contain it.
		if strings.Contains(name, "{{vault}}") {
			per = append(per, name)
		} else {
			shared = append(shared, name)
		}
	}
	return per, shared, nil
}

func expandAll(m *manifest.Manifest, vaults []Vault) error {
	for _, v := range vaults {
		if _, err := m.ExpandExports(v.Name, m.ID, v.Vars); err != nil {
			return err
		}
	}
	return nil
}

func uniq(in []string) []string {
	if len(in) < 2 {
		return append([]string(nil), in...)
	}
	out := append([]string(nil), in...)
	slices.Sort(out)
	return slices.Compact(out)
}

func expandTemplates(m *manifest.Manifest, vault string, vars map[string][]string, templates []string) ([]string, error) {
	if len(templates) == 0 {
		return nil, nil
	}
	sub := *m
	sub.Exports = templates
	return sub.ExpandExports(vault, m.ID, vars)
}

func expandUnion(m *manifest.Manifest, tmpl string, vaults []Vault) ([]string, error) {
	seen := map[string]struct{}{}
	var out []string
	for _, v := range vaults {
		names, err := expandTemplates(m, v.Name, v.Vars, []string{tmpl})
		if err != nil {
			return nil, err
		}
		for _, name := range names {
			if _, ok := seen[name]; ok {
				continue
			}
			seen[name] = struct{}{}
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out, nil
}
