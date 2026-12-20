package resolver

import (
	"fmt"
	"sort"
	"strings"

	"github.com/dlebee/credential-vault/core/ports/toolsrc"
)

// ConflictRange is [ConflictError.Reason] when no locked version of a tool
// satisfies every plugin that asked for it.
const ConflictRange = "no version satisfies every range"

// ConflictFile is [ConflictError.Reason] when plugins locked one version
// as two different files.
const ConflictFile = "locked files disagree"

// ConflictError is returned by [MergeVault] when a vault cannot share one
// file for a tool. Wants lists every plugin that asked for it.
type ConflictError struct {
	// Tool is the tool name.
	Tool string
	// Reason is [ConflictRange] or [ConflictFile].
	Reason string
	// Wants is one entry per plugin, sorted by plugin id.
	Wants []Want
}

// Want is one plugin's locked file and the range it must satisfy.
type Want struct {
	// Plugin is the plugin id.
	Plugin string
	// Release is the plugin version.
	Release string
	// Range is the constraint from that plugin's lock.
	Range string
	// Version is the version that plugin locked.
	Version string
	// SHA256 is the digest that plugin locked.
	SHA256 string
	// VerifiedBy is how that plugin's digest was checked.
	VerifiedBy string
}

// Error describes the conflict, including each plugin's range and lock.
func (e *ConflictError) Error() string {
	if e == nil {
		return "resolver: vault tool conflict"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "resolver: tool %s: %s", e.Tool, e.Reason)
	for _, w := range e.Wants {
		fmt.Fprintf(&b, "\n\t%s %s: range %q locked %s sha256 %s", w.Plugin, w.Release, w.Range, w.Version, w.SHA256)
	}
	return b.String()
}

// Vault is the set of tool files installed in one vault.
type Vault struct {
	// Arch is the CPU arch every lock was resolved for.
	Arch string `json:"arch"`
	// Tools is one file per tool name, sorted by name. Empty means the
	// vault's plugins install no tools.
	Tools []VaultTool `json:"tools"`
}

// VaultTool is the one file chosen for a tool that several plugins may share.
type VaultTool struct {
	// Name is the tool.
	Name string `json:"name"`
	// Version is the exact version that satisfies every plugin's range.
	Version string `json:"version"`
	// URL is where [Fetch] downloads the file.
	URL string `json:"url"`
	// SHA256 is the lowercase hex digest of the file.
	SHA256 string `json:"sha256"`
	// Size is the file length in bytes, or zero when no lock recorded one.
	Size int64 `json:"size,omitempty"`
	// VerifiedBy names who vouched for the digest. A published checksum
	// is kept in preference to a pin when both describe the same bytes.
	VerifiedBy string `json:"verifiedBy"`
	// Optional is true only when every plugin that asked marked the tool optional.
	Optional bool `json:"optional,omitempty"`
	// NeededBy is every plugin that asked for this tool, sorted by plugin id.
	NeededBy []Requirement `json:"neededBy"`
}

// Requirement is one plugin's constraint on a shared tool.
type Requirement struct {
	// Plugin is the plugin id.
	Plugin string `json:"plugin"`
	// Release is the plugin version.
	Release string `json:"release"`
	// Range is the constraint from that plugin's lock.
	Range string `json:"range"`
	// Optional is true when that plugin marked the tool optional.
	Optional bool `json:"optional,omitempty"`
}

// Locked returns the file [Fetch] downloads for this shared tool.
// The returned range is empty; the constraints live on [VaultTool.NeededBy].
func (t VaultTool) Locked() Locked {
	return Locked{
		Name:       t.Name,
		Version:    t.Version,
		URL:        t.URL,
		SHA256:     t.SHA256,
		Size:       t.Size,
		VerifiedBy: t.VerifiedBy,
		Optional:   t.Optional,
	}
}

type ask struct {
	plugin  string
	release string
	tool    Locked
	sum     string
}

// MergeVault picks one file per tool name across locks. The chosen version
// is the highest locked version that satisfies every plugin's range. Plugins
// that did not lock that version still accept it when it sits inside their
// range. Two locks of the same version with different digests are a conflict.
// Locks must name the same arch. The same plugin id twice is an error.
// An empty list is an empty vault.
func MergeVault(locks []Lock) (Vault, error) {
	if len(locks) == 0 {
		return Vault{Tools: []VaultTool{}}, nil
	}
	seenPlugin := map[string]bool{}
	var arch string
	groups := map[string][]ask{}
	for _, lock := range locks {
		if !validID(lock.Plugin) {
			return Vault{}, fmt.Errorf("resolver: vault: bad plugin id %q", lock.Plugin)
		}
		if !validText(lock.Version) {
			return Vault{}, fmt.Errorf("resolver: vault: %s: bad plugin version %q", lock.Plugin, lock.Version)
		}
		if seenPlugin[lock.Plugin] {
			return Vault{}, fmt.Errorf("resolver: vault: plugin %s listed twice", lock.Plugin)
		}
		seenPlugin[lock.Plugin] = true
		if err := archError(lock.Arch); err != nil {
			return Vault{}, fmt.Errorf("resolver: vault: %s: %w", lock.Plugin, err)
		}
		if arch == "" {
			arch = lock.Arch
		} else if lock.Arch != arch {
			return Vault{}, fmt.Errorf("resolver: vault: arch %s and %s", arch, lock.Arch)
		}
		seenTool := map[string]bool{}
		for _, tool := range lock.Tools {
			if seenTool[tool.Name] {
				return Vault{}, fmt.Errorf("resolver: vault: %s: tool %s listed twice", lock.Plugin, tool.Name)
			}
			seenTool[tool.Name] = true
			sum, err := prepareAsk(lock.Plugin, tool)
			if err != nil {
				return Vault{}, err
			}
			groups[tool.Name] = append(groups[tool.Name], ask{
				plugin:  lock.Plugin,
				release: lock.Version,
				tool:    tool,
				sum:     sum,
			})
		}
	}
	names := make([]string, 0, len(groups))
	for name := range groups {
		names = append(names, name)
	}
	sort.Strings(names)
	out := Vault{Arch: arch, Tools: make([]VaultTool, 0, len(names))}
	for _, name := range names {
		tool, err := pickTool(name, groups[name])
		if err != nil {
			return Vault{}, err
		}
		out.Tools = append(out.Tools, tool)
	}
	return out, nil
}

func prepareAsk(plugin string, tool Locked) (string, error) {
	if !validID(tool.Name) {
		return "", fmt.Errorf("resolver: vault: %s: bad tool name %q", plugin, tool.Name)
	}
	if _, err := toolsrc.Compare(tool.Version, tool.Version); err != nil {
		return "", fmt.Errorf("resolver: vault: %s %s: %w", plugin, tool.Name, err)
	}
	if strings.TrimSpace(tool.Range) == "" {
		return "", fmt.Errorf("resolver: vault: %s %s: range is empty", plugin, tool.Name)
	}
	if _, err := toolsrc.ParseRange(tool.Range); err != nil {
		return "", fmt.Errorf("resolver: vault: %s %s: %w", plugin, tool.Name, err)
	}
	sum, err := normalizeSHA256(tool.SHA256)
	if err != nil {
		return "", fmt.Errorf("resolver: vault: %s %s: %w", plugin, tool.Name, err)
	}
	if err := checkURL(tool.URL); err != nil {
		return "", fmt.Errorf("resolver: vault: %s %s: %w", plugin, tool.Name, err)
	}
	if !validText(tool.VerifiedBy) {
		return "", fmt.Errorf("resolver: vault: %s %s: checksum was not verified", plugin, tool.Name)
	}
	if tool.Size < 0 {
		return "", fmt.Errorf("resolver: vault: %s %s: negative size", plugin, tool.Name)
	}
	return sum, nil
}

func pickTool(name string, asks []ask) (VaultTool, error) {
	sort.Slice(asks, func(i, j int) bool { return asks[i].plugin < asks[j].plugin })
	wants := make([]Want, len(asks))
	for i, a := range asks {
		wants[i] = Want{
			Plugin:     a.plugin,
			Release:    a.release,
			Range:      a.tool.Range,
			Version:    a.tool.Version,
			SHA256:     a.sum,
			VerifiedBy: a.tool.VerifiedBy,
		}
	}
	var viable []int
	for i, a := range asks {
		ok, err := fitsAll(a.tool.Version, asks)
		if err != nil {
			return VaultTool{}, err
		}
		if ok {
			viable = append(viable, i)
		}
	}
	if len(viable) == 0 {
		return VaultTool{}, &ConflictError{Tool: name, Reason: ConflictRange, Wants: wants}
	}
	best := viable[0]
	for _, i := range viable[1:] {
		cmp, err := toolsrc.Compare(asks[i].tool.Version, asks[best].tool.Version)
		if err != nil {
			return VaultTool{}, fmt.Errorf("resolver: vault tool %s: %w", name, err)
		}
		if cmp > 0 {
			best = i
		}
	}
	chosenVer := asks[best].tool.Version
	sha := asks[best].sum
	size := asks[best].tool.Size
	by := asks[best].tool.VerifiedBy
	url := ""
	for _, a := range asks {
		cmp, err := toolsrc.Compare(a.tool.Version, chosenVer)
		if err != nil {
			return VaultTool{}, fmt.Errorf("resolver: vault tool %s: %w", name, err)
		}
		if cmp != 0 {
			continue
		}
		if a.sum != sha {
			return VaultTool{}, &ConflictError{Tool: name, Reason: ConflictFile, Wants: wants}
		}
		if a.tool.Size > 0 && size > 0 && a.tool.Size != size {
			return VaultTool{}, &ConflictError{Tool: name, Reason: ConflictFile, Wants: wants}
		}
		if size == 0 {
			size = a.tool.Size
		}
		if by == "pin" && a.tool.VerifiedBy != "pin" {
			by = a.tool.VerifiedBy
		}
		if url == "" {
			url = a.tool.URL
		}
	}
	needed := make([]Requirement, len(asks))
	allOptional := true
	for i, a := range asks {
		needed[i] = Requirement{
			Plugin:   a.plugin,
			Release:  a.release,
			Range:    a.tool.Range,
			Optional: a.tool.Optional,
		}
		if !a.tool.Optional {
			allOptional = false
		}
	}
	return VaultTool{
		Name:       name,
		Version:    chosenVer,
		URL:        url,
		SHA256:     sha,
		Size:       size,
		VerifiedBy: by,
		Optional:   allOptional,
		NeededBy:   needed,
	}, nil
}

func fitsAll(version string, asks []ask) (bool, error) {
	for _, a := range asks {
		rng, err := toolsrc.ParseRange(a.tool.Range)
		if err != nil {
			return false, fmt.Errorf("resolver: vault: %s %s: %w", a.plugin, a.tool.Name, err)
		}
		ok, err := rng.Match(version)
		if err != nil {
			return false, fmt.Errorf("resolver: vault: %s %s: %w", a.plugin, a.tool.Name, err)
		}
		if !ok {
			return false, nil
		}
	}
	return true, nil
}
