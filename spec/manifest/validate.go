package manifest

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

var (
	idRE          = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)
	varNameRE     = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]*$`)
	ownerRE       = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,37}[A-Za-z0-9])?$`)
	repoRE        = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`)
	pathSegRE     = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`)
	assetNameRE   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*$`)
	spdxRE        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+-]*$`)
	semverRE      = regexp.MustCompile(`^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)
	versionRE     = regexp.MustCompile(`^(0|[1-9]\d*)(\.(0|[1-9]\d*))*(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)
	numberRE      = regexp.MustCompile(`^-?(0|[1-9]\d*)(\.\d+)?$`)
	labelRE       = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	fromKindRE    = regexp.MustCompile(`^[a-z][a-z0-9]*$`)
	vaultNameRE   = regexp.MustCompile(`^[A-Za-z0-9-]+$`)
	placeholderRE = regexp.MustCompile(`\{\{([A-Za-z][A-Za-z0-9]*)\}\}`)
	entryRE       = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$`)
	runtimeRE     = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)
	pkgRE         = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*$`)
)

// Validate checks m against the manifest rules.
// Parse already calls Validate. Call it on a manifest built in code.
func (m *Manifest) Validate() error {
	if m == nil {
		return errors.New("manifest: nil manifest")
	}
	if m.Manifest != FormatVersion {
		return fmt.Errorf("manifest: field manifest must be %d", FormatVersion)
	}
	if err := validateID(m.ID); err != nil {
		return err
	}
	if err := validateLine("name", m.Name, true); err != nil {
		return fmt.Errorf("manifest: %w", err)
	}
	if m.Version == "" {
		return errors.New("manifest: version is required")
	}
	if !semverRE.MatchString(m.Version) {
		return fmt.Errorf("manifest: version %q must be a semver without a leading v", m.Version)
	}
	if m.MinApp != "" && !semverRE.MatchString(m.MinApp) {
		return fmt.Errorf("manifest: minApp %q must be a semver without a leading v", m.MinApp)
	}
	if m.Protocol != ProtocolV1 {
		return fmt.Errorf("manifest: protocol %q must be %s", m.Protocol, ProtocolV1)
	}
	if err := validateLine("author", m.Author, true); err != nil {
		return fmt.Errorf("manifest: %w", err)
	}
	if err := validateRepository(m.Repository); err != nil {
		return err
	}
	if err := validatePath(m.Path); err != nil {
		return err
	}
	if err := validateLine("description", m.Description, false); err != nil {
		return fmt.Errorf("manifest: %w", err)
	}
	if err := validateLicense(m.License); err != nil {
		return err
	}
	if err := m.validateVariables(); err != nil {
		return err
	}
	if err := m.validateTools(); err != nil {
		return err
	}
	if err := m.validateRuntimes(); err != nil {
		return err
	}
	if err := m.validateDaemons(); err != nil {
		return err
	}
	if err := m.validateExports(); err != nil {
		return err
	}
	if err := m.validateNetwork(); err != nil {
		return err
	}
	if err := m.validateIntegrations(); err != nil {
		return err
	}
	if err := m.validateAssets(); err != nil {
		return err
	}
	return nil
}

// CheckTag reports whether tag is the GitHub release tag for m.
// With no path the tag is v<version>. With a path it is <path>/v<version>.
func (m *Manifest) CheckTag(tag string) error {
	if m == nil {
		return errors.New("manifest: nil manifest")
	}
	if err := m.Validate(); err != nil {
		return err
	}
	want := releaseTag(m)
	if tag != want {
		return fmt.Errorf("manifest: release tag %q does not match %q", tag, want)
	}
	return nil
}

func releaseTag(m *Manifest) string {
	if m.Path == "" {
		return "v" + m.Version
	}
	return m.Path + "/v" + m.Version
}

func validateID(id string) error {
	if id == "" {
		return errors.New("manifest: id is required")
	}
	if !idRE.MatchString(id) {
		return fmt.Errorf("manifest: id %q must match [a-z0-9-] and must not start or end with a dash", id)
	}
	return nil
}

func validateLine(field, value string, required bool) error {
	if value == "" {
		if required {
			return fmt.Errorf("%s is required", field)
		}
		return nil
	}
	if len(value) > 1024 {
		return fmt.Errorf("%s is too long", field)
	}
	if strings.ContainsAny(value, "\r\n") {
		return fmt.Errorf("%s must be a single line", field)
	}
	if strings.TrimSpace(value) != value || strings.TrimSpace(value) == "" {
		return fmt.Errorf("%s must be a single non-empty line", field)
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return fmt.Errorf("%s contains a control character", field)
		}
	}
	return nil
}

func validateLicense(license string) error {
	if license == "" {
		return nil
	}
	if err := validateLine("license", license, true); err != nil {
		return fmt.Errorf("manifest: %w", err)
	}
	if !spdxRE.MatchString(license) {
		return fmt.Errorf("manifest: license %q must be one SPDX identifier", license)
	}
	return nil
}

func validateRepository(repo string) error {
	const prefix = "github.com/"
	if !strings.HasPrefix(repo, prefix) {
		return fmt.Errorf("manifest: repository %q must be github.com/owner/repo", repo)
	}
	rest := strings.TrimPrefix(repo, prefix)
	owner, name, ok := strings.Cut(rest, "/")
	if !ok || owner == "" || name == "" || strings.Contains(name, "/") {
		return fmt.Errorf("manifest: repository %q must be github.com/owner/repo", repo)
	}
	if err := validateOwner(owner); err != nil {
		return fmt.Errorf("manifest: repository %q: %w", repo, err)
	}
	if err := validateRepoName(name); err != nil {
		return fmt.Errorf("manifest: repository %q: %w", repo, err)
	}
	return nil
}

func validateOwner(owner string) error {
	if !ownerRE.MatchString(owner) {
		return fmt.Errorf("owner %q is not a GitHub user or organization", owner)
	}
	return nil
}

func validateRepoName(name string) error {
	if len(name) > 100 || !repoRE.MatchString(name) {
		return fmt.Errorf("repository name %q is invalid", name)
	}
	if strings.HasSuffix(strings.ToLower(name), ".git") {
		return fmt.Errorf("repository name %q must not end in .git", name)
	}
	return nil
}

func validatePath(p string) error {
	if p == "" {
		return nil
	}
	if strings.HasPrefix(p, "/") || strings.HasPrefix(p, "\\") || strings.Contains(p, "\\") {
		return fmt.Errorf("manifest: path %q must be a relative folder", p)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." || !pathSegRE.MatchString(seg) {
			return fmt.Errorf("manifest: path %q must be a relative folder without \"..\"", p)
		}
	}
	return nil
}

func (m *Manifest) validateVariables() error {
	for _, name := range sortedKeys(m.Variables) {
		if name == "vault" || name == "plugin" {
			return fmt.Errorf("manifest: variable %q is reserved", name)
		}
		if !varNameRE.MatchString(name) {
			return fmt.Errorf("manifest: variable name %q must be a letter followed by letters or digits", name)
		}
		v := m.Variables[name]
		if err := validateLine("description", v.Description, true); err != nil {
			return fmt.Errorf("manifest: variable %q: %w", name, err)
		}
		switch v.Type {
		case VarHost, VarText, VarNumber:
		default:
			return fmt.Errorf("manifest: variable %q: type must be host, text, or number", name)
		}
		if v.Pattern != "" {
			if v.Type == VarHost {
				return fmt.Errorf("manifest: variable %q: pattern is only valid for text and number", name)
			}
			if _, err := regexp.Compile(v.Pattern); err != nil {
				return fmt.Errorf("manifest: variable %q: pattern: %w", name, err)
			}
		}
		if !v.Custom && len(v.Choices) == 0 {
			return fmt.Errorf("manifest: variable %q: needs choices or custom: true", name)
		}
		seen := make(map[string]struct{}, len(v.Choices))
		for _, choice := range v.Choices {
			if _, dup := seen[choice]; dup {
				return fmt.Errorf("manifest: variable %q: duplicate choice %q", name, choice)
			}
			seen[choice] = struct{}{}
			if err := v.checkValue(choice, false); err != nil {
				return fmt.Errorf("manifest: variable %q: choice %q: %w", name, choice, err)
			}
		}
	}
	return nil
}

func (m *Manifest) validateTools() error {
	for _, name := range sortedKeys(m.Tools) {
		if !idRE.MatchString(name) {
			return fmt.Errorf("manifest: tool name %q must match [a-z0-9-] and must not start or end with a dash", name)
		}
		if err := validateTool(name, m.Tools[name]); err != nil {
			return err
		}
	}
	return nil
}

func validateTool(name string, tool Tool) error {
	if strings.TrimSpace(tool.Version) == "" {
		return fmt.Errorf("manifest: tool %q: version is required", name)
	}
	if err := parseRange(tool.Version); err != nil {
		return fmt.Errorf("manifest: tool %q: %w", name, err)
	}
	if tool.From != "" && tool.URL != "" {
		return fmt.Errorf("manifest: tool %q: set from or url, not both", name)
	}
	if tool.URL != "" || tool.SHA256 != "" {
		if tool.URL == "" || tool.SHA256 == "" {
			return fmt.Errorf("manifest: tool %q: url and sha256 must be set together", name)
		}
		if !versionRE.MatchString(tool.Version) {
			return fmt.Errorf("manifest: tool %q: a pinned url needs an exact version", name)
		}
		if err := validateHTTPS(tool.URL); err != nil {
			return fmt.Errorf("manifest: tool %q: %w", name, err)
		}
		if err := validateHex64(tool.SHA256); err != nil {
			return fmt.Errorf("manifest: tool %q: sha256 %w", name, err)
		}
	}
	if err := validateFrom(tool.From); err != nil {
		return fmt.Errorf("manifest: tool %q: %w", name, err)
	}
	if tool.Description != "" {
		if err := validateLine("description", tool.Description, false); err != nil {
			return fmt.Errorf("manifest: tool %q: %w", name, err)
		}
	}
	if tool.Suggest != "" && !idRE.MatchString(tool.Suggest) {
		return fmt.Errorf("manifest: tool %q: suggest %q must match [a-z0-9-]", name, tool.Suggest)
	}
	if err := validateToolSource(name, tool); err != nil {
		return err
	}
	if err := validateCheck(name, tool.Check); err != nil {
		return err
	}
	if err := validateLauncher(name, tool.Launcher); err != nil {
		return err
	}
	return validateToolEnv(name, tool.Env)
}

var envKeyRE = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)

func validateToolEnv(name string, env []string) error {
	if len(env) > 16 {
		return fmt.Errorf("manifest: tool %q: env has more than 16 lines", name)
	}
	for i, line := range env {
		key, val, ok := strings.Cut(line, "=")
		if !ok || !envKeyRE.MatchString(key) || len(val) > 1024 || strings.ContainsAny(val, "\x00\r\n") {
			return fmt.Errorf("manifest: tool %q: env[%d] must be KEY=VALUE", name, i)
		}
		if key == "PATH" || key == "LD_PRELOAD" || key == "LD_LIBRARY_PATH" {
			return fmt.Errorf("manifest: tool %q: env[%d] may not set %s", name, i, key)
		}
	}
	return nil
}

func validateToolSource(name string, tool Tool) error {
	if tool.Kind != "" {
		switch tool.Kind {
		case "binary", "tar.gz", "zip", "rpm", "wheel":
		default:
			return fmt.Errorf("manifest: tool %q: kind %q must be binary, tar.gz, zip, rpm, or wheel", name, tool.Kind)
		}
	}
	if tool.Asset != "" {
		if err := validatePattern("asset", tool.Asset); err != nil {
			return fmt.Errorf("manifest: tool %q: %w", name, err)
		}
	}
	if tool.Checksum != "" {
		if err := validatePattern("checksum", tool.Checksum); err != nil {
			return fmt.Errorf("manifest: tool %q: %w", name, err)
		}
	}
	if tool.Member != "" {
		if err := validateMember(tool.Member); err != nil {
			return fmt.Errorf("manifest: tool %q: %w", name, err)
		}
	}
	if tool.TagPrefix != "" {
		if err := validateLine("tagPrefix", tool.TagPrefix, true); err != nil {
			return fmt.Errorf("manifest: tool %q: %w", name, err)
		}
		if strings.ContainsAny(tool.TagPrefix, "/\\") {
			return fmt.Errorf("manifest: tool %q: tagPrefix must not contain a path separator", name)
		}
	}
	if tool.Entry != "" {
		if !entryRE.MatchString(tool.Entry) {
			return fmt.Errorf("manifest: tool %q: entry %q must be a Python module name", name, tool.Entry)
		}
	}
	return nil
}

func validatePattern(field, pattern string) error {
	if err := validateLine(field, pattern, true); err != nil {
		return err
	}
	if strings.ContainsAny(pattern, "/\\") {
		return fmt.Errorf("%s must be a file name pattern, not a path", field)
	}
	return nil
}

func validateMember(member string) error {
	if err := validateLine("member", member, true); err != nil {
		return err
	}
	if strings.HasPrefix(member, "/") || strings.Contains(member, "\\") || strings.Contains(member, "..") {
		return fmt.Errorf("member %q must be a relative path inside the archive", member)
	}
	for _, seg := range strings.Split(member, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("member %q must be a relative path inside the archive", member)
		}
	}
	return nil
}

func validateCheck(name string, check []string) error {
	if len(check) == 0 {
		return nil
	}
	if len(check) > 16 {
		return fmt.Errorf("manifest: tool %q: check has more than 16 arguments", name)
	}
	if check[0] != name {
		return fmt.Errorf("manifest: tool %q: check argv[0] must be the tool's own name", name)
	}
	for i, arg := range check {
		if arg == "" {
			return fmt.Errorf("manifest: tool %q: check[%d] is empty", name, i)
		}
		if len(arg) > 256 {
			return fmt.Errorf("manifest: tool %q: check[%d] is longer than 256 bytes", name, i)
		}
		if strings.ContainsAny(arg, "\x00\r\n") {
			return fmt.Errorf("manifest: tool %q: check[%d] contains a forbidden character", name, i)
		}
	}
	return nil
}

func validateLauncher(name string, launcher *Launcher) error {
	if launcher == nil {
		return nil
	}
	if len(launcher.Exec) == 0 {
		return fmt.Errorf("manifest: tool %q: launcher.exec is required", name)
	}
	if len(launcher.Exec) > 16 {
		return fmt.Errorf("manifest: tool %q: launcher.exec has more than 16 arguments", name)
	}
	for i, arg := range launcher.Exec {
		if arg == "" || len(arg) > 512 {
			return fmt.Errorf("manifest: tool %q: launcher.exec[%d] is invalid", name, i)
		}
		if strings.ContainsAny(arg, "\x00\r\n") {
			return fmt.Errorf("manifest: tool %q: launcher.exec[%d] contains a forbidden character", name, i)
		}
	}
	for i, line := range launcher.Env {
		if line == "" || len(line) > 1024 || strings.ContainsAny(line, "\x00\r\n") {
			return fmt.Errorf("manifest: tool %q: launcher.env[%d] is invalid", name, i)
		}
	}
	return nil
}

func (m *Manifest) validateRuntimes() error {
	seen := map[string]struct{}{}
	for _, name := range m.Runtimes {
		if !runtimeRE.MatchString(name) {
			return fmt.Errorf("manifest: runtime %q must match [a-z0-9-]", name)
		}
		if _, dup := seen[name]; dup {
			return fmt.Errorf("manifest: duplicate runtime %q", name)
		}
		seen[name] = struct{}{}
	}
	return nil
}

func validateFrom(from string) error {
	if from == "" {
		return nil
	}
	kind, rest, ok := strings.Cut(from, ":")
	if !ok || kind == "" || rest == "" || strings.ContainsAny(rest, " \t\r\n") {
		return fmt.Errorf("from %q must be source:locator", from)
	}
	if !fromKindRE.MatchString(kind) {
		return fmt.Errorf("from %q has an invalid source", from)
	}
	if kind == "azl3" {
		if !pkgRE.MatchString(rest) {
			return fmt.Errorf("from %q must be azl3:<package>", from)
		}
	}
	if kind == "github" {
		owner, name, ok := strings.Cut(rest, "/")
		if !ok || strings.Contains(name, "/") {
			return fmt.Errorf("from %q must be github:owner/repo", from)
		}
		if err := validateOwner(owner); err != nil {
			return fmt.Errorf("from %q: %w", from, err)
		}
		if err := validateRepoName(name); err != nil {
			return fmt.Errorf("from %q: %w", from, err)
		}
	}
	return nil
}

func validateHTTPS(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return fmt.Errorf("url %q must be an https URL without user info", raw)
	}
	return nil
}

func (m *Manifest) validateDaemons() error {
	for _, name := range sortedKeys(m.Daemons) {
		if !idRE.MatchString(name) {
			return fmt.Errorf("manifest: daemon name %q must match [a-z0-9-] and must not start or end with a dash", name)
		}
		for _, chName := range sortedKeys(m.Daemons[name].Channels) {
			if !idRE.MatchString(chName) {
				return fmt.Errorf("manifest: daemon %q: channel name %q must match [a-z0-9-]", name, chName)
			}
			ch := m.Daemons[name].Channels[chName]
			if ch.HTTP2 && !ch.TLS {
				return fmt.Errorf("manifest: daemon %q: channel %q: http2 needs tls", name, chName)
			}
			switch ch.Type {
			case ChannelTCP:
			case ChannelUnix:
				if ch.TLS {
					return fmt.Errorf("manifest: daemon %q: channel %q: tls is only valid for tcp", name, chName)
				}
			default:
				return fmt.Errorf("manifest: daemon %q: channel %q: type must be tcp or unix", name, chName)
			}
		}
	}
	return nil
}

func (m *Manifest) validateExports() error {
	seen := make(map[string]struct{}, len(m.Exports))
	for _, name := range m.Exports {
		if _, dup := seen[name]; dup {
			return fmt.Errorf("manifest: duplicate export %q", name)
		}
		seen[name] = struct{}{}
		if err := m.checkPlaceholders(name); err != nil {
			return fmt.Errorf("manifest: export %q: %w", name, err)
		}
		if err := validateExportTemplate(name); err != nil {
			return fmt.Errorf("manifest: export %q: %w", name, err)
		}
	}
	return nil
}

func validateExportTemplate(name string) error {
	if name == "" {
		return errors.New("path is empty")
	}
	if strings.TrimSpace(name) != name {
		return fmt.Errorf("path %q must not have surrounding whitespace", name)
	}
	if strings.HasPrefix(name, "/") || strings.HasPrefix(name, "\\") {
		return fmt.Errorf("path %q must be relative", name)
	}
	if strings.Contains(name, "\\") || strings.ContainsAny(name, "\r\n\x00") {
		return fmt.Errorf("path %q contains a forbidden character", name)
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("path %q must stay inside the plugin directory", name)
		}
		literal := placeholderRE.ReplaceAllString(seg, "")
		if strings.Contains(literal, ":") || strings.ContainsFunc(literal, unicode.IsSpace) {
			return fmt.Errorf("path %q has an invalid segment %q", name, seg)
		}
	}
	return nil
}

func (m *Manifest) validateNetwork() error {
	if m.NetworkRules == nil {
		return nil
	}
	seen := make(map[string]struct{}, len(m.NetworkRules.Static))
	for _, rule := range m.NetworkRules.Static {
		if _, dup := seen[rule]; dup {
			return fmt.Errorf("manifest: duplicate network rule %q", rule)
		}
		seen[rule] = struct{}{}
		if err := m.validateStaticRule(rule); err != nil {
			return fmt.Errorf("manifest: network rule %q: %w", rule, err)
		}
	}
	return nil
}

func (m *Manifest) validateStaticRule(rule string) error {
	if err := m.checkPlaceholders(rule); err != nil {
		return err
	}
	host, port, err := splitHostPort(rule)
	if err != nil {
		return err
	}
	if !strings.Contains(host, "{{") {
		if err := validateHost(host); err != nil {
			return err
		}
	}
	if !strings.Contains(port, "{{") {
		if err := validatePort(port); err != nil {
			return err
		}
	}
	return nil
}

func (m *Manifest) validateAssets() error {
	if len(m.Assets) == 0 {
		return errors.New("manifest: assets are required")
	}
	if _, ok := m.Assets["plugin.wasm"]; !ok {
		return errors.New("manifest: assets must include plugin.wasm")
	}
	daemonArches := map[string]bool{}
	for _, name := range sortedKeys(m.Assets) {
		if !assetNameRE.MatchString(name) || len(name) > 255 {
			return fmt.Errorf("manifest: asset name %q is invalid", name)
		}
		if err := validateAssetDigest(m.Assets[name]); err != nil {
			return fmt.Errorf("manifest: asset %q: %w", name, err)
		}
		daemon, _, ok := splitDaemonAsset(name)
		if !ok {
			continue
		}
		if _, declared := m.Daemons[daemon]; !declared {
			return fmt.Errorf("manifest: asset %q matches daemon %q which is not declared", name, daemon)
		}
		daemonArches[daemon] = true
	}
	for _, name := range sortedKeys(m.Daemons) {
		if !daemonArches[name] {
			return fmt.Errorf("manifest: daemon %q needs an asset named %s-linux-amd64 or %s-linux-arm64", name, name, name)
		}
	}
	return nil
}

func validateAssetDigest(digest string) error {
	if digest == sampleDigest {
		return nil
	}
	hexPart, ok := strings.CutPrefix(digest, "sha256:")
	if !ok {
		return fmt.Errorf("digest %q must be sha256:<hex>", digest)
	}
	if err := validateHex64(hexPart); err != nil {
		return fmt.Errorf("digest %q must be sha256: and 64 hex digits", digest)
	}
	return nil
}

func validateHex64(s string) error {
	if len(s) != 64 {
		return errors.New("must be 64 hex digits")
	}
	for _, c := range s {
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f', c >= 'A' && c <= 'F':
		default:
			return errors.New("must be 64 hex digits")
		}
	}
	return nil
}

func splitDaemonAsset(name string) (daemon, arch string, ok bool) {
	for _, arch := range []string{"amd64", "arm64"} {
		suffix := "-linux-" + arch
		if !strings.HasSuffix(name, suffix) {
			continue
		}
		daemon = strings.TrimSuffix(name, suffix)
		if daemon == "" || !idRE.MatchString(daemon) {
			return "", "", false
		}
		return daemon, arch, true
	}
	return "", "", false
}

// checkValue reports whether val fits the variable.
// When enforceChoices is true and Custom is false, val must be one of Choices.
func (v Variable) checkValue(val string, enforceChoices bool) error {
	if val == "" {
		return errors.New("value is empty")
	}
	if strings.ContainsAny(val, "{}") {
		return fmt.Errorf("value %q must not contain braces", val)
	}
	switch v.Type {
	case VarHost:
		if err := validateHost(val); err != nil {
			return err
		}
	case VarNumber:
		if !numberRE.MatchString(val) {
			return fmt.Errorf("value %q is not a number", val)
		}
	case VarText:
		if strings.TrimSpace(val) != val || strings.ContainsAny(val, "\r\n") {
			return fmt.Errorf("value %q must be a single line without surrounding space", val)
		}
		for _, r := range val {
			if unicode.IsControl(r) {
				return fmt.Errorf("value %q contains a control character", val)
			}
		}
	default:
		return fmt.Errorf("type %q is unknown", v.Type)
	}
	if v.Pattern != "" {
		re, err := regexp.Compile(v.Pattern)
		if err != nil {
			return err
		}
		if !re.MatchString(val) {
			return fmt.Errorf("value %q does not match pattern", val)
		}
	}
	if enforceChoices && !v.Custom {
		if !slices.Contains(v.Choices, val) {
			return fmt.Errorf("value %q is not one of the choices", val)
		}
	}
	return nil
}

func validateHost(host string) error {
	if host == "" {
		return errors.New("host is empty")
	}
	if host == "*" {
		return errors.New("bare \"*\" is not allowed")
	}
	if strings.ContainsAny(host, "/\\@ \t") || strings.Contains(host, "://") {
		return fmt.Errorf("host %q is not a domain name", host)
	}
	if net.ParseIP(host) != nil {
		return fmt.Errorf("host %q is an IP address", host)
	}
	if strings.HasPrefix(host, "*.") {
		rest := host[2:]
		if rest == "" || strings.Contains(rest, "*") {
			return fmt.Errorf("host %q is not a valid wildcard", host)
		}
		if !strings.Contains(rest, ".") {
			return fmt.Errorf("host %q matches a whole top-level domain", host)
		}
		if err := validateDNS(rest); err != nil {
			return fmt.Errorf("host %q: %w", host, err)
		}
		return nil
	}
	if strings.Contains(host, "*") {
		return fmt.Errorf("host %q: a wildcard is only allowed as *.domain", host)
	}
	if !strings.Contains(host, ".") && host != "localhost" {
		return fmt.Errorf("host %q is a whole top-level domain", host)
	}
	if err := validateDNS(host); err != nil {
		return fmt.Errorf("host %q: %w", host, err)
	}
	return nil
}

func validateDNS(name string) error {
	if len(name) > 253 {
		return fmt.Errorf("name is too long")
	}
	labels := strings.Split(name, ".")
	for _, label := range labels {
		if !labelRE.MatchString(label) {
			return fmt.Errorf("invalid label %q", label)
		}
	}
	return nil
}

func validatePort(port string) error {
	if port == "" || len(port) > 5 || port[0] == '0' {
		return fmt.Errorf("port %q is invalid", port)
	}
	n := 0
	for _, c := range port {
		if c < '0' || c > '9' {
			return fmt.Errorf("port %q is invalid", port)
		}
		n = n*10 + int(c-'0')
	}
	if n < 1 || n > 65535 {
		return fmt.Errorf("port %q is invalid", port)
	}
	return nil
}

func splitHostPort(rule string) (host, port string, err error) {
	i := strings.LastIndex(rule, ":")
	if i <= 0 || i == len(rule)-1 {
		return "", "", errors.New("must be host:port")
	}
	return rule[:i], rule[i+1:], nil
}

func parseRange(s string) error {
	s = strings.TrimSpace(s)
	if s == "" {
		return errors.New("version is empty")
	}
	for _, part := range strings.Fields(s) {
		if err := parseConstraint(part); err != nil {
			return fmt.Errorf("version %q: %w", s, err)
		}
	}
	return nil
}

func parseConstraint(part string) error {
	if strings.HasPrefix(part, "!=") {
		return fmt.Errorf("constraint %q: operator != is not allowed", part)
	}
	rest := part
	for _, op := range []string{">=", "<=", ">", "<", "=", "^", "~"} {
		if strings.HasPrefix(part, op) {
			rest = part[len(op):]
			break
		}
	}
	if rest == "" || !versionRE.MatchString(rest) {
		return fmt.Errorf("constraint %q is not a version constraint", part)
	}
	return nil
}

func (m *Manifest) checkPlaceholders(s string) error {
	names, err := scanPlaceholders(s)
	if err != nil {
		return err
	}
	for _, name := range names {
		if name == "vault" || name == "plugin" {
			continue
		}
		if _, ok := m.Variables[name]; !ok {
			return fmt.Errorf("placeholder {{%s}} is not a built-in or a declared variable", name)
		}
	}
	return nil
}

func scanPlaceholders(s string) ([]string, error) {
	var names []string
	for i := 0; i < len(s); {
		switch s[i] {
		case '{':
			if i+1 >= len(s) || s[i+1] != '{' {
				return nil, fmt.Errorf("invalid placeholder syntax in %q", s)
			}
			loc := placeholderRE.FindStringSubmatchIndex(s[i:])
			if loc == nil || loc[0] != 0 {
				return nil, fmt.Errorf("invalid placeholder in %q", s)
			}
			names = append(names, s[i:][loc[2]:loc[3]])
			i += loc[1]
		case '}':
			return nil, fmt.Errorf("invalid placeholder syntax in %q", s)
		default:
			i++
		}
	}
	return names, nil
}

func pathSegment(val string) error {
	if val == "" || val == "." || val == ".." {
		return errors.New("must be one path segment, never \"/\" or \"..\"")
	}
	if strings.ContainsAny(val, "/\\\x00:") || strings.ContainsFunc(val, unicode.IsSpace) || strings.ContainsFunc(val, unicode.IsControl) {
		return errors.New("must be one path segment, never \"/\" or \"..\"")
	}
	return nil
}

func validateVaultName(name string) error {
	if !vaultNameRE.MatchString(name) {
		return fmt.Errorf("manifest: vault name %q must be letters, digits, and dashes", name)
	}
	return nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

var (
	integrationCallRE = regexp.MustCompile(`^v[1-9][0-9]{0,3}/[a-z][a-z0-9-]{0,62}$`)
	namespaceRE       = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,38}/[a-z0-9-]{1,63}$`)
)

// validateIntegrations checks one manifest on its own. Whether a provided
// call is accepted by its target is checked when both are installed.
func (m *Manifest) validateIntegrations() error {
	in := m.Integrations
	if in == nil {
		return nil
	}
	if len(in.Accepts) > 32 {
		return errors.New("manifest: integrations.accepts has more than 32 calls")
	}
	seen := map[string]bool{}
	for _, c := range in.Accepts {
		if !integrationCallRE.MatchString(c) {
			return fmt.Errorf("manifest: integrations.accepts %q must be v<N>/<call>", c)
		}
		if seen[c] {
			return fmt.Errorf("manifest: integrations.accepts lists %q twice", c)
		}
		seen[c] = true
	}
	if len(in.Accepts) > 0 && len(m.Daemons) == 0 {
		return errors.New("manifest: integrations.accepts needs a daemon to make the calls")
	}
	if len(in.Provides) > 0 && len(m.Daemons) != 1 {
		return errors.New("manifest: integrations.provides needs exactly one daemon to answer the calls")
	}
	for target, p := range in.Provides {
		if err := validateID(target); err != nil {
			return fmt.Errorf("manifest: integrations.provides key: %w", err)
		}
		if target == m.ID {
			return errors.New("manifest: integrations.provides names this plugin itself")
		}
		if !namespaceRE.MatchString(p.Name) || !strings.HasSuffix(p.Name, "/"+target) {
			return fmt.Errorf("manifest: integrations.provides.%s.name %q must be <publisher>/%s", target, p.Name, target)
		}
		if len(p.Calls) == 0 || len(p.Calls) > 32 {
			return fmt.Errorf("manifest: integrations.provides.%s.calls must list 1 to 32 calls", target)
		}
		got := map[string]bool{}
		for _, c := range p.Calls {
			if !integrationCallRE.MatchString(c) {
				return fmt.Errorf("manifest: integrations.provides.%s.calls %q must be v<N>/<call>", target, c)
			}
			if got[c] {
				return fmt.Errorf("manifest: integrations.provides.%s.calls lists %q twice", target, c)
			}
			got[c] = true
		}
	}
	return nil
}
