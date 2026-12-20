package manifest

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	maxManifestBytes = 1 << 20
	maxDepth         = 16
)

// sampleDigest is the placeholder used by the agreed sample manifests.
const sampleDigest = "sha256:\u2026"

var (
	reTool       = regexp.MustCompile(`^tools\[[^\[\]]+\]$`)
	reDaemon     = regexp.MustCompile(`^daemons\[[^\[\]]+\]$`)
	reChannels   = regexp.MustCompile(`^daemons\[[^\[\]]+\]\.channels$`)
	reChannel    = regexp.MustCompile(`^daemons\[[^\[\]]+\]\.channels\[[^\[\]]+\]$`)
	reVar        = regexp.MustCompile(`^variables\[[^\[\]]+\]$`)
	reChoices    = regexp.MustCompile(`^variables\[[^\[\]]+\]\.choices$`)
	reToolStr    = regexp.MustCompile(`^tools\[[^\[\]]+\]\.(version|from|url|sha256|description|suggest|asset|checksum|kind|member|tagPrefix|entry)$`)
	reToolBool   = regexp.MustCompile(`^tools\[[^\[\]]+\]\.optional$`)
	reToolCheck  = regexp.MustCompile(`^tools\[[^\[\]]+\]\.(check|env)$`)
	reToolCheckI = regexp.MustCompile(`^tools\[[^\[\]]+\]\.(check|env)\[\d+\]$`)
	reToolLaunch = regexp.MustCompile(`^tools\[[^\[\]]+\]\.launcher$`)
	reLaunchSeq  = regexp.MustCompile(`^tools\[[^\[\]]+\]\.launcher\.(env|exec)$`)
	reLaunchItem = regexp.MustCompile(`^tools\[[^\[\]]+\]\.launcher\.(env|exec)\[\d+\]$`)
	reRuntimeI   = regexp.MustCompile(`^runtimes\[\d+\]$`)
	reChanType   = regexp.MustCompile(`^daemons\[[^\[\]]+\]\.channels\[[^\[\]]+\]\.type$`)
	reChanTLS    = regexp.MustCompile(`^daemons\[[^\[\]]+\]\.channels\[[^\[\]]+\]\.(?:tls|http|http2)$`)
	reVarStr     = regexp.MustCompile(`^variables\[[^\[\]]+\]\.(description|type|pattern)$`)
	reVarBool    = regexp.MustCompile(`^variables\[[^\[\]]+\]\.(list|custom)$`)
	reAssetItem  = regexp.MustCompile(`^assets\[[^\[\]]+\]$`)
	reExportItem = regexp.MustCompile(`^exports\[\d+\]$`)
	reStaticItem = regexp.MustCompile(`^networkRules\.static\[\d+\]$`)
	reChoiceItem = regexp.MustCompile(`^variables\[[^\[\]]+\]\.choices\[\d+\]$`)
	reAcceptItem = regexp.MustCompile(`^integrations\.accepts\[\d+\]$`)
	reProvided   = regexp.MustCompile(`^integrations\.provides\[[^\[\]]+\]$`)
	reProvName   = regexp.MustCompile(`^integrations\.provides\[[^\[\]]+\]\.name$`)
	reProvCalls  = regexp.MustCompile(`^integrations\.provides\[[^\[\]]+\]\.calls$`)
	reProvCallI  = regexp.MustCompile(`^integrations\.provides\[[^\[\]]+\]\.calls\[\d+\]$`)
)

// Parse decodes one cvplugin.yaml document and validates it.
// The input must be a single YAML document. Anchors, aliases, explicit tags,
// and merge keys are refused. Unknown keys are refused with their path.
func Parse(data []byte) (*Manifest, error) {
	if len(data) > maxManifestBytes {
		return nil, fmt.Errorf("manifest: document is larger than %d bytes", maxManifestBytes)
	}
	doc, err := decodeDocument(data)
	if err != nil {
		return nil, err
	}
	if err := prescanAliases(doc, 0); err != nil {
		return nil, err
	}
	if err := walk(doc, "", 0); err != nil {
		return nil, err
	}
	m, err := decodeStruct(data)
	if err != nil {
		return nil, err
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return m, nil
}

func decodeDocument(data []byte) (doc *yaml.Node, err error) {
	defer func() {
		if rec := recover(); rec != nil {
			doc = nil
			err = errors.New("manifest: invalid YAML")
		}
	}()
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errors.New("manifest: empty document")
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var root yaml.Node
	if err := dec.Decode(&root); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("manifest: empty document")
		}
		return nil, fmt.Errorf("manifest: %w", err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err != nil {
			return nil, fmt.Errorf("manifest: trailing content after the document: %w", err)
		}
		return nil, errors.New("manifest: multiple YAML documents are not allowed")
	}
	return &root, nil
}

func decodeStruct(data []byte) (*Manifest, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var m Manifest
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	return &m, nil
}

// toolBody is the long form of a tool, decoded without Tool.UnmarshalYAML.
type toolBody struct {
	Version     string    `yaml:"version"`
	From        string    `yaml:"from,omitempty"`
	URL         string    `yaml:"url,omitempty"`
	SHA256      string    `yaml:"sha256,omitempty"`
	Optional    bool      `yaml:"optional,omitempty"`
	Description string    `yaml:"description,omitempty"`
	Suggest     string    `yaml:"suggest,omitempty"`
	Asset       string    `yaml:"asset,omitempty"`
	Checksum    string    `yaml:"checksum,omitempty"`
	Kind        string    `yaml:"kind,omitempty"`
	Member      string    `yaml:"member,omitempty"`
	TagPrefix   string    `yaml:"tagPrefix,omitempty"`
	Entry       string    `yaml:"entry,omitempty"`
	Check       []string  `yaml:"check,omitempty"`
	Launcher    *Launcher `yaml:"launcher,omitempty"`
	Env         []string  `yaml:"env,omitempty"`
}

// UnmarshalYAML accepts a tool as a range string or as a mapping.
func (t *Tool) UnmarshalYAML(node *yaml.Node) error {
	if node == nil {
		return errors.New("tool is empty")
	}
	if node.Kind == yaml.AliasNode {
		return errors.New("aliases are not allowed")
	}
	switch node.Kind {
	case yaml.ScalarNode:
		if node.Tag != "!!str" {
			return errors.New("short form must be a quoted string")
		}
		*t = Tool{Version: node.Value}
		return nil
	case yaml.MappingNode:
		allowed := map[string]bool{
			"version": true, "from": true, "url": true, "sha256": true,
			"optional": true, "description": true, "suggest": true,
			"asset": true, "checksum": true, "kind": true, "member": true,
			"tagPrefix": true, "entry": true, "check": true, "launcher": true, "env": true,
		}
		if len(node.Content)%2 != 0 {
			return errors.New("tool mapping is malformed")
		}
		seen := map[string]struct{}{}
		for i := 0; i < len(node.Content); i += 2 {
			key := node.Content[i]
			if key.Value == "<<" || key.Tag == "!!merge" {
				return errors.New("merge keys are not allowed")
			}
			if !allowed[key.Value] {
				return fmt.Errorf("unknown field %q", key.Value)
			}
			if _, dup := seen[key.Value]; dup {
				return fmt.Errorf("duplicate key %q", key.Value)
			}
			seen[key.Value] = struct{}{}
		}
		var raw toolBody
		if err := node.Decode(&raw); err != nil {
			return err
		}
		*t = Tool{
			Version:     raw.Version,
			From:        raw.From,
			URL:         raw.URL,
			SHA256:      raw.SHA256,
			Optional:    raw.Optional,
			Description: raw.Description,
			Suggest:     raw.Suggest,
			Asset:       raw.Asset,
			Checksum:    raw.Checksum,
			Kind:        raw.Kind,
			Member:      raw.Member,
			TagPrefix:   raw.TagPrefix,
			Entry:       raw.Entry,
			Check:       raw.Check,
			Launcher:    raw.Launcher,
			Env:         raw.Env,
		}
		return nil
	default:
		return errors.New("tool must be a string or a mapping")
	}
}

func prescanAliases(n *yaml.Node, depth int) error {
	if n == nil {
		return nil
	}
	if depth > maxDepth {
		return fmt.Errorf("manifest: line %d: nesting is too deep", n.Line)
	}
	if n.Kind == yaml.AliasNode {
		return fmt.Errorf("manifest: line %d: aliases are not allowed", n.Line)
	}
	for _, child := range n.Content {
		if err := prescanAliases(child, depth+1); err != nil {
			return err
		}
	}
	return nil
}

func walk(n *yaml.Node, path string, depth int) error {
	if n == nil {
		return errors.New("manifest: empty document")
	}
	if depth > maxDepth {
		return fmt.Errorf("manifest: line %d: nesting is too deep", n.Line)
	}
	if n.Kind == yaml.DocumentNode {
		if n.Anchor != "" {
			return fmt.Errorf("manifest: line %d: anchors are not allowed", n.Line)
		}
		if len(n.Content) != 1 {
			return errors.New("manifest: document must contain a mapping")
		}
		return walk(n.Content[0], path, depth+1)
	}
	if err := rejectMeta(n); err != nil {
		return err
	}
	switch n.Kind {
	case yaml.MappingNode:
		return walkMapping(n, path, depth)
	case yaml.SequenceNode:
		return walkSequence(n, path, depth)
	case yaml.ScalarNode:
		return walkScalar(n, path)
	default:
		return fmt.Errorf("manifest: line %d: unsupported YAML", n.Line)
	}
}

func rejectMeta(n *yaml.Node) error {
	if n.Anchor != "" {
		return fmt.Errorf("manifest: line %d: anchors are not allowed", n.Line)
	}
	if n.Kind == yaml.AliasNode {
		return fmt.Errorf("manifest: line %d: aliases are not allowed", n.Line)
	}
	if n.Tag == "!!merge" {
		return fmt.Errorf("manifest: line %d: merge keys are not allowed", n.Line)
	}
	if hasExplicitTag(n) {
		return fmt.Errorf("manifest: line %d: tags are not allowed", n.Line)
	}
	return nil
}

func hasExplicitTag(n *yaml.Node) bool {
	if n.Style&yaml.TaggedStyle != 0 {
		return true
	}
	switch n.Kind {
	case yaml.ScalarNode:
		switch n.Tag {
		case "", "!!str", "!!int", "!!bool", "!!float", "!!null":
			return false
		default:
			return true
		}
	case yaml.MappingNode:
		return n.Tag != "" && n.Tag != "!!map"
	case yaml.SequenceNode:
		return n.Tag != "" && n.Tag != "!!seq"
	default:
		return false
	}
}

func walkMapping(n *yaml.Node, path string, depth int) error {
	label := path
	if label == "" {
		label = "document"
	}
	if expectSequence(path) {
		return fmt.Errorf("manifest: line %d: %s must be a list", n.Line, label)
	}
	free, allowed, ok := mapSchema(path)
	if !ok {
		return fmt.Errorf("manifest: line %d: %s must not be a mapping", n.Line, label)
	}
	if len(n.Content)%2 != 0 {
		return fmt.Errorf("manifest: line %d: mapping is malformed", n.Line)
	}
	seen := make(map[string]struct{}, len(n.Content)/2)
	for i := 0; i < len(n.Content); i += 2 {
		key := n.Content[i]
		val := n.Content[i+1]
		if key.Anchor != "" {
			return fmt.Errorf("manifest: line %d: anchors are not allowed", key.Line)
		}
		if key.Kind == yaml.AliasNode {
			return fmt.Errorf("manifest: line %d: aliases are not allowed", key.Line)
		}
		if key.Value == "<<" || key.Tag == "!!merge" {
			return fmt.Errorf("manifest: line %d: merge keys are not allowed", key.Line)
		}
		if hasExplicitTag(key) {
			return fmt.Errorf("manifest: line %d: tags are not allowed", key.Line)
		}
		if key.Kind != yaml.ScalarNode || key.Tag != "!!str" {
			return fmt.Errorf("manifest: line %d: mapping keys must be strings", key.Line)
		}
		if key.Value == "" || strings.ContainsAny(key.Value, "[]\r\n") {
			return fmt.Errorf("manifest: line %d: invalid key %q", key.Line, key.Value)
		}
		child := joinPath(path, key.Value, free)
		if _, dup := seen[key.Value]; dup {
			return fmt.Errorf("manifest: line %d: duplicate key %q at path %s", key.Line, key.Value, child)
		}
		seen[key.Value] = struct{}{}
		if !free && !allowed[key.Value] {
			return fmt.Errorf("manifest: line %d: unknown field %q at path %s", key.Line, key.Value, child)
		}
		if err := walk(val, child, depth+1); err != nil {
			return err
		}
	}
	return nil
}

func walkSequence(n *yaml.Node, path string, depth int) error {
	if !expectSequence(path) {
		label := path
		if label == "" {
			label = "document"
		}
		return fmt.Errorf("manifest: line %d: %s must not be a list", n.Line, label)
	}
	for i, child := range n.Content {
		if err := walk(child, fmt.Sprintf("%s[%d]", path, i), depth+1); err != nil {
			return err
		}
	}
	return nil
}

func walkScalar(n *yaml.Node, path string) error {
	if path == "" {
		return fmt.Errorf("manifest: line %d: document must be a mapping", n.Line)
	}
	if n.Tag == "!!null" {
		if allowsNull(path) {
			return nil
		}
		return fmt.Errorf("manifest: line %d: %s must not be null", n.Line, path)
	}
	tag, ok := scalarTag(path)
	if !ok {
		return fmt.Errorf("manifest: line %d: %s must be a mapping or a list", n.Line, path)
	}
	if n.Tag != tag {
		return fmt.Errorf("manifest: line %d: %s must be %s", n.Line, path, humanTag(tag))
	}
	if path == "manifest" && n.Value != "1" {
		return fmt.Errorf("manifest: line %d: field manifest must be 1", n.Line)
	}
	return nil
}

func humanTag(tag string) string {
	switch tag {
	case "!!int":
		return "an integer"
	case "!!bool":
		return "a boolean"
	case "!!str":
		return "a string"
	default:
		return "a scalar"
	}
}

func allowsNull(path string) bool {
	switch path {
	case "path", "description", "license", "minApp", "tools", "daemons", "exports", "networkRules", "variables", "networkRules.static", "runtimes":
		return true
	}
	return reChoices.MatchString(path) || reChannels.MatchString(path) || reToolCheck.MatchString(path)
}

func expectSequence(path string) bool {
	switch path {
	case "exports", "networkRules.static", "runtimes", "integrations.accepts":
		return true
	}
	if reProvCalls.MatchString(path) {
		return true
	}
	return reChoices.MatchString(path) || reToolCheck.MatchString(path) || reLaunchSeq.MatchString(path)
}

func scalarTag(path string) (string, bool) {
	switch path {
	case "manifest":
		return "!!int", true
	case "id", "name", "version", "protocol", "author", "repository", "path", "description", "license", "minApp":
		return "!!str", true
	case "networkRules.dynamic":
		return "!!bool", true
	}
	switch {
	case reExportItem.MatchString(path), reStaticItem.MatchString(path), reChoiceItem.MatchString(path), reAssetItem.MatchString(path), reRuntimeI.MatchString(path), reToolCheckI.MatchString(path), reLaunchItem.MatchString(path),
		reAcceptItem.MatchString(path), reProvName.MatchString(path), reProvCallI.MatchString(path):
		return "!!str", true
	case reTool.MatchString(path), reToolStr.MatchString(path), reChanType.MatchString(path), reVarStr.MatchString(path):
		return "!!str", true
	case reToolBool.MatchString(path), reChanTLS.MatchString(path), reVarBool.MatchString(path):
		return "!!bool", true
	default:
		return "", false
	}
}

func mapSchema(path string) (free bool, allowed map[string]bool, ok bool) {
	switch path {
	case "":
		return false, map[string]bool{
			"manifest": true, "id": true, "name": true, "version": true,
			"protocol": true, "author": true, "repository": true, "path": true,
			"description": true, "license": true, "minApp": true, "tools": true, "daemons": true,
			"exports": true, "networkRules": true, "variables": true, "assets": true,
			"runtimes": true, "integrations": true,
		}, true
	case "tools", "daemons", "variables", "assets", "integrations.provides":
		return true, nil, true
	case "integrations":
		return false, map[string]bool{"accepts": true, "provides": true}, true
	case "networkRules":
		return false, map[string]bool{"static": true, "dynamic": true}, true
	}
	switch {
	case reTool.MatchString(path):
		return false, map[string]bool{
			"version": true, "from": true, "url": true, "sha256": true,
			"optional": true, "description": true, "suggest": true,
			"asset": true, "checksum": true, "kind": true, "member": true,
			"tagPrefix": true, "entry": true, "check": true, "launcher": true, "env": true,
		}, true
	case reToolLaunch.MatchString(path):
		return false, map[string]bool{"env": true, "exec": true}, true
	case reProvided.MatchString(path):
		return false, map[string]bool{"name": true, "calls": true}, true
	case reDaemon.MatchString(path):
		return false, map[string]bool{"channels": true}, true
	case reChannels.MatchString(path):
		return true, nil, true
	case reChannel.MatchString(path):
		return false, map[string]bool{"type": true, "tls": true, "http": true, "http2": true}, true
	case reVar.MatchString(path):
		return false, map[string]bool{
			"description": true, "type": true, "list": true,
			"choices": true, "custom": true, "pattern": true,
		}, true
	default:
		return false, nil, false
	}
}

func joinPath(parent, key string, free bool) string {
	if parent == "" {
		return key
	}
	if free {
		return parent + "[" + key + "]"
	}
	return parent + "." + key
}
