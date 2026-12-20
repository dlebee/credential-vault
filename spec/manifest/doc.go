// Package manifest parses and validates credential-vault plugin manifests
// (cvplugin.yaml).
//
// The accepted document is one YAML mapping in a strict subset: no anchors,
// aliases, explicit tags, or merge keys, and no keys the format does not
// define. [Parse] decodes that document and validates it. [Manifest.CheckTag]
// checks the GitHub release tag. [Manifest.ExpandExports] and
// [Manifest.ExpandStaticRules] fill {{vault}}, {{plugin}}, and declared
// variables.
package manifest
