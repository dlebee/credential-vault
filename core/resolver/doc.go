// Package resolver locks a plugin's tools to exact files.
//
// A manifest names each tool as a version range or an exact pin. [Resolve]
// asks [toolsrc] for the newest file inside a range, or records a pin, and
// returns a [Lock]: the plugin, its version, the CPU arch, and one [Locked]
// file per tool (version, URL, SHA-256, and how the checksum was checked).
// Optional tools are left out unless the caller asks for them.
//
// [Save] and [Load] persist that lock as JSON. [Diff] lists the tools an
// update adds, removes, or changes. [MergeVault] picks one file per tool
// name for a vault whose plugins share a PATH. [Fetch] downloads a locked
// file on the Mac, checks its size and SHA-256, and renames it into place.
// The vault only receives the file after that check.
package resolver
