// Package exports is the directory of files plugins place on the Mac.
//
// Files live under a root the app chooses (the app uses ~/.cv/exports):
//
//	<root>/<plugin-id>/<expanded export name>
//
// A name is accepted only after [manifest.ExpandExports] fills {{vault}},
// {{plugin}}, and the vault's variables. Per-vault names (the template
// contains {{vault}}) are written by the plugin. Shared names are not.
// When a per-vault file changes and the manifest declares a shared export,
// [Store] calls a [Merger] and writes what it returns.
//
// Locking a vault does not change these files. They point at local ports
// that refuse connections while the vault is locked. [Store.RemoveVault]
// deletes one vault's files and rebuilds shared files. [Store.RemovePlugin]
// deletes the plugin's directory.
package exports
