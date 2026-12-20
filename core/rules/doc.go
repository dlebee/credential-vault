// Package rules is the network allowlist for one credential-vault install.
//
// Each vault has its own list. A rule names a host and port, or a
// *.domain wildcard and a port, and the plugins that listed it or asked
// for it. Fixed rules come from a plugin manifest at install. Variable
// rules come from a value the user set, such as git hosts. Asked rules
// are approved one at a time with Touch ID. The user never deletes a
// rule. Blocking refuses it, and unblocking asks for Touch ID again.
//
// The package does not open connections. The egress proxy calls
// [Store.Allowed] with the daemon that is about to connect.
package rules
