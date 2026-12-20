// Package protocol implements cv.plugin.v1, the JSON-RPC 2.0 conversation
// between the credential-vault app and plugin.wasm.
//
// A message is a [Request], a [Notification], or a [Response]. Decoding is
// strict: unknown fields are refused, jsonrpc must be "2.0", a response
// carries exactly one of result and error, and a message larger than
// [MaxMessageBytes] is refused. [ParseID] and [Supports] read protocol ids
// such as "cv.plugin.v1". Each method has typed parameters and a Validate
// method.
//
// Channels (raw tool traffic) and the vault-agent wire format are not part
// of this package. A component tree returned by ui is kept as JSON; the
// component set validates it.
package protocol
