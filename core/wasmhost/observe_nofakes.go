//go:build !fakes

package wasmhost

import "github.com/dlebee/credential-vault/spec/protocol"

// noteHostReply is a no-op in a release build. The observer lives only
// behind the fakes tag.
func noteHostReply(_ protocol.Message, _ []byte) {}
