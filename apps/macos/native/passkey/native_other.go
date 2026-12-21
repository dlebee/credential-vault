//go:build !(darwin && cgo)

package passkey

import "context"

type realNative struct{}

func (realNative) available() (int32, string) {
	return codeUnavailable, "passkeys need darwin with cgo"
}

func (realNative) register(context.Context, string, string) ([]byte, int32, string) {
	return nil, codeUnavailable, "passkeys need darwin with cgo"
}

func (realNative) assert(context.Context, string, []byte, [][]byte) ([][]byte, int32, string) {
	return nil, codeUnavailable, "passkeys need darwin with cgo"
}
