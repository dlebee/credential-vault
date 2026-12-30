//go:build !(darwin && cgo)

package prompt

import (
	"context"
	"errors"

	port "github.com/dlebee/credential-vault/core/ports/prompt"
)

type nativeUI struct{}

func (nativeUI) askSecret(context.Context, port.Request) ([]byte, error) {
	return nil, errors.New("prompt: native windows require darwin with cgo")
}

func (nativeUI) showRecovery(context.Context, []byte) error {
	return errors.New("prompt: native windows require darwin with cgo")
}

func (nativeUI) askRecovery(context.Context) ([]byte, error) {
	return nil, errors.New("prompt: native windows require darwin with cgo")
}

func (nativeUI) checkRecovery(context.Context, int, int) ([]byte, []byte, error) {
	return nil, nil, errors.New("prompt: native windows require darwin with cgo")
}

func (nativeUI) showPairing(context.Context, string, []byte) error {
	return errors.New("prompt: native windows require darwin with cgo")
}

func (nativeUI) reviewHosts(context.Context, port.HostReview) error {
	return port.ErrUnavailable
}

func (nativeUI) askPIN(context.Context, port.PINRequest) ([]byte, error) {
	return nil, errors.New("prompt: native windows require darwin with cgo")
}

func (nativeUI) confirmApproval(context.Context, port.ConfirmRequest) error {
	return errors.New("prompt: native windows require darwin with cgo")
}

func (nativeUI) pick(context.Context, port.PickRequest) (int, error) {
	return 0, port.ErrUnavailable
}
