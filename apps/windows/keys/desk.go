// Package keys is how the app's service uses security keys and Windows Hello.
//
// Windows shows those prompts only on the person's desktop, so a program of
// the person's (the Desk) has to ask. Other programs of the same person can
// read and change that program, so the service trusts nothing from it but what
// the key signed:
//
//   - Every approval signs a challenge the service just made, and the service
//     checks it with the public key it stored when the key was added. An old
//     answer, or one made up on the desktop, is refused.
//   - The key's secret (hmac-secret, PRF) passes through the desktop. The
//     service mixes in a random half of its own that never leaves it, so the
//     key's secret alone opens nothing.
//
// What this cannot stop: a program that is already on the desktop while a key
// is being added can add its own instead.
package keys

import (
	"context"
	"errors"
)

// Kinds of authenticator.
const (
	Hello = "hello" // Windows Hello: face, fingerprint or PIN
	Key   = "key"   // a security key
)

// MakeRequest asks for a new credential.
type MakeRequest struct {
	Kind string `json:"kind"`
	RP   string `json:"rp"`
	// User is the name Windows lists the credential under.
	User string `json:"user"`
	// ClientData is the exact JSON to hash and sign.
	ClientData []byte   `json:"clientData"`
	Exclude    [][]byte `json:"exclude,omitempty"`
	PIN        string   `json:"pin,omitempty"` // see ErrPIN
	// Salt asks for the secret at once, from a desk that can.
	Salt []byte `json:"salt,omitempty"`
}

// MakeResult is a new credential's authenticator data. It is not signed.
type MakeResult struct {
	AuthData []byte `json:"authData"`
	Secret   []byte `json:"secret,omitempty"`
}

// GetRequest asks for an approval, and the secret for Salt when it is set.
type GetRequest struct {
	Kind       string `json:"kind"`
	RP         string `json:"rp"`
	ClientData []byte `json:"clientData"`
	ID         []byte `json:"id"`
	UV         bool   `json:"uv"`
	Salt       []byte `json:"salt,omitempty"`
	PIN        string `json:"pin,omitempty"`
	// Reason is what the person approves. Windows' own prompt cannot show it:
	// the app does, beside it.
	Reason string `json:"reason,omitempty"`
}

// GetResult is a signed approval.
type GetResult struct {
	AuthData []byte `json:"authData"`
	Sig      []byte `json:"sig"`
	Secret   []byte `json:"secret,omitempty"`
}

// Desk shows the prompts on the person's desktop.
type Desk interface {
	Make(ctx context.Context, r MakeRequest) (MakeResult, error)
	Get(ctx context.Context, r GetRequest) (GetResult, error)
	// Ready says, without a prompt, whether kind can be used now. For a
	// security key, holds lists credentials: ready means a key is plugged in
	// that has none of them.
	Ready(ctx context.Context, kind, rp string, without [][]byte) error
}

// Errors a Desk returns. Their text crosses the pipe, see Code and FromCode.
var (
	ErrNone      = errors.New("no key is there, or Windows Hello is not set up")
	ErrOther     = errors.New("the key does not have this credential")
	ErrCancelled = errors.New("cancelled")
	ErrTimeout   = errors.New("nobody answered in time")
	ErrExcluded  = errors.New("this key is already added")
	ErrNoSecret  = errors.New("the key gives no secret (hmac-secret)")
	ErrBlocked   = errors.New("the key's PIN is blocked")
)

// ErrPIN means the desk cannot ask for the key's PIN itself: the service asks
// and sends the request again with it. Windows asks for PINs itself; only the
// simulator's desk returns this.
type ErrPIN struct {
	Retries int
	Wrong   bool
}

func (e ErrPIN) Error() string { return "the key needs its PIN" }

var codes = map[string]error{
	"none": ErrNone, "other": ErrOther, "cancelled": ErrCancelled, "timeout": ErrTimeout,
	"excluded": ErrExcluded, "nosecret": ErrNoSecret, "blocked": ErrBlocked,
}

// Failure is a Desk's error on the wire.
type Failure struct {
	Code    string `json:"code,omitempty"`
	Text    string `json:"text,omitempty"`
	Retries int    `json:"retries,omitempty"`
}

// ToFailure turns a Desk's error into what is sent; nil for nil.
func ToFailure(err error) *Failure {
	if err == nil {
		return nil
	}
	var pin ErrPIN
	if errors.As(err, &pin) {
		c := "pin"
		if pin.Wrong {
			c = "pinwrong"
		}
		return &Failure{Code: c, Retries: pin.Retries}
	}
	for c, e := range codes {
		if errors.Is(err, e) {
			return &Failure{Code: c}
		}
	}
	return &Failure{Text: err.Error()}
}

// Err is the error f stands for.
func (f *Failure) Err() error {
	switch {
	case f == nil:
		return nil
	case f.Code == "pin", f.Code == "pinwrong":
		return ErrPIN{Retries: f.Retries, Wrong: f.Code == "pinwrong"}
	case codes[f.Code] != nil:
		return codes[f.Code]
	case f.Text == "":
		return errors.New("the desktop reported an error")
	}
	return errors.New(f.Text)
}
