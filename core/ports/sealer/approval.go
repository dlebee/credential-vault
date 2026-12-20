package sealer

import "context"

// Approver is the biometric prompt a Sealer calls on Unwrap.
//
// This is a stand-in for core/ports/biometric.Approver. That package is not
// in this tree yet. The method shape is Approve(ctx, Request) (Result, error),
// with Request fields Vault and Reason. Delete this file and import
// core/ports/biometric when that package is merged.
type Approver interface {
	// Approve shows one prompt and returns its outcome.
	// Implementations return when ctx ends. Each Unwrap makes its own call.
	Approve(ctx context.Context, req Request) (Result, error)
}

// Request is the prompt shown for one unwrap.
type Request struct {
	// Vault is the key label from CreateKey.
	Vault string
	// Reason is the caller-supplied text for this unwrap.
	Reason string
}

// Result is how one prompt ended.
type Result struct {
	// Decision is Approved, Cancelled, or TimedOut.
	// The zero value is not an approval.
	Decision Decision
}

// Decision is the outcome of a biometric prompt.
type Decision string

const (
	// Approved means the user approved the prompt.
	Approved Decision = "approved"
	// Cancelled means the user cancelled the prompt.
	Cancelled Decision = "cancelled"
	// TimedOut means the prompt ended before the user answered.
	TimedOut Decision = "timedout"
)
