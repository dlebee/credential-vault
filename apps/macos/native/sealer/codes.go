package sealer

// Native result codes from sealer.swift. Keep in sync.
const (
	codeOK          int32 = 0
	codeError       int32 = 1
	codeUnknownKey  int32 = 2
	codeNotApproved int32 = 3
	codeInvalidated int32 = 4
	codeWithdrawn   int32 = 5
	codeUnavailable int32 = 6
	codeNoBiometry  int32 = 7
)

// Result codes made on the Go side only; sealer.swift never returns them.
const (
	// codeKeyMismatch: the key file's public key is not the expected one.
	codeKeyMismatch int32 = 100
	// codeNoPublicKey: nothing says which public key to seal to.
	codeNoPublicKey int32 = 101
)
