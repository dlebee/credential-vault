package biometric

// Native result codes returned by the Swift LocalAuthentication wrapper.
// Keep these in sync with biometric.swift.
const (
	codeApproved     int32 = 0
	codeUnavailable  int32 = 1
	codeUserCancel   int32 = 2
	codeSystemCancel int32 = 3
	codeAppCancel    int32 = 4
	codeLockout      int32 = 5
	codeWithdrawn    int32 = 6
	codeFailed       int32 = 7
	codeError        int32 = 8
)
