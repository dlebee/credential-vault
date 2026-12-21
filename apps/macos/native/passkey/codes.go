package passkey

// Native result codes from passkey.swift. Keep in sync.
const (
	codeOK          int32 = 0
	codeError       int32 = 1
	codeNotApproved int32 = 3
	codeWithdrawn   int32 = 5
	codeUnavailable int32 = 6
	codeNoPRF       int32 = 7
)
