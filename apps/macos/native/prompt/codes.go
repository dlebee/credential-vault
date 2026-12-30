package prompt

const (
	codeOK        int32 = 0
	codeError     int32 = 1
	codeCancelled int32 = 2
	codeWithdrawn int32 = 3
	// codeSkipped: the person chose the skip button of the recovery check.
	// That button only exists when the build asked for it (AllowSkippingRecoveryCheck).
	codeSkipped  int32 = 4
	codeMismatch int32 = 4
	// codeChoose: the person pressed AskSecret's Choose button.
	codeChoose int32 = 5
)
