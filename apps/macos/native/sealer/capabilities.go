package sealer

// Capabilities is what this Mac can do right now, read without any prompt.
// The codes are the categories sealer.swift names from LAError.Code, 0
// meaning the policy can be evaluated. Build the value with
// ReadCapabilities, or fill it in a test.
type Capabilities struct {
	SecureEnclave bool
	Biometry      Biometry
	// BiometricsCode is the result of canEvaluatePolicy for biometrics only.
	BiometricsCode int32
	// OwnerAuthCode is the result for biometrics or the Mac password.
	OwnerAuthCode int32
}

// Biometry is the kind of biometric sensor.
type Biometry int32

const (
	BiometryNone    Biometry = 0
	BiometryTouchID Biometry = 1
	BiometryFaceID  Biometry = 2
	BiometryOptic   Biometry = 3
	BiometryUnknown Biometry = 4
)

// Categories from cv_auth_capabilities (keep in sync with sealer.swift).
// They are our own numbers: the raw LAError values are negative and an
// earlier version of this file got one of them wrong.
const (
	laOther                int32 = 1
	laBiometryNotAvailable int32 = 2
	laBiometryNotEnrolled  int32 = 3
	laBiometryLockout      int32 = 4
	laBiometryDisconnected int32 = 5
	laPasscodeNotSet       int32 = 6
)

// Offer is what the settings UI shows for each method on this Mac.
type Offer struct {
	// Available means the method can be picked now.
	Available bool
	// Reason is shown when the method is greyed out or needs something.
	Reason string
}

// Offers is the detection result: one entry per method.
type Offers struct {
	TouchID     Offer
	MacPassword Offer
}

// Detect applies the e27 detection table. It never prompts and never
// creates a key. A Touch ID sensor that exists but is not usable at this
// moment (lid closed, no finger, locked out) is still offered, because the
// key stays valid; only a Mac with no sensor hides it.
func Detect(c Capabilities) Offers {
	var o Offers
	switch {
	case !c.SecureEnclave:
		reason := "This Mac has no Secure Enclave."
		o.TouchID = Offer{Reason: reason}
		o.MacPassword = Offer{Reason: reason}
		return o
	case c.OwnerAuthCode == laPasscodeNotSet:
		reason := "Set a login password for this Mac first."
		o.MacPassword = Offer{Reason: reason}
	case c.OwnerAuthCode != 0:
		o.MacPassword = Offer{Reason: "The Mac password cannot be used right now."}
	default:
		o.MacPassword = Offer{Available: true}
	}
	switch {
	case c.Biometry != BiometryTouchID:
		o.TouchID = Offer{Reason: "This Mac has no Touch ID."}
	case c.BiometricsCode == 0:
		o.TouchID = Offer{Available: true}
	case c.BiometricsCode == laBiometryNotEnrolled:
		o.TouchID = Offer{Available: true, Reason: "Add a fingerprint in System Settings to use it."}
	case c.BiometricsCode == laBiometryNotAvailable, c.BiometricsCode == laBiometryDisconnected:
		o.TouchID = Offer{Available: true, Reason: "Touch ID is not reachable now (lid closed?)."}
	case c.BiometricsCode == laBiometryLockout:
		o.TouchID = Offer{Available: true, Reason: "Touch ID is locked; the Mac password unlocks it."}
	default:
		o.TouchID = Offer{Available: true, Reason: "Touch ID cannot be used right now."}
	}
	return o
}
