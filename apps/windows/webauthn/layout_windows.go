//go:build windows

package webauthn

// The structures of Microsoft's webauthn.h (github.com/microsoft/webauthn),
// down to the last field used here. The lab (e31, e33 in credential-vault-lab)
// compared every offset with what clang gets from the real header.

import "golang.org/x/sys/windows"

type rpInfo struct {
	Version uint32
	ID      *uint16
	Name    *uint16
	Icon    *uint16
}

type userInfo struct {
	Version     uint32
	IDLen       uint32
	ID          *byte
	Name        *uint16
	Icon        *uint16
	DisplayName *uint16
}

type clientData struct {
	Version uint32
	JSONLen uint32
	JSON    *byte
	HashAlg *uint16
}

type coseParam struct {
	Version uint32
	Type    *uint16
	Alg     int32
}

type coseParams struct {
	Count  uint32
	Params *coseParam
}

type credential struct {
	Version uint32
	IDLen   uint32
	ID      *byte
	Type    *uint16
}

type credentials struct {
	Count uint32
	Creds *credential
}

type extensions struct {
	Count uint32
	Exts  uintptr
}

type salt struct {
	FirstLen  uint32
	First     *byte
	SecondLen uint32
	Second    *byte
}

type saltValues struct {
	Global   *salt
	PerCredN uint32
	PerCred  uintptr
}

// makeOptions is WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS up to version 8.
type makeOptions struct {
	Version            uint32
	TimeoutMS          uint32
	Exclude            credentials
	Extensions         extensions
	Attachment         uint32
	RequireResidentKey int32
	UserVerification   uint32
	Attestation        uint32
	Flags              uint32
	CancellationID     *windows.GUID
	ExcludeList        uintptr
	EnterpriseAtt      uint32
	LargeBlob          uint32
	PreferResidentKey  int32
	InPrivate          int32
	EnablePRF          int32 // version 6
	LinkedDevice       uintptr
	JSONExtLen         uint32
	JSONExt            uintptr
	PRFGlobalEval      *salt // version 8
	HintsN             uint32
	Hints              uintptr
	ThirdPartyPayment  int32
}

// getOptions is WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS up to version 6.
type getOptions struct {
	Version          uint32
	TimeoutMS        uint32
	Allow            credentials
	Extensions       extensions
	Attachment       uint32
	UserVerification uint32
	Flags            uint32
	U2FAppID         *uint16
	U2FUsed          *int32
	CancellationID   *windows.GUID
	AllowList        uintptr
	LargeBlobOp      uint32
	LargeBlobLen     uint32
	LargeBlob        uintptr
	Salts            *saltValues // version 6
	InPrivate        int32
}

// attestation is WEBAUTHN_CREDENTIAL_ATTESTATION up to version 7.
type attestation struct {
	Version       uint32
	Format        *uint16
	AuthDataLen   uint32
	AuthData      *byte
	AttLen        uint32
	Att           *byte
	DecodeType    uint32
	Decode        uintptr
	ObjectLen     uint32
	Object        *byte
	CredIDLen     uint32
	CredID        *byte
	Extensions    extensions
	UsedTransport uint32
	EpAtt         int32
	LargeBlob     int32
	ResidentKey   int32
	PRFEnabled    int32 // version 5
	UnsignedLen   uint32
	Unsigned      *byte
	Secret        *salt // version 7
}

// assertion is WEBAUTHN_ASSERTION up to version 4.
type assertion struct {
	Version         uint32
	AuthDataLen     uint32
	AuthData        *byte
	SigLen          uint32
	Sig             *byte
	Cred            credential
	UserIDLen       uint32
	UserID          *byte
	Extensions      extensions
	LargeBlobLen    uint32
	LargeBlob       *byte
	LargeBlobStatus uint32
	Secret          *salt // version 3
	UsedTransport   uint32
}
