// Package onepassword is the 1Password integration's secret bridge: it lists
// items for the person to pick one, and reads one field or file of one item, with
// 1Password's own command line tool, op, which asks the 1Password app on this
// computer.
//
// The app keeps no 1Password sign-in. 1Password asks the person itself, and
// what it then allows is the whole account for one terminal session. So each pick,
// and each read of a pasted reference, gets a session of its own that ends with
// it (session_darwin.go); 1Password asks once for all of a pick. Which
// secret is read is decided and approved in the app, before Read or ReadItem.
package onepassword

import (
	"bytes"
	"context"
	"errors"
	"regexp"
	"strings"

	"github.com/dlebee/credential-vault/core/ports/secretbridge"
)

const (
	scheme = "op://"
	// maxRef is the longest reference taken: all of it is named in the
	// approval, which has little room.
	maxRef = 160
	// sshFormat asks for an SSH key in OpenSSH's own format. It is the only
	// query taken: it changes how the approved field is written, not what
	// is read.
	sshFormat = "?ssh-format=openssh"
)

// Settings is what the person chose in Settings → Integrations.
type Settings struct {
	On bool
	// Account is the sign-in address or ID of the account to read from.
	// Empty lets op choose, which it does when there is only one.
	Account string
}

// Bridge implements secretbridge.Bridge.
type Bridge struct {
	settings func() Settings
	// start makes the terminal session of one pick: run runs op in it, and
	// end, or the end of ctx, ends it and all that runs there. Tests
	// replace it.
	start func(ctx context.Context) (run runner, end func())
}

var _ secretbridge.Bridge = (*Bridge)(nil)

// New returns the bridge. settings is asked at every use, so a change in
// Settings counts at once.
func New(settings func() Settings) *Bridge {
	return &Bridge{settings: settings, start: inSession(findOp)}
}

// Name implements secretbridge.Bridge.
func (b *Bridge) Name() string { return "1Password" }

// On implements secretbridge.Bridge.
func (b *Bridge) On() bool { return Supported && b.settings().On }

// IsRef implements secretbridge.Bridge.
func (b *Bridge) IsRef(value []byte) bool {
	return bytes.HasPrefix(trim(value), []byte(scheme))
}

// trim takes off the space and the quotation marks a copied reference with
// spaces in it can come with.
func trim(value []byte) []byte {
	v := bytes.TrimSpace(value)
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		v = v[1 : len(v)-1]
	}
	return v
}

var (
	errRef = errors.New("that is not a 1Password secret reference the app can use: copy it from the item's field in 1Password (op://vault/item/field), and use IDs for names with other characters than letters, digits, spaces and - _ .")
	partRE = regexp.MustCompile(`^[A-Za-z0-9_.-]([A-Za-z0-9 _.-]*[A-Za-z0-9_.-])?$`)
)

// Parse implements secretbridge.Bridge. It takes op://vault/item/field and
// op://vault/item/section/field, with the characters 1Password allows in
// names there, and no query but sshFormat: what the approval names is all that
// is read.
func (b *Bridge) Parse(value []byte) (secretbridge.Ref, error) {
	return parse(value, b.settings().Account)
}

func parse(value []byte, account string) (secretbridge.Ref, error) {
	v := trim(value)
	if len(v) > maxRef || !bytes.HasPrefix(v, []byte(scheme)) {
		return secretbridge.Ref{}, errRef
	}
	text := string(v)
	path := strings.TrimSuffix(strings.TrimPrefix(text, scheme), sshFormat)
	parts := strings.Split(path, "/")
	if len(parts) != 3 && len(parts) != 4 {
		return secretbridge.Ref{}, errRef
	}
	for _, p := range parts {
		if !partRE.MatchString(p) {
			return secretbridge.Ref{}, errRef
		}
	}
	return secretbridge.Ref{
		Vault: parts[0],
		Item:  parts[1],
		Field: strings.Join(parts[2:], "/"),
		Text:  text,
		// The approval names the account too, and Read refuses when the
		// setting changed in between.
		Account: account,
	}, nil
}

var accountRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,127}$`)

// ValidAccount reports whether s can be Settings.Account.
func ValidAccount(s string) bool { return s == "" || accountRE.MatchString(s) }

// Errors of reading and listing. Their texts can reach a plugin's tab.
const (
	errOff      = secretbridge.Error("1Password is off in Settings → Integrations")
	errNoOp     = secretbridge.Error("1Password's command line tool (op) is not installed on this computer")
	errNotTheOp = secretbridge.Error("the op tool on this computer is not signed by 1Password, so the app did not start it")
	errAccount  = secretbridge.Error("the 1Password account in Settings → Integrations is not a sign-in address")
	errTimeout  = secretbridge.Error("1Password did not answer in time")
	errEmpty    = secretbridge.Error("1Password gave an empty value")
	errTooLong  = secretbridge.Error("the value in 1Password is too long for a secret")
	errTooBig   = secretbridge.Error("1Password's answer is too long for the app: paste the value instead")
	errChanged  = secretbridge.Error("the 1Password account in Settings → Integrations changed in the meantime")
	errNoSecret = secretbridge.Error("that 1Password item has no password, other hidden field or file to use")
	errNoKey    = secretbridge.Error("that 1Password item has no private key: no field or file of it can be one")
	errBigFile  = secretbridge.Error("the file in that 1Password item is too large for a secret: at most 64 KB are taken")
	errOdd      = secretbridge.Error("1Password answered in a form the app does not know: update its command line tool (op), or paste the value instead")
	errPick     = secretbridge.Error("1Password said no or did not answer: check that the 1Password app is open with “Integrate with 1Password CLI” on (Settings → Developer there) and that its op tool is up to date, and try again")
	errFailed   = secretbridge.Error("1Password did not give the secret: check the reference, that the 1Password app is open with “Integrate with 1Password CLI” on (Settings → Developer there), and, with more than one account, the account in Settings → Integrations here")
)
