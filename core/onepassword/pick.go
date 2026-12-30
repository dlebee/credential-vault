package onepassword

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/dlebee/credential-vault/core/ports/secretbridge"
)

const (
	// listMax is the longest list of items or accounts taken: tens of
	// thousands of items.
	listMax = 16 << 20
	// itemMax is the longest single item taken.
	itemMax = 4 << 20
)

// idRE is 1Password's ID format. What is read is named to op by IDs of this
// form only, so no name someone wrote reaches op's arguments.
var idRE = regexp.MustCompile(`^[A-Za-z0-9]{26}$`)

func validID(s string) bool { return idRE.MatchString(s) }

func (b *Bridge) usable() (Settings, error) {
	set := b.settings()
	if !Supported || !set.On {
		return set, errOff
	}
	if !ValidAccount(set.Account) {
		return set, errAccount
	}
	return set, nil
}

// Accounts implements secretbridge.Bridge.
func (b *Bridge) Accounts(ctx context.Context) ([]secretbridge.Account, error) {
	set, err := b.usable()
	if err != nil {
		return nil, err
	}
	if set.Account != "" {
		return []secretbridge.Account{{ID: set.Account, Name: set.Account}}, nil
	}
	out, err := b.op(ctx, "", listMax, errPick, []string{"account", "list", "--format", "json"})
	if err != nil {
		return nil, err
	}
	var list []struct {
		URL     string `json:"url"`
		Email   string `json:"email"`
		User    string `json:"user_uuid"`
		Account string `json:"account_uuid"`
	}
	if err := decode(out, &list); err != nil {
		return nil, err
	}
	uses := map[string]int{}
	for _, a := range list {
		uses[a.Account]++
	}
	accounts := make([]secretbridge.Account, 0, len(list))
	for _, a := range list {
		id := a.Account
		if uses[id] > 1 { // two people of one account on this computer
			id = a.User
		}
		if !validID(id) {
			return nil, errOdd
		}
		name, _, _ := strings.Cut(strings.TrimPrefix(a.URL, "https://"), "/")
		accounts = append(accounts, secretbridge.Account{ID: id, Name: name, Detail: a.Email})
	}
	return accounts, nil
}

// Items implements secretbridge.Bridge.
func (b *Bridge) Items(ctx context.Context, account secretbridge.Account, want secretbridge.Kind) ([]secretbridge.Item, error) {
	if err := b.check(account); err != nil {
		return nil, err
	}
	command := []string{"item", "list", "--format", "json"}
	if want == secretbridge.SSHPrivateKey {
		command = append(command, "--categories", "SSH Key")
	}
	out, err := b.op(ctx, account.ID, listMax, errPick, command)
	if err != nil {
		return nil, err
	}
	var list []struct {
		ID       string `json:"id"`
		Title    string `json:"title"`
		Category string `json:"category"`
		Vault    struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"vault"`
	}
	if err := decode(out, &list); err != nil {
		return nil, err
	}
	items := make([]secretbridge.Item, 0, len(list))
	for _, i := range list {
		if !validID(i.ID) || !validID(i.Vault.ID) {
			continue // it could not be read
		}
		items = append(items, secretbridge.Item{ID: i.ID, VaultID: i.Vault.ID, Name: i.Title, Vault: i.Vault.Name, Kind: kindName(i.Category)})
	}
	if len(items) == 0 && len(list) > 0 {
		return nil, errOdd
	}
	slices.SortStableFunc(items, func(a, b secretbridge.Item) int {
		return cmp.Or(cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), cmp.Compare(a.Vault, b.Vault))
	})
	return items, nil
}

// ReadItem implements secretbridge.Bridge.
func (b *Bridge) ReadItem(ctx context.Context, account secretbridge.Account, item secretbridge.Item, want secretbridge.Kind, choose func(context.Context, []secretbridge.Field) (int, error)) ([]byte, error) {
	if err := b.check(account); err != nil {
		return nil, err
	}
	if !validID(item.ID) || !validID(item.VaultID) {
		return nil, errOdd
	}
	if want == secretbridge.SSHPrivateKey {
		return notEmpty(b.op(ctx, account.ID, valueMax, errPick, []string{"read", "--no-newline"}, scheme+item.VaultID+"/"+item.ID+"/private key"+sshFormat))
	}
	// 1Password's documentation does not say whether JSON hides values
	// without --reveal; a hidden one must not be taken for the secret.
	out, err := b.op(ctx, account.ID, itemMax, errPick, []string{"item", "get", item.ID, "--vault", item.VaultID, "--format", "json", "--reveal"})
	if err != nil {
		return nil, err
	}
	defer clear(out)
	var got struct {
		ID       string `json:"id"`
		Category string `json:"category"`
		Vault    struct {
			ID string `json:"id"`
		} `json:"vault"`
		Fields []itemField `json:"fields"`
	}
	err = json.Unmarshal(out, &got)
	defer func() {
		for _, f := range got.Fields {
			clear(f.Value)
		}
	}()
	if err != nil || got.ID != item.ID || got.Vault.ID != item.VaultID {
		return nil, errOdd
	}
	secrets := secretFields(got.Fields, got.Category)
	if len(secrets) == 0 {
		return nil, errNoSecret
	}
	at := 0
	if len(secrets) > 1 {
		shown := make([]secretbridge.Field, len(secrets))
		for i, f := range secrets {
			shown[i] = secretbridge.Field{Name: cmp.Or(f.Label, f.ID), Section: f.Section.Label}
		}
		if at, err = choose(ctx, shown); err != nil {
			return nil, err
		}
		if at < 0 || at >= len(secrets) {
			return nil, errOdd
		}
	}
	value, ok := jsonText(secrets[at].Value)
	switch {
	case !ok:
		err = errOdd
	case len(value) > valueMax:
		err = errTooLong
	default:
		return value, nil
	}
	clear(value)
	return nil, err
}

// check refuses an account this package did not return, before op gets it as
// an argument.
func (b *Bridge) check(account secretbridge.Account) error {
	if _, err := b.usable(); err != nil {
		return err
	}
	if !ValidAccount(account.ID) {
		return errAccount
	}
	return nil
}

// decode reads one of op's lists and wipes it. An empty answer is an empty
// list.
func decode(out []byte, into any) error {
	defer clear(out)
	if len(bytes.TrimSpace(out)) == 0 {
		return nil
	}
	if json.Unmarshal(out, into) != nil {
		return errOdd
	}
	return nil
}

// itemField is one field in op's JSON. Value stays bytes: a string could not
// be wiped.
type itemField struct {
	ID      string          `json:"id"`
	Type    string          `json:"type"`
	Purpose string          `json:"purpose"`
	Label   string          `json:"label"`
	Value   json.RawMessage `json:"value"`
	Section struct {
		Label string `json:"label"`
	} `json:"section"`
}

// secretFields returns the fields that hold a secret: the hidden ones, a
// login's password and an SSH key's private key; for a Secure Note without
// any, its text. One-time password fields are left out: what they hold is
// not what a plugin can use.
func secretFields(fields []itemField, category string) []itemField {
	var secrets, notes []itemField
	for _, f := range fields {
		if len(f.Value) < 3 || f.Value[0] != '"' { // none, null or ""
			continue
		}
		switch {
		case f.Type == "CONCEALED" || f.Type == "SSHKEY" || f.Purpose == "PASSWORD":
			secrets = append(secrets, f)
		case f.Purpose == "NOTES" && category == "SECURE_NOTE":
			notes = append(notes, f)
		}
	}
	if len(secrets) == 0 {
		return notes
	}
	return secrets
}

// kindName makes op's category, such as API_CREDENTIAL, readable.
func kindName(category string) string {
	words := strings.Fields(strings.ReplaceAll(category, "_", " "))
	for i, w := range words {
		switch w {
		case "API", "SSH":
		default:
			_, n := utf8.DecodeRuneInString(w)
			words[i] = w[:n] + strings.ToLower(w[n:])
		}
	}
	return strings.Join(words, " ")
}

// jsonText decodes the JSON string raw, which encoding/json has checked, into
// one buffer. encoding/json itself would leave copies nobody can wipe.
func jsonText(raw []byte) ([]byte, bool) {
	if len(raw) < 2 || raw[0] != '"' || raw[len(raw)-1] != '"' {
		return nil, false
	}
	in := raw[1 : len(raw)-1]
	out := make([]byte, 0, len(in))
	unit := func(at int) rune { // the \uXXXX at in[at:], or -1
		if at+6 > len(in) || in[at] != '\\' || in[at+1] != 'u' {
			return -1
		}
		var r rune
		for _, c := range in[at+2 : at+6] {
			d, err := strconv.ParseUint(string(rune(c)), 16, 8)
			if err != nil {
				return -1
			}
			r = r<<4 | rune(d)
		}
		return r
	}
	for i := 0; i < len(in); i++ {
		if in[i] != '\\' {
			out = append(out, in[i])
			continue
		}
		if i+1 == len(in) {
			return out, false
		}
		switch c := in[i+1]; c {
		case 'n':
			out = append(out, '\n')
		case 't':
			out = append(out, '\t')
		case 'r':
			out = append(out, '\r')
		case 'b':
			out = append(out, '\b')
		case 'f':
			out = append(out, '\f')
		case '"', '\\', '/':
			out = append(out, c)
		case 'u':
			r := unit(i)
			if r < 0 {
				return out, false
			}
			i += 4
			if utf16.IsSurrogate(r) {
				if r = utf16.DecodeRune(r, unit(i+2)); r != utf8.RuneError {
					i += 6
				}
			}
			out = utf8.AppendRune(out, r)
		default:
			return out, false
		}
		i++
	}
	return out, true
}
