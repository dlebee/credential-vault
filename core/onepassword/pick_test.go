package onepassword

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/core/ports/secretbridge"
)

const (
	idA     = "aaaaaaaaaaaaaaaaaaaaaaaaaa"
	idB     = "bbbbbbbbbbbbbbbbbbbbbbbbbb"
	idVault = "vvvvvvvvvvvvvvvvvvvvvvvvvv"
	idAcc   = "ACCOUNTACCOUNTACCOUNTACCOU"
	idUser1 = "USERONEUSERONEUSERONEUSERO"
	idUser2 = "USERTWOUSERTWOUSERTWOUSERT"
)

// answering is an op that prints answer and records its arguments.
func answering(answer string, calls *[]string) runner {
	return func(_ context.Context, args []string, _ int) ([]byte, error) {
		*calls = append(*calls, strings.Join(args, " "))
		return []byte(answer), nil
	}
}

func skipUnsupported(t *testing.T) {
	if !Supported {
		t.Skip("macOS only")
	}
}

func TestAccounts(t *testing.T) {
	skipUnsupported(t)
	ctx := context.Background()
	var calls []string
	set := Settings{On: true, Account: "team.1password.com"}
	got, err := bridgeWith(set, answering("", &calls)).Accounts(ctx)
	if err != nil || len(calls) != 0 || len(got) != 1 || got[0].ID != set.Account || got[0].Name != set.Account {
		t.Fatalf("the account in Settings: %+v, %v, op calls %q", got, err, calls)
	}
	one := `{"url":"https://team.1password.com/","email":"a@example.com","user_uuid":"` + idUser1 + `","account_uuid":"` + idAcc + `"}`
	two := `{"url":"team.1password.com","email":"b@example.com","user_uuid":"` + idUser2 + `","account_uuid":"` + idAcc + `"}`
	for answer, want := range map[string][]secretbridge.Account{
		"":                          {},
		"[]":                        {},
		"[" + one + "]":             {{ID: idAcc, Name: "team.1password.com", Detail: "a@example.com"}},
		"[" + one + "," + two + "]": {{ID: idUser1, Name: "team.1password.com", Detail: "a@example.com"}, {ID: idUser2, Name: "team.1password.com", Detail: "b@example.com"}},
	} {
		if got, err := bridgeWith(Settings{On: true}, answering(answer, &calls)).Accounts(ctx); err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: %+v, %v", answer, got, err)
		}
	}
	if calls[0] != "account list --format json --cache=false" {
		t.Errorf("op started with %q", calls[0])
	}
	for _, bad := range []string{"no accounts", `[{"url":"x","account_uuid":"--help"}]`, `[{"url":"x"}]`} {
		if got, err := bridgeWith(Settings{On: true}, answering(bad, &calls)).Accounts(ctx); err != errOdd || got != nil {
			t.Errorf("%s: %+v, %v", bad, got, err)
		}
	}
}

func TestItems(t *testing.T) {
	skipUnsupported(t)
	ctx := context.Background()
	acc := secretbridge.Account{ID: idAcc}
	var calls []string
	item := func(id, title, category string) string {
		b, _ := json.Marshal(map[string]any{"id": id, "title": title, "category": category, "vault": map[string]string{"id": idVault, "name": "Employee"}, "additional_information": "not kept"})
		return string(b)
	}
	list := "[" + item(idB, "zoom", "LOGIN") + "," + item(idA, "Linode", "API_CREDENTIAL") + "," + item("--vault", "odd", "LOGIN") + "," + item(idA+"/x", "odd", "LOGIN") + "]"
	got, err := bridgeWith(Settings{On: true}, answering(list, &calls)).Items(ctx, acc, "")
	want := []secretbridge.Item{
		{ID: idA, VaultID: idVault, Name: "Linode", Vault: "Employee", Kind: "API Credential"},
		{ID: idB, VaultID: idVault, Name: "zoom", Vault: "Employee", Kind: "Login"},
	}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("%+v, %v", got, err)
	}
	if _, err := bridgeWith(Settings{On: true}, answering("[]", &calls)).Items(ctx, acc, secretbridge.SSHPrivateKey); err != nil {
		t.Fatal(err)
	}
	if want := []string{
		"item list --format json --cache=false --account " + idAcc,
		"item list --format json --categories SSH Key --cache=false --account " + idAcc,
	}; !slices.Equal(calls, want) {
		t.Errorf("op started with %q", calls)
	}
	for _, bad := range []string{"{", "nothing", "[" + item("short", "x", "LOGIN") + "]"} {
		if got, err := bridgeWith(Settings{On: true}, answering(bad, &calls)).Items(ctx, acc, ""); err != errOdd || got != nil {
			t.Errorf("%s: %+v, %v", bad, got, err)
		}
	}
	calls = nil
	for name, c := range map[string]struct {
		set Settings
		acc secretbridge.Account
	}{"off": {Settings{}, acc}, "bad account": {Settings{On: true}, secretbridge.Account{ID: "--help"}}} {
		if _, err := bridgeWith(c.set, answering("[]", &calls)).Items(ctx, c.acc, ""); err == nil || calls != nil {
			t.Errorf("%s: %v, op calls %q", name, err, calls)
		}
	}
	refused := bridgeWith(Settings{On: true}, func(context.Context, []string, int) ([]byte, error) { return nil, errors.New("Linode") })
	if _, err := refused.Items(ctx, acc, ""); err != errPick {
		t.Errorf("1Password said no: %v", err)
	}

	var many []string
	for i := range 5000 {
		many = append(many, item(fmt.Sprintf("%026d", i), fmt.Sprintf("Server %d", i), "SERVER"))
	}
	if got, err := bridgeWith(Settings{On: true}, answering("["+strings.Join(many, ",")+"]", &calls)).Items(ctx, acc, ""); err != nil || len(got) != 5000 {
		t.Fatalf("many: %d, %v", len(got), err)
	}
}

func TestReadItem(t *testing.T) {
	skipUnsupported(t)
	ctx := context.Background()
	acc, it := secretbridge.Account{ID: idAcc}, secretbridge.Item{ID: idA, VaultID: idVault}
	doc := func(category, fields string) string {
		return `{"id":"` + idA + `","title":"x","category":"` + category + `","vault":{"id":"` + idVault + `","name":"Employee"},"fields":[` + fields + `]}`
	}
	const (
		user   = `{"id":"username","type":"STRING","purpose":"USERNAME","label":"username","value":"me"}`
		pass   = `{"id":"password","type":"CONCEALED","purpose":"PASSWORD","label":"password","value":"FAKE-\"p\u00e9\ud83d\ude00\n"}`
		token  = `{"id":"abc","type":"CONCEALED","label":"","section":{"id":"add more","label":"API"},"value":"FAKE-token"}`
		empty  = `{"id":"e","type":"CONCEALED","label":"old","value":""}`
		absent = `{"id":"f","type":"CONCEALED","label":"older"}`
		otp    = `{"id":"o","type":"OTP","label":"one-time password","value":"otpauth://totp/x"}`
		notes  = `{"id":"notesPlain","type":"STRING","purpose":"NOTES","label":"notesPlain","value":"FAKE-note"}`
	)
	none := func(context.Context, []secretbridge.Field) (int, error) {
		t.Error("asked which field")
		return 0, nil
	}
	var calls []string
	for name, c := range map[string]struct {
		doc  string
		want string
		err  error
	}{
		"password":             {doc("LOGIN", user+","+pass+","+otp+","+empty+","+absent+","+notes), "FAKE-\"pé😀\n", nil},
		"custom field":         {doc("API_CREDENTIAL", token), "FAKE-token", nil},
		"note":                 {doc("SECURE_NOTE", notes), "FAKE-note", nil},
		"note with a field":    {doc("SECURE_NOTE", notes+","+token), "FAKE-token", nil},
		"only a login's notes": {doc("LOGIN", user+","+notes), "", errNoSecret},
		"nothing":              {doc("LOGIN", otp), "", errNoSecret},
		"another item":         {strings.Replace(doc("LOGIN", pass), idA, idB, 1), "", errOdd},
		"another vault":        {strings.Replace(doc("LOGIN", pass), idVault, idB, 1), "", errOdd},
		"cut off":              {doc("LOGIN", pass)[:200], "", errOdd},
		"too long":             {doc("LOGIN", strings.Replace(token, "FAKE", strings.Repeat("x", valueMax), 1)), "", errTooLong},
	} {
		raw := []byte(c.doc)
		run := func(_ context.Context, args []string, _ int) ([]byte, error) {
			calls = append(calls, strings.Join(args, " "))
			return raw, nil
		}
		got, err := bridgeWith(Settings{On: true}, run).ReadItem(ctx, acc, it, "", none)
		if string(got) != c.want || err != c.err {
			t.Errorf("%s: %.60q, %v", name, got, err)
		}
		if strings.Trim(string(raw), "\x00") != "" {
			t.Errorf("%s: the item's JSON was not wiped", name)
		}
	}
	if calls[0] != "item get "+idA+" --vault "+idVault+" --format json --reveal --cache=false --account "+idAcc {
		t.Errorf("op started with %q", calls[0])
	}

	// Several: the person chooses, by label and section and never a value.
	var shown []secretbridge.Field
	pick := func(i int, err error) func(context.Context, []secretbridge.Field) (int, error) {
		return func(_ context.Context, f []secretbridge.Field) (int, error) { shown = f; return i, err }
	}
	b := bridgeWith(Settings{On: true}, answering(doc("LOGIN", user+","+pass+","+token), &calls))
	if got, err := b.ReadItem(ctx, acc, it, "", pick(1, nil)); err != nil || string(got) != "FAKE-token" {
		t.Fatalf("%q, %v", got, err)
	}
	if want := []secretbridge.Field{{Name: "password"}, {Name: "abc", Section: "API"}}; !slices.Equal(shown, want) {
		t.Fatalf("shown %+v", shown)
	}
	no := errors.New("cancelled")
	if got, err := b.ReadItem(ctx, acc, it, "", pick(0, no)); err != no || got != nil {
		t.Fatalf("%q, %v", got, err)
	}
	if got, err := b.ReadItem(ctx, acc, it, "", pick(2, nil)); err != errOdd || got != nil {
		t.Fatalf("a field that is not there: %q, %v", got, err)
	}

	// An SSH key is one read in OpenSSH's format.
	calls = nil
	b = bridgeWith(Settings{On: true}, answering("FAKE-key", &calls))
	if got, err := b.ReadItem(ctx, acc, it, secretbridge.SSHPrivateKey, none); err != nil || string(got) != "FAKE-key" {
		t.Fatalf("%q, %v", got, err)
	}
	if want := "read --no-newline --cache=false --account " + idAcc + " op://" + idVault + "/" + idA + "/private key?ssh-format=openssh"; !slices.Equal(calls, []string{want}) {
		t.Errorf("op started with %q", calls)
	}

	// Nothing but IDs reaches op.
	calls = nil
	for _, bad := range []secretbridge.Item{{}, {ID: "Linode", VaultID: idVault}, {ID: idA, VaultID: "Employee"}, {ID: "--otp", VaultID: idVault}, {ID: idA + "\n", VaultID: idVault}, {ID: idA, VaultID: idVault[1:] + "/"}} {
		for _, want := range []secretbridge.Kind{"", secretbridge.SSHPrivateKey} {
			if got, err := b.ReadItem(ctx, acc, bad, want, none); err != errOdd || got != nil {
				t.Errorf("%+v: %q, %v", bad, got, err)
			}
		}
	}
	if calls != nil {
		t.Errorf("op started with %q", calls)
	}
}

func TestJSONText(t *testing.T) {
	for _, s := range []string{"", "plain", "\"\\/\b\f\n\r\t", "é😀\u2028<>&", "a\x00b\x1f", "-----BEGIN-----\nabc\n"} {
		raw, _ := json.Marshal(s)
		if got, ok := jsonText(raw); !ok || string(got) != s {
			t.Errorf("%s: %q, %v", raw, got, ok)
		}
	}
	for _, raw := range []string{`"\ud83d"`, `"\ud83dx"`, `"\ud83d\u0041"`, `"\ude00"`, `"\ud83d\ud83d\ude00"`, `"\u00E9"`} {
		var want string
		if err := json.Unmarshal([]byte(raw), &want); err != nil {
			t.Fatal(err)
		}
		if got, ok := jsonText([]byte(raw)); !ok || string(got) != want {
			t.Errorf("%s: %q, want %q", raw, got, want)
		}
	}
	for _, raw := range []string{"", `"`, "12", "null", `"\`, `"\"`, `"\x"`, `"\u12"`, `"\u12g4"`} {
		if got, ok := jsonText([]byte(raw)); ok {
			t.Errorf("%s was taken: %q", raw, got)
		}
	}
}
