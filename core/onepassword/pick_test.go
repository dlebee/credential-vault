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
	got, err := bridgeWith(set, answering("", &calls)).pick(ctx).Accounts(ctx)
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
		if got, err := bridgeWith(Settings{On: true}, answering(answer, &calls)).pick(ctx).Accounts(ctx); err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: %+v, %v", answer, got, err)
		}
	}
	if calls[0] != "account list --format json --cache=false" {
		t.Errorf("op started with %q", calls[0])
	}
	for _, bad := range []string{"no accounts", `[{"url":"x","account_uuid":"--help"}]`, `[{"url":"x"}]`} {
		if got, err := bridgeWith(Settings{On: true}, answering(bad, &calls)).pick(ctx).Accounts(ctx); err != errOdd || got != nil {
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
	got, err := bridgeWith(Settings{On: true}, answering(list, &calls)).pick(ctx).Items(ctx, acc, "")
	want := []secretbridge.Item{
		{ID: idA, VaultID: idVault, Name: "Linode", Vault: "Employee", Kind: "API Credential"},
		{ID: idB, VaultID: idVault, Name: "zoom", Vault: "Employee", Kind: "Login"},
	}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("%+v, %v", got, err)
	}
	// For an SSH key: SSH keys, documents and the rest, each by name.
	list = "[" + item(idA, "alpha", "LOGIN") + "," + item(idA, "zebra", "SSH_KEY") + "," + item(idA, "beta", "DOCUMENT") + "," + item(idA, "Able", "SECURE_NOTE") + "," + item(idA, "Apple", "DOCUMENT") + "," + item(idA, "yak", "SSH_KEY") + "]"
	got, err = bridgeWith(Settings{On: true}, answering(list, &calls)).pick(ctx).Items(ctx, acc, secretbridge.SSHPrivateKey)
	var names []string
	for _, i := range got {
		names = append(names, i.Name)
		if i.SSHKey != (i.Kind == "SSH Key") {
			t.Errorf("%+v", i)
		}
	}
	if err != nil || strings.Join(names, " ") != "yak zebra Apple beta Able alpha" {
		t.Errorf("for an SSH key: %q, %v", names, err)
	}
	every := "item list --format json --cache=false --account " + idAcc
	if want := []string{every, every}; !slices.Equal(calls, want) {
		t.Errorf("op started with %q", calls)
	}
	for _, bad := range []string{"{", "nothing", "[" + item("short", "x", "LOGIN") + "]"} {
		if got, err := bridgeWith(Settings{On: true}, answering(bad, &calls)).pick(ctx).Items(ctx, acc, ""); err != errOdd || got != nil {
			t.Errorf("%s: %+v, %v", bad, got, err)
		}
	}
	calls = nil
	for name, c := range map[string]struct {
		set Settings
		acc secretbridge.Account
	}{"off": {Settings{}, acc}, "bad account": {Settings{On: true}, secretbridge.Account{ID: "--help"}}} {
		if _, err := bridgeWith(c.set, answering("[]", &calls)).pick(ctx).Items(ctx, c.acc, ""); err == nil || calls != nil {
			t.Errorf("%s: %v, op calls %q", name, err, calls)
		}
	}
	refused := bridgeWith(Settings{On: true}, func(context.Context, []string, int) ([]byte, error) { return nil, errors.New("Linode") })
	if _, err := refused.pick(ctx).Items(ctx, acc, ""); err != errPick {
		t.Errorf("1Password said no: %v", err)
	}

	var many []string
	for i := range 5000 {
		many = append(many, item(fmt.Sprintf("%026d", i), fmt.Sprintf("Server %d", i), "SERVER"))
	}
	if got, err := bridgeWith(Settings{On: true}, answering("["+strings.Join(many, ",")+"]", &calls)).pick(ctx).Items(ctx, acc, ""); err != nil || len(got) != 5000 {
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
		got, err := bridgeWith(Settings{On: true}, run).pick(ctx).ReadItem(ctx, acc, it, "", none)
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
	if got, err := b.pick(ctx).ReadItem(ctx, acc, it, "", pick(1, nil)); err != nil || string(got) != "FAKE-token" {
		t.Fatalf("%q, %v", got, err)
	}
	if want := []secretbridge.Field{{Name: "password"}, {Name: "abc", Section: "API"}}; !slices.Equal(shown, want) {
		t.Fatalf("shown %+v", shown)
	}
	no := errors.New("cancelled")
	if got, err := b.pick(ctx).ReadItem(ctx, acc, it, "", pick(0, no)); err != no || got != nil {
		t.Fatalf("%q, %v", got, err)
	}
	if got, err := b.pick(ctx).ReadItem(ctx, acc, it, "", pick(2, nil)); err != errOdd || got != nil {
		t.Fatalf("a field that is not there: %q, %v", got, err)
	}

	// An SSH key is one read in OpenSSH's format.
	calls = nil
	b = bridgeWith(Settings{On: true}, answering("FAKE-key", &calls))
	it.SSHKey = true
	if got, err := b.pick(ctx).ReadItem(ctx, acc, it, secretbridge.SSHPrivateKey, none); err != nil || string(got) != "FAKE-key" {
		t.Fatalf("%q, %v", got, err)
	}
	if want := "read --no-newline --cache=false --account " + idAcc + " op://" + idVault + "/" + idA + "/private key?ssh-format=openssh"; !slices.Equal(calls, []string{want}) {
		t.Errorf("op started with %q", calls)
	}

	// Nothing but IDs reaches op.
	calls = nil
	for _, bad := range []secretbridge.Item{{}, {ID: "Linode", VaultID: idVault}, {ID: idA, VaultID: "Employee"}, {ID: "--otp", VaultID: idVault}, {ID: idA + "\n", VaultID: idVault}, {ID: idA, VaultID: idVault[1:] + "/"}} {
		for _, want := range []secretbridge.Kind{"", secretbridge.SSHPrivateKey} {
			if got, err := b.pick(ctx).ReadItem(ctx, acc, bad, want, none); err != errOdd || got != nil {
				t.Errorf("%+v: %q, %v", bad, got, err)
			}
		}
	}
	if calls != nil {
		t.Errorf("op started with %q", calls)
	}
}

// Files of an item: which are offered, when nothing is asked, and how each is
// read.
func TestReadItemFiles(t *testing.T) {
	skipUnsupported(t)
	ctx := context.Background()
	const (
		file1  = "fileonefileonefileonefileo"
		file2  = "filetwofiletwofiletwofilet"
		pass   = `{"id":"password","type":"CONCEALED","label":"password","value":"FAKE-pass"}`
		key    = `{"id":"k","type":"STRING","label":"key","value":"-----BEGIN OPENSSH PRIVATE KEY----- FAKE -----END OPENSSH PRIVATE KEY-----"}`
		keyLn  = `{"id":"notesPlain","type":"STRING","purpose":"NOTES","label":"notes","value":"-----BEGIN RSA PRIVATE KEY-----\nFAKE\n-----END RSA PRIVATE KEY-----"}`
		public = `{"id":"p","type":"CONCEALED","label":"public","value":"-----BEGIN PUBLIC KEY-----"}`
		read1  = "read op://" + idVault + "/" + idA + "/" + file1
		read2  = "read op://" + idVault + "/" + idA + "/" + file2
		whole  = "document get " + idA + " --vault " + idVault
	)
	file := func(id, name, size, section string) string {
		s := `{"id":"` + id + `","name":"` + name + `"`
		if size != "" {
			s += `,"size":` + size
		}
		if section != "" {
			s += `,"section":{"id":"s","label":"` + section + `"}`
		}
		return s + "}"
	}
	unlabelled := `{"id":"` + file1 + `","name":"x","size":5,"section":{"id":"add more"}}`
	one, two := file(file1, "id_ed25519", "411", ""), file(file2, "id_rsa", "3400", "Old")
	pub := file(file2, "id_ed25519.PUB", "90", "")
	big := file(file2, "backup.zip", "65537", "")
	const ssh = secretbridge.SSHPrivateKey
	for _, c := range []struct {
		name, category, fields, files string
		want                          secretbridge.Kind
		shown                         string // what is asked, "" for nothing
		at                            int
		then                          string // the read that follows
		value                         string
		err                           error
	}{
		{"a login with a key file", "LOGIN", pass, "[" + one + "]", ssh, "", 0, read1, "FAKE-file", nil},
		{"with its public half", "LOGIN", pass, "[" + pub + "," + one + "]", ssh, "", 0, read1, "FAKE-file", nil},
		{"two key files", "LOGIN", pass, "[" + one + "," + two + "]", ssh, "id_ed25519//true/411 id_rsa/Old/true/3400 password//false/0", 1, read2, "FAKE-file", nil},
		{"a key in a field", "LOGIN", pass + "," + key, "", ssh, "", 0, "", "-----BEGIN OPENSSH PRIVATE KEY----- FAKE -----END OPENSSH PRIVATE KEY-----", nil},
		{"a key in a field and one in a file", "LOGIN", pass + "," + key, "[" + one + "," + pub + "]", ssh, "key//false/0 id_ed25519//true/411 password//false/0", 1, read1, "FAKE-file", nil},
		{"a key in a field and a public file", "LOGIN", key, "[" + pub + "]", ssh, "", 0, "", "-----BEGIN OPENSSH PRIVATE KEY----- FAKE -----END OPENSSH PRIVATE KEY-----", nil},
		{"a key in a note", "SECURE_NOTE", keyLn, "", ssh, "", 0, "", "-----BEGIN RSA PRIVATE KEY-----\nFAKE\n-----END RSA PRIVATE KEY-----", nil},
		{"two keys in fields", "LOGIN", pass + "," + key + "," + keyLn, "[" + one + "]", ssh, "key//false/0 notes//false/0 id_ed25519//true/411 password//false/0", 1, "", "-----BEGIN RSA PRIVATE KEY-----\nFAKE\n-----END RSA PRIVATE KEY-----", nil},
		{"no key", "LOGIN", pass + "," + public, "", ssh, "password//false/0 public//false/0", 0, "", "FAKE-pass", nil},
		{"only a public file", "LOGIN", "", "[" + pub + "]", ssh, "", 0, "", "", errNoKey},
		{"only a large file", "LOGIN", "", "[" + big + "]", ssh, "", 0, "", "", errBigFile},
		{"a large file and a key", "LOGIN", "", "[" + big + "," + one + "]", ssh, "", 0, read1, "FAKE-file", nil},
		{"a token or a file", "LOGIN", pass, "[" + one + "]", "", "password//false/0 id_ed25519//true/411", 1, read1, "FAKE-file", nil},
		{"any plugin takes a .pub", "LOGIN", "", "[" + pub + "]", "", "", 0, read2, "FAKE-file", nil},
		{"any plugin and a key in a login's note", "LOGIN", keyLn, "", "", "", 0, "", "", errNoSecret},
		{"a section without a label", "LOGIN", pass, "[" + unlabelled + "]", "", "password//false/0 x//true/5", 1, read1, "FAKE-file", nil},
		{"no size", "LOGIN", "", "[" + file(file1, "x", "", "") + "]", "", "", 0, read1, "FAKE-file", nil},
		{"an odd size", "LOGIN", "", "[" + file(file1, "x", `"99999999"`, "") + "]", "", "", 0, "", "", errBigFile},
		{"an ID that is none", "LOGIN", "", "[" + file("../"+file1[3:], "x", "1", "") + "]", "", "", 0, "", "", errOdd},
		{"an ID that is a flag", "LOGIN", "", "[" + file("--out-file", "x", "1", "") + "]", "", "", 0, "", "", errOdd},
		{"files in another form", "LOGIN", "", `{"a":1}`, "", "", 0, "", "", errOdd},
		{"that and a password", "LOGIN", pass, `"x"`, "", "", 0, "", "FAKE-pass", nil},
		{"a document without files", "DOCUMENT", "", "", ssh, "", 0, whole, "FAKE-file", nil},
		{"a document with null", "DOCUMENT", "", "null", "", "", 0, whole, "FAKE-file", nil},
		{"a document with its file", "DOCUMENT", "", "[" + one + "]", ssh, "", 0, read1, "FAKE-file", nil},
		{"a document with an odd ID", "DOCUMENT", "", "[" + file("odd", "id_rsa", "400", "") + "]", ssh, "", 0, "", "", errOdd},
		{"a document in another form", "DOCUMENT", "", `{"a":1}`, "", "", 0, "", "", errOdd},
		{"a document with an empty list", "DOCUMENT", "", "[]", "", "", 0, whole, "FAKE-file", nil},
		{"a document that is too large", "DOCUMENT", "", "[" + big + "]", ssh, "", 0, "", "", errBigFile},
		{"a document with one more file", "DOCUMENT", "", "[" + one + "," + two + "]", ssh, "id_ed25519//true/411 id_rsa/Old/true/3400", 0, read1, "FAKE-file", nil},
		{"the other one", "DOCUMENT", "", "[" + one + "," + two + "]", ssh, "id_ed25519//true/411 id_rsa/Old/true/3400", 1, read2, "FAKE-file", nil},
	} {
		doc := `{"id":"` + idA + `","category":"` + c.category + `","vault":{"id":"` + idVault + `"},"fields":[` + c.fields + `]`
		if c.files != "" {
			doc += `,"files":` + c.files
		}
		raw := []byte(doc + "}")
		var calls []string
		run := func(_ context.Context, args []string, max int) ([]byte, error) {
			calls = append(calls, strings.Join(args, " "))
			if len(calls) == 1 {
				return raw, nil
			}
			if strings.Trim(string(raw), "\x00") != "" {
				t.Errorf("%s: the item is still in memory while its file is read", c.name)
			}
			if max != valueMax {
				t.Errorf("%s: a file of up to %d bytes", c.name, max)
			}
			return []byte("FAKE-file"), nil
		}
		shown := ""
		choose := func(_ context.Context, fields []secretbridge.Field) (int, error) {
			for _, f := range fields {
				shown += fmt.Sprintf(" %s/%s/%v/%d", f.Name, f.Section, f.File, f.Size)
			}
			return c.at, nil
		}
		got, err := bridgeWith(Settings{On: true}, run).pick(ctx).ReadItem(ctx, secretbridge.Account{ID: idAcc}, secretbridge.Item{ID: idA, VaultID: idVault, Name: "The item"}, c.want, choose)
		if err != c.err || string(got) != c.value {
			t.Errorf("%s: %q, %v", c.name, got, err)
		}
		if strings.TrimSpace(shown) != c.shown {
			t.Errorf("%s: asked %q, want %q", c.name, strings.TrimSpace(shown), c.shown)
		}
		then := ""
		if len(calls) > 1 {
			then = strings.Replace(strings.Replace(calls[1], " --cache=false --account "+idAcc, "", 1), " --no-newline", "", 1)
		}
		if then != c.then || len(calls) > 2 {
			t.Errorf("%s: op started with %q", c.name, calls)
		}
	}

	// A file whose size op did not say is still bounded.
	n := 0
	long := func(_ context.Context, _ []string, max int) ([]byte, error) {
		if n++; n == 1 {
			return []byte(`{"id":"` + idA + `","category":"DOCUMENT","vault":{"id":"` + idVault + `"}}`), nil
		}
		return make([]byte, max+1), nil
	}
	if got, err := bridgeWith(Settings{On: true}, long).pick(ctx).ReadItem(ctx, secretbridge.Account{ID: idAcc}, secretbridge.Item{ID: idA, VaultID: idVault}, "", nil); err != errTooLong || got != nil {
		t.Errorf("a long file: %d bytes, %v", len(got), err)
	}
	// So are a list and an item, which are no value.
	over := func(_ context.Context, _ []string, max int) ([]byte, error) { return make([]byte, max+1), nil }
	if _, err := bridgeWith(Settings{On: true}, over).pick(ctx).Items(ctx, secretbridge.Account{ID: idAcc}, ""); err != errTooBig {
		t.Errorf("a long list: %v", err)
	}
	if _, err := bridgeWith(Settings{On: true}, over).pick(ctx).ReadItem(ctx, secretbridge.Account{ID: idAcc}, secretbridge.Item{ID: idA, VaultID: idVault}, "", nil); err != errTooBig {
		t.Errorf("a long item: %v", err)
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
