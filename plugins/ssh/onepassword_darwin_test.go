//go:build fakes

package ssh_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	opfake "github.com/dlebee/credential-vault/core/fakes/op"
	promptfake "github.com/dlebee/credential-vault/core/fakes/prompt"
	"github.com/dlebee/credential-vault/core/onepassword"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// A key and a passphrase come in by 1Password secret reference. A stand-in
// for op prints them the way op does.
func TestBringByReference(t *testing.T) {
	requireWasip1(t)
	h := newEngineHarness(t)
	t.Setenv("HOME", t.TempDir())
	ctx := context.Background()

	dir := t.TempDir()
	var cases strings.Builder
	var secrets []string
	field := func(ref string, value []byte) {
		file := filepath.Join(dir, strings.NewReplacer("/", "_", " ", "_", "?", "_", ":", "_").Replace(ref))
		if err := os.WriteFile(file, value, 0o600); err != nil {
			t.Fatal(err)
		}
		cases.WriteString("'" + ref + "') cat '" + file + "';;\n")
		if lines := strings.Split(strings.TrimSpace(string(value)), "\n"); len(lines) > 3 {
			// Near the end: a key file starts with its public half.
			secrets = append(secrets, lines[len(lines)-3])
		} else {
			secrets = append(secrets, string(value))
		}
	}
	public := func(private any) string {
		t.Helper()
		s, err := ssh.NewSignerFromKey(private)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey())))
	}
	pkcs8 := func(private any) []byte {
		t.Helper()
		der, err := x509.MarshalPKCS8PrivateKey(private)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	}
	openssh := func(private any, passphrase string) []byte {
		t.Helper()
		block, err := ssh.MarshalPrivateKey(private, "")
		if passphrase != "" {
			block, err = ssh.MarshalPrivateKeyWithPassphrase(private, "", []byte(passphrase))
		}
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(block)
	}
	_, edPlain, _ := ed25519.GenerateKey(rand.Reader)
	_, edOpen, _ := ed25519.GenerateKey(rand.Reader)
	_, edLocked, _ := ed25519.GenerateKey(rand.Reader)
	big, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		t.Fatal(err)
	}
	field("op://Lab/ed/private key", []byte(strings.TrimSpace(string(pkcs8(edPlain)))))
	field("op://Lab/rsa/private key", pkcs8(big))
	field("op://Lab/open/private key?ssh-format=openssh", openssh(edOpen, ""))
	field("op://Lab/locked/key file", openssh(edLocked, "open sesame"))
	field("op://Lab/locked/passphrase", []byte("open sesame"))
	field("op://Lab/login/password", []byte("FAKE-not-a-key"))

	op := filepath.Join(dir, "op")
	if err := os.WriteFile(op, []byte("#!/bin/sh\n[ \"$1\" = read ] || exit 1\nfor ref; do :; done\ncase \"$ref\" in\n"+cases.String()+"*) echo no such item >&2; exit 1;;\nesac\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	_ = h.eng.Close()
	h.refs = onepassword.NewWithOp(func() onepassword.Settings { return onepassword.Settings{On: true} }, op)
	h.start()
	h.install(ctx)

	bring := func(name string, refs ...string) string {
		t.Helper()
		var as []promptfake.Answer
		for _, r := range refs {
			as = append(as, promptfake.Answer{Value: []byte(r)})
		}
		if err := h.prompt.Script(as...); err != nil {
			t.Fatal(err)
		}
		h.approve(len(refs))
		before := len(h.bio.Requests())
		v, err := protocol.NewStringValue(name)
		if err != nil {
			t.Fatal(err)
		}
		view, err := h.eng.PluginEvent(ctx, "prod", "ssh", protocol.UIParams{Kind: protocol.UISubmit, ID: "ssh-bring", Values: map[string]protocol.UIValue{"ssh-bring-name": v}})
		if err != nil {
			t.Fatal(err)
		}
		h.noSecret(view, append(secrets, "op://"))
		asked := h.bio.Requests()[before:]
		if len(asked) != len(refs) {
			t.Fatalf("%s: %d approvals for %d references", name, len(asked), len(refs))
		}
		for i, r := range refs {
			p := strings.Split(strings.TrimSuffix(strings.TrimPrefix(strings.Trim(r, `"`), "op://"), "?ssh-format=openssh"), "/")
			want := "Read “" + p[2] + "” of “" + p[1] + "” from the 1Password vault “" + p[0] + "” and give it to SSH"
			if got := asked[i].Reason; !strings.HasPrefix(got, want) || !strings.HasSuffix(got, "in vault prod") {
				t.Errorf("the approval: %s", got)
			}
		}
		return string(view)
	}
	for _, c := range []struct {
		name string
		key  any
		refs []string
	}{
		{"ed", edPlain, []string{"op://Lab/ed/private key"}},
		{"rsa", big, []string{"op://Lab/rsa/private key"}},
		{"open", edOpen, []string{"\"op://Lab/open/private key?ssh-format=openssh\""}},
		{"locked", edLocked, []string{"op://Lab/locked/key file", "op://Lab/locked/passphrase"}},
	} {
		refs := c.refs
		if v := bring(c.name, refs...); strings.Contains(v, `"level":"error"`) || !strings.Contains(v, public(c.key)) {
			t.Fatalf("%s: %s", c.name, v)
		}
	}
	if v := bring("wrong", "op://Lab/login/password"); !strings.Contains(v, "not a private key") {
		t.Errorf("a field that is no key: %s", v)
	}
	if v := bring("none", "op://Lab/none/private key"); !strings.Contains(v, "1Password did not give the secret") || strings.Contains(v, "no such item") {
		t.Errorf("no such item: %s", v)
	}
}

// A key picked in the app's window: the list has only SSH keys, there is no
// question about a field, and the vault gets it in OpenSSH's format. Its
// passphrase can come from any item.
func TestBringByPicking(t *testing.T) {
	requireWasip1(t)
	h := newEngineHarness(t)
	t.Setenv("HOME", t.TempDir())
	ctx := context.Background()

	_, private, _ := ed25519.GenerateKey(rand.Reader)
	block, err := ssh.MarshalPrivateKeyWithPassphrase(private, "", []byte("open sesame"))
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	key := pem.EncodeToMemory(block)
	vault, server, login := strings.Repeat("v", 26), strings.Repeat("s", 26), strings.Repeat("l", 26)
	op := opfake.New(t, map[string]string{"team.example": strings.Repeat("A", 26)},
		opfake.Item{ID: server, VaultID: vault, Title: "Lab server", Vault: "Lab vault", Category: "SSH_KEY", Key: key},
		opfake.Item{ID: login, VaultID: vault, Title: "Lab login", Vault: "Lab vault", Category: "LOGIN", Fields: []opfake.Field{{ID: "password", Type: "CONCEALED", Purpose: "PASSWORD", Label: "password", Value: "open sesame"}}})
	_ = h.eng.Close()
	h.refs = onepassword.NewWithOp(func() onepassword.Settings { return onepassword.Settings{On: true} }, op.Path)
	h.start()
	h.install(ctx)

	if err := h.prompt.Script(promptfake.Answer{Choose: true}, promptfake.Answer{Choose: true}); err != nil {
		t.Fatal(err)
	}
	if err := h.prompt.ScriptPick(promptfake.PickAnswer{Row: "Lab server"}, promptfake.PickAnswer{Row: "Lab login"}); err != nil {
		t.Fatal(err)
	}
	h.approve(2)
	before := len(h.bio.Requests())
	name, err := protocol.NewStringValue("server")
	if err != nil {
		t.Fatal(err)
	}
	view, err := h.eng.PluginEvent(ctx, "prod", "ssh", protocol.UIParams{Kind: protocol.UISubmit, ID: "ssh-bring", Values: map[string]protocol.UIValue{"ssh-bring-name": name}})
	if err != nil {
		t.Fatal(err)
	}
	h.noSecret(view, []string{"open sesame", strings.Split(string(key), "\n")[3], "Lab", "team.example", server, login, vault})
	if v := string(view); strings.Contains(v, `"level":"error"`) || !strings.Contains(v, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))) {
		t.Fatalf("the tab: %s", v)
	}
	asked := h.bio.Requests()[before:]
	if len(asked) != 2 || asked[0].Reason != "Read the private key of “Lab server” from the 1Password vault “Lab vault” of team.example and give it to SSH in vault prod" {
		t.Errorf("approvals: %+v", asked)
	}
	lists := h.prompt.PickRequests()
	if len(lists) != 2 || lists[0].Title != "Choose an SSH key from 1Password" || len(lists[0].Rows) != 1 || len(lists[1].Rows) != 2 {
		t.Errorf("windows: %+v", lists)
	}
}
