package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// A granted login is one signature, for exactly what was granted.
func TestGrantedLogin(t *testing.T) {
	d, err := newDaemon(func(k string) string {
		return map[string]string{"CV_CONTROL_SOCKET": t.TempDir() + "/c", "CV_DATA_DIR": t.TempDir()}[k]
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"work", "home"} {
		if err := d.store.make(name); err != nil {
			t.Fatal(err)
		}
	}
	keys := d.store.public()
	server := func() ssh.Signer {
		_, private, _ := ed25519.GenerateKey(rand.Reader)
		s, _ := ssh.NewSignerFromKey(private)
		return s
	}
	host, other := server(), server()
	hostKey := host.PublicKey().Marshal()
	work, home := keys[0].key, keys[1].key

	type ask struct {
		id, user, method string
		key              ssh.PublicKey
		by               ssh.Signer // signs the session
		as               []byte     // the server key it is given out as
		session, login   string
	}
	do := func(a ask) (*ssh.Signature, []byte, error) {
		proof, _ := a.by.Sign(rand.Reader, []byte(a.session))
		data := ssh.Marshal(login{Session: []byte(a.login), Type: userauthRequest, User: a.user, Service: connectionProtocol, Method: a.method, WithSignature: true, Algorithm: a.key.Type(), Key: a.key.Marshal()})
		sig, err := d.login(a.id, a.as, []byte(a.session), ssh.Marshal(proof), data)
		return sig, data, err
	}
	good := ask{id: "x", user: "root", method: methodPublicKey, key: work, by: host, as: hostKey, session: "s1", login: "s1"}
	grant := func() {
		t.Helper()
		d.grants.drop("x")
		if err := d.grants.add("x", hostKey, "root", ssh.FingerprintSHA256(work)); err != nil {
			t.Fatal(err)
		}
	}

	if _, _, err := do(good); err == nil || err.Error() != noGrant {
		t.Fatalf("without a grant: %v", err)
	}
	// The person's switch is off, and need not be on.
	grant()
	sig, data, err := do(good)
	if err != nil || work.Verify(data, sig) != nil {
		t.Fatalf("the login: %v", err)
	}
	if _, _, err := do(good); err == nil {
		t.Fatal("a second signature")
	}
	for name, change := range map[string]func(*ask){
		"another ID":                     func(a *ask) { a.id = "y" },
		"another user":                   func(a *ask) { a.user = "admin" },
		"another key":                    func(a *ask) { a.key = home },
		"another server":                 func(a *ask) { a.by, a.as = other, other.PublicKey().Marshal() },
		"another server as this one":     func(a *ask) { a.by = other },
		"this server under another name": func(a *ask) { a.as = other.PublicKey().Marshal() },
		"another session":                func(a *ask) { a.login = "s2" },
		"another method":                 func(a *ask) { a.method = "hostbased" },
	} {
		grant()
		a := good
		change(&a)
		if sig, _, err := do(a); err == nil || sig != nil {
			t.Errorf("%s was signed", name)
		}
		if _, _, err := do(good); err == nil && a.id == good.id {
			t.Errorf("after %s the grant was still good", name)
		}
	}
	// Not a login at all.
	grant()
	proof, _ := host.Sign(rand.Reader, []byte("s1"))
	if _, err := d.login("x", hostKey, []byte("s1"), ssh.Marshal(proof), []byte("SSHSIG a file")); err == nil {
		t.Error("something else was signed")
	}
	// Late, and taken back.
	grant()
	g := d.grants.byID["x"]
	g.until = time.Now().Add(-time.Second)
	d.grants.byID["x"] = g
	if _, _, err := do(good); err == nil {
		t.Error("a late signature")
	}
	grant()
	d.grants.drop("x")
	if _, _, err := do(good); err == nil {
		t.Error("a signature after the grant was taken back")
	}
	for _, bad := range [][2]string{{"", "root"}, {"z", ""}} {
		if err := d.grants.add(bad[0], hostKey, bad[1], "k"); err == nil {
			t.Errorf("%q was granted", bad)
		}
	}
	if err := d.grants.add("z", []byte("x"), "root", "k"); err == nil {
		t.Error("a grant for no server")
	}
	for i := range maxGrants + 1 {
		err = d.grants.add(strings.Repeat("a", i+1), hostKey, "root", "k")
	}
	if err == nil {
		t.Error("any number of grants")
	}
}
