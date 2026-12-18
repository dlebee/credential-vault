package main

import (
	"bufio"
	"encoding/json"
	"io"
	"path/filepath"
	"testing"

	"github.com/dlebee/credential-vault/src/core/audit"
	"github.com/dlebee/credential-vault/src/core/keystore/fake"
	"github.com/dlebee/credential-vault/src/core/vault"
)

// session drives the engine like the app does, one request at a time.
type session struct {
	t   *testing.T
	in  *io.PipeWriter
	out *bufio.Scanner
	id  int
}

func start(t *testing.T) (*session, *fake.Store) {
	t.Setenv("CV_HOME", t.TempDir())
	fs := &fake.Store{}
	vault.Use(fs)
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	go runEngine(inR, outW, audit.Log{Path: filepath.Join(vault.Home(), "audit.log")})
	return &session{t: t, in: inW, out: bufio.NewScanner(outR)}, fs
}

func (s *session) do(req request) response {
	s.t.Helper()
	s.id++
	req.ID = s.id
	b, _ := json.Marshal(req)
	s.in.Write(append(b, '\n'))
	if !s.out.Scan() {
		s.t.Fatal("engine closed")
	}
	var res response
	json.Unmarshal(s.out.Bytes(), &res)
	if res.ID != s.id {
		s.t.Fatalf("response id %d, want %d", res.ID, s.id)
	}
	return res
}

func TestEngineOnboardingAndVaults(t *testing.T) {
	s, fs := start(t)

	if r := s.do(request{Op: "status"}); !r.OK || r.Initialized {
		t.Fatalf("fresh status: %+v", r)
	}

	// Wrong backup word: nothing saved, new phrase next time.
	r := s.do(request{Op: "init-begin"})
	if !r.OK || len(r.Words) != 12 || len(r.Check) != 2 {
		t.Fatalf("init-begin: %+v", r)
	}
	first := r.Words
	if r := s.do(request{Op: "init-confirm", Answers: []string{"zoo", "zoo"}}); r.OK {
		t.Fatal("wrong words accepted")
	}
	if r := s.do(request{Op: "status"}); r.Initialized {
		t.Fatal("initialized after a failed check")
	}

	r = s.do(request{Op: "init-begin"})
	if r.Words[0] == first[0] && r.Words[1] == first[1] && r.Words[2] == first[2] {
		t.Fatal("same phrase offered again after a failed check")
	}
	phrase := r.Words
	ans := []string{phrase[r.Check[0]-1], phrase[r.Check[1]-1]}
	if r := s.do(request{Op: "init-confirm", Answers: ans}); !r.OK {
		t.Fatalf("right words refused: %+v", r)
	}

	if r := s.do(request{Op: "create", Vault: "dev", Providers: []string{"azure-cli", "kube-context"}}); !r.OK {
		t.Fatalf("create: %+v", r)
	}
	if r := s.do(request{Op: "unlock", Vault: "dev", Minutes: 5}); !r.OK || r.Until.IsZero() {
		t.Fatalf("unlock: %+v", r)
	}
	if r := s.do(request{Op: "status"}); len(r.Vaults) != 1 || !r.Vaults[0].Open || r.Vaults[0].Window != 10 {
		t.Fatalf("status after unlock: %+v", r)
	}
	if r := s.do(request{Op: "lock", Vault: "dev"}); !r.OK {
		t.Fatal("lock")
	}

	fs.Deny = true
	if r := s.do(request{Op: "unlock", Vault: "dev"}); r.OK || r.Kind != "denied" {
		t.Fatalf("cancel: %+v", r)
	}
	fs.Deny = false
	fs.Invalidate()
	if r := s.do(request{Op: "unlock", Vault: "dev"}); r.Kind != "invalidated" {
		t.Fatalf("after fingerprint change: %+v", r)
	}
	if r := s.do(request{Op: "recover", Phrase: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"}); r.Kind != "wrong-phrase" {
		t.Fatalf("other phrase: %+v", r)
	}
	full := ""
	for _, w := range phrase {
		full += w + " "
	}
	if r := s.do(request{Op: "recover", Phrase: full}); !r.OK || len(r.Recovered) != 1 {
		t.Fatalf("recover: %+v", r)
	}
	if r := s.do(request{Op: "unlock", Vault: "dev"}); !r.OK {
		t.Fatalf("unlock after recover: %+v", r)
	}
	if r := s.do(request{Op: "destroy", Vault: "dev"}); !r.OK {
		t.Fatal("destroy")
	}
	r = s.do(request{Op: "audit"})
	if !r.OK || len(r.Audit) < 10 {
		t.Fatalf("audit: ok=%v entries=%d err=%s", r.OK, len(r.Audit), r.Error)
	}
}
