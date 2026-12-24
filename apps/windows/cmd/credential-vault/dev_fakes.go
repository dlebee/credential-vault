//go:build windows && fakes

package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/dlebee/credential-vault/apps/windows/fakeperson"
	"github.com/dlebee/credential-vault/apps/windows/install"
	"github.com/dlebee/credential-vault/apps/windows/keys/ctap"
)

// devConfig runs the window against a test's service, with the simulator's
// keys and nobody at the PC. Only a build with the fakes tag reads it.
type devConfig struct {
	Pipe    string            `json:"pipe"`
	Dir     string            `json:"dir"` // holds ui/
	Profile string            `json:"profile"`
	Sim     string            `json:"sim"`
	Hello   string            `json:"hello"` // the simulator's key that plays Windows Hello
	Port    int               `json:"port"`  // for the test to look at the pages
	Secret  string            `json:"secret"`
	PINs    map[string]string `json:"pins"`
}

func configure(u *ui) (setup, error) {
	raw, err := os.ReadFile(os.Getenv("CV_DEV_WINDOW"))
	if err != nil {
		return real(u)
	}
	var c devConfig
	if err := json.Unmarshal(raw, &c); err != nil {
		return setup{}, err
	}
	return setup{layout: install.Layout{Service: fmt.Sprintf("cv-dev-%d", os.Getpid()), Pipe: c.Pipe, Program: c.Dir, Data: c.Dir},
		version: "dev", dir: c.Dir, keys: &ctap.Desk{Dir: c.Sim, Hello: c.Hello, HelloPIN: "1234"}, profile: c.Profile,
		prompts: &fakeperson.Person{Secret: c.Secret, PINs: c.PINs},
		browser: []string{fmt.Sprintf("--remote-debugging-port=%d", c.Port), "--remote-allow-origins=*"}}, nil
}
