package main

import (
	"testing"
)

func TestWebTransportSendEscapes(t *testing.T) {
	var got string
	tr := NewWebTransport(func(js string) error {
		got = js
		return nil
	})
	msg := []byte(`{"event":"vault.changed","data":{"vault":"prod"}}`)
	if err := tr.Send(msg); err != nil {
		t.Fatal(err)
	}
	if got != CVReceiveJS(msg) {
		t.Fatalf("js %q", got)
	}
}

func TestWebTransportReceive(t *testing.T) {
	tr := NewWebTransport(nil)
	var got []byte
	tr.SetReceive(func(msg []byte) { got = append([]byte(nil), msg...) })
	tr.Receive([]byte(`{"id":"1","cmd":"vault.list"}`))
	if string(got) != `{"id":"1","cmd":"vault.list"}` {
		t.Fatalf("got %q", got)
	}
	tr.SetReceive(nil)
	tr.Receive([]byte(`{"id":"2"}`))
	if string(got) != `{"id":"1","cmd":"vault.list"}` {
		t.Fatal("receive after detach")
	}
}

func TestAcceptBridgeMessage(t *testing.T) {
	for _, u := range []string{"wails://localhost/", "wails://localhost/#/buddy", "wails://localhost/index.html#/DSettings"} {
		if !AcceptBridgeMessage(u, true) {
			t.Fatalf("main frame %q should be accepted", u)
		}
		if AcceptBridgeMessage(u, false) {
			t.Fatalf("subframe %q must be refused", u)
		}
	}
	for _, u := range []string{
		"",
		"about:blank",
		"https://evil.example/",
		"https://localhost/",
		"http://wails.localhost/",
		"wails://evil/",
		"wails://localhost.evil/",
		"wails://localhost:80/",
		"wails://user@localhost/",
		"cv://app/",
		"://",
	} {
		if AcceptBridgeMessage(u, true) {
			t.Fatalf("%q must be refused", u)
		}
	}
}
