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
	if !AcceptBridgeMessage("cv://app", true) {
		t.Fatal("main frame cv://app should be accepted")
	}
	if AcceptBridgeMessage("cv://app", false) {
		t.Fatal("subframe must be refused")
	}
	if AcceptBridgeMessage("https://evil.example", true) {
		t.Fatal("foreign origin must be refused")
	}
}
