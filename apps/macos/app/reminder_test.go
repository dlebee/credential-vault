package main

import "testing"

func TestIsReminderMessage(t *testing.T) {
	if !IsReminderMessage([]byte(`{"event":"vault.reminder","data":{"vault":"prod"}}`)) {
		t.Fatal("reminder")
	}
	if IsReminderMessage([]byte(`{"event":"vault.changed","data":{"vault":"prod"}}`)) {
		t.Fatal("changed is not a reminder")
	}
	if IsReminderMessage([]byte(`{"id":"1","ok":true}`)) {
		t.Fatal("reply is not a reminder")
	}
	if IsReminderMessage([]byte(`not json`)) {
		t.Fatal("garbage is not a reminder")
	}
}

func TestTransportReminderHook(t *testing.T) {
	var n int
	SetReminderHandler(func() { n++ })
	t.Cleanup(func() { SetReminderHandler(nil) })

	tr := NewWebTransport(func(string) error { return nil })
	if err := tr.Send([]byte(`{"event":"vault.changed"}`)); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("changed fired reminder %d", n)
	}
	if err := tr.Send([]byte(`{"event":"vault.reminder","data":{"vault":"prod"}}`)); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("reminder count %d", n)
	}
}
