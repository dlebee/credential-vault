package engine

import (
	"context"
	"strings"
	"testing"
	"time"
)

// A call's time limit counts only the time spent in plugin.wasm: it stands
// still while the plugin waits on the app, and ends the call when used up.
func TestCallBudgetStandsStillWhileWaitingOnTheApp(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := newCallBudget(150*time.Millisecond, cancel)
	wait := waitOnApp(context.WithValue(ctx, budgetKey{}, b))
	time.Sleep(400 * time.Millisecond)
	if ctx.Err() != nil {
		t.Fatal("the call ended while it waited on the app")
	}
	wait()
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the call did not end when its time was used up")
	}
	if !b.end() {
		t.Fatal("the budget does not report that the time ran out")
	}

	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	b2 := newCallBudget(time.Hour, cancel2)
	if b2.end() || ctx2.Err() != nil {
		t.Fatal("a call that returned in time was ended")
	}
	waitOnApp(context.Background())() // no budget: nothing to stop
}

func TestAuditGate(t *testing.T) {
	var g auditGate
	now := time.Unix(1_800_000_000, 0)
	written, reported := 0, 0
	for i := 0; i < 500; i++ {
		ok, dropped := g.take(now)
		if ok {
			written++
		}
		reported += dropped
	}
	if written != auditBurst {
		t.Fatalf("%d entries written at once, want %d", written, auditBurst)
	}
	if reported != 1 {
		t.Fatalf("%d drops reported in the first minute, want the first one", reported)
	}
	// A minute later the rest are reported once, and entries flow again.
	now = now.Add(auditReport)
	ok, dropped := g.take(now)
	if !ok || dropped != 500-auditBurst-1 {
		t.Fatalf("after a minute: ok %v, %d drops reported", ok, dropped)
	}
	if ok, dropped := g.take(now.Add(time.Hour)); !ok || dropped != 0 {
		t.Fatalf("an hour later: ok %v, %d drops reported", ok, dropped)
	}
}

func TestEventNameAndFields(t *testing.T) {
	for in, want := range map[string]string{
		"pinged":                 "pinged",
		"signed in":              "signed-in",
		"Removed Clusters":       "removed-clusters",
		"install":                "install",
		"a\nb.c/d":               "a-b-c-d",
		"":                       "note",
		"!!!":                    "note",
		"dropped":                "note",
		strings.Repeat("x", 500): strings.Repeat("x", eventNameMax),
	} {
		if got := eventName(in); got != want {
			t.Errorf("eventName(%q) = %q, want %q", in, got, want)
		}
	}
	if got := eventFields("pinged", map[string]string{"a": "1"}); len(got) != 1 || got["a"] != "1" {
		t.Fatalf("fields %v", got)
	}
	if got := eventFields("signed in", nil); got["event"] != "signed in" {
		t.Fatalf("the plugin's own words were not kept: %v", got)
	}
	big := map[string]string{}
	for _, k := range []string{"a", "b", "c", "d"} {
		big[k] = strings.Repeat("v", 1500)
	}
	got := eventFields("pinged", big)
	size := 0
	for k, v := range got {
		size += len(k) + len(v)
	}
	if size > eventFieldsMax+len("cut")+len("true") || got["cut"] != "true" || got["a"] == "" || got["d"] != "" {
		t.Fatalf("%d bytes of fields kept: cut=%q", size, got["cut"])
	}
}

func TestPluginLabel(t *testing.T) {
	for _, tt := range []struct{ name, id, want string }{
		{"Hello", "hello", "Hello"},
		{"Kubernetes", "kubernetes", "Kubernetes"},
		{"Kubernetes", "k8s-helper", "“Kubernetes” (k8s-helper)"},
		{"Azure CLI", "azure-cli", "“Azure CLI” (azure-cli)"},
		{"", "hello", "hello"},
		{"  ", "hello", "hello"},
		// The name is the plugin's own words: quotation marks, direction
		// marks and line breaks cannot dress it up, and a long one cannot
		// push the id out of view.
		{"Git” (git) from vault “prod", "evil", "“Git' (git) from vault 'prod” (evil)"},
		{"Git\u202e\u200b\nHub", "evil", "“Git Hub” (evil)"},
		{strings.Repeat("A", 1000), "evil", "“" + strings.Repeat("A", 59) + "…” (evil)"},
	} {
		if got := pluginLabel(tt.name, tt.id); got != tt.want {
			t.Errorf("pluginLabel(%q, %q) = %q, want %q", tt.name, tt.id, got, tt.want)
		}
	}
}
