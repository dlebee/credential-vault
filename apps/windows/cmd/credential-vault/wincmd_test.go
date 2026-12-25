package main

import "testing"

func TestParseWindowCommand(t *testing.T) {
	main := []string{"openMain", "theme:light", "theme:dark", "theme:system:light", "theme:system:dark"}
	buddy := []string{"openMain", "hideBuddy", "moveBuddy:-3:4.5", "moveBuddy:2000:-2000", "buddySize:68:120", "buddySize:36:120", "buddyBubble:214:200:36", "buddyBubble:300:200:80"}
	for _, m := range main {
		if c, ok := ParseWindowCommand(false, m); !ok || c.Name != m {
			t.Fatalf("main window should send %q", m)
		}
		if _, ok := ParseWindowCommand(true, m); ok && m != "openMain" {
			t.Fatalf("the buddy must not send %q", m)
		}
	}
	for _, m := range buddy {
		if _, ok := ParseWindowCommand(true, m); !ok {
			t.Fatalf("the buddy should send %q", m)
		}
		if _, ok := ParseWindowCommand(false, m); ok && m != "openMain" {
			t.Fatalf("the main window must not send %q", m)
		}
	}
	for _, m := range []string{
		"", ":", "openMain:1", "theme:purple", "theme:", "quit", "wails:drag",
		`{"id":"1","cmd":"vault.list"}`,
		"hideBuddy:1", "moveBuddy", "moveBuddy:1", "moveBuddy:1:2:3", "moveBuddy:2001:0", "moveBuddy:NaN:0", "moveBuddy:Inf:0", "moveBuddy:a:b",
		"buddySize:29:100", "buddySize:601:100", "buddySize:100:39", "buddySize:100:1201",
		"buddyBubble:300:200", "buddyBubble:300:200:29", "buddyBubble:300:200:301", "buddyBubble:700:200:80",
	} {
		for _, b := range []bool{false, true} {
			if c, ok := ParseWindowCommand(b, m); ok {
				t.Fatalf("%q must be refused (buddy %v), got %+v", m, b, c)
			}
		}
	}
	c, _ := ParseWindowCommand(true, "buddyBubble:300:200:80")
	if len(c.Args) != 3 || c.Args[0] != 300 || c.Args[1] != 200 || c.Args[2] != 80 {
		t.Fatalf("args %v", c.Args)
	}
}
