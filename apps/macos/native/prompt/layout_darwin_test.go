//go:build darwin && cgo

package prompt

import (
	"strings"
	"testing"

	port "github.com/dlebee/credential-vault/core/ports/prompt"
)

// The confirmation window grows with its reason, so a reason at the limit
// is shown whole. Measured with AppKit's text layout; nothing is drawn.
func TestConfirmWindowFitsTheLongestReason(t *testing.T) {
	shortText, shortBox, shortPanel := confirmLayout("Pair Claude")
	if shortBox < 58 || shortPanel < 230 {
		t.Fatalf("a short reason shrank the window: box %.0f, panel %.0f", shortBox, shortPanel)
	}
	if shortText > shortBox {
		t.Fatalf("short reason: text %.0f taller than its box %.0f", shortText, shortBox)
	}
	words := strings.Fields("Allow vault production-eu-west to reach api.github.com, uploads.github.com, objects.githubusercontent.com, codeload.github.com, ghcr.io, pkg-containers.githubusercontent.com and registry.npmjs.org for Kubernetes 0.3.0 installed from a development folder")
	long := ""
	for len([]rune(long)) < port.MaxFieldLen {
		for _, w := range words {
			if len([]rune(long))+len([]rune(w))+1 > port.MaxFieldLen {
				break
			}
			if long != "" {
				long += " "
			}
			long += w
		}
		if len(long) > port.MaxFieldLen-5 {
			break
		}
	}
	if err := (port.ConfirmRequest{Reason: long, Method: "security key"}).Validate(); err != nil {
		t.Fatalf("the long reason is not a valid request: %v", err)
	}
	text, box, panel := confirmLayout(long)
	t.Logf("%d characters: text %.0f pt, box %.0f pt, panel %.0f pt (old fixed box 58 pt)", len([]rune(long)), text, box, panel)
	if text <= 58 {
		t.Fatalf("the long reason measures %.0f pt; the test reason is too short to prove anything", text)
	}
	if text > box {
		t.Fatalf("the long reason (%.0f pt) does not fit its box (%.0f pt): it would be cut off", text, box)
	}
	if panel-shortPanel != box-shortBox {
		t.Fatalf("the window grew %.0f pt for a box %.0f pt taller", panel-shortPanel, box-shortBox)
	}
}
