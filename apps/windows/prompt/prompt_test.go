//go:build windows

package prompt

import (
	"context"
	"errors"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	port "github.com/dlebee/credential-vault/core/ports/prompt"
)

const words = "legal winner thank year wave sausage worth useful legal winner thank yellow"

// person drives the next windows from another thread, off the screen.
func person(t *testing.T, act func(d *dialog)) {
	t.Helper()
	probe = func(d *dialog) {
		time.Sleep(30 * time.Millisecond)
		snapshot(t, d)
		act(d)
	}
	t.Cleanup(func() { probe = nil })
}

func click(d *dialog, text string) {
	for _, c := range append(append([]*control{}, d.items...), d.buttons...) {
		if (c.kind == kButton || c.kind == kCheck) && strings.HasPrefix(c.text, text) {
			_, _, _ = pSendMessage.Call(c.hwnd, bmClick, 0, 0)
			return
		}
	}
	panic("no button " + text)
}

func typeIn(d *dialog, n int, s string) {
	for _, c := range d.items {
		if c.kind == kField || c.kind == kArea {
			if n--; n < 0 {
				_, _, _ = pSendMessage.Call(c.hwnd, 0x000C, 0, ptr(w16(s)))
				return
			}
		}
	}
}

func escape(d *dialog) { _, _, _ = pPostMessage.Call(d.hwnd, 0x0100, 0x1B, 0) }
func enter(d *dialog)  { _, _, _ = pPostMessage.Call(d.hwnd, 0x0100, 0x0D, 0) }

func ask(t *testing.T) (context.Context, *Windows) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return ctx, &Windows{Dark: func() bool { return strings.Contains(t.Name(), "Dark") }}
}

func TestSecret(t *testing.T) {
	ctx, w := ask(t)
	req := port.Request{Vault: "prod", Plugin: "Linode", Reason: "To list your servers. It goes straight into the vault.", Label: "API token"}
	person(t, func(d *dialog) {
		click(d, "Save") // empty: nothing happens
		typeIn(d, 0, "tökén 🔑")
		click(d, "Save")
	})
	got, err := w.AskSecret(ctx, req)
	if err != nil || string(got) != "tökén 🔑" {
		t.Fatalf("%q %v", got, err)
	}
	person(t, func(d *dialog) { typeIn(d, 0, "by enter"); enter(d) })
	if got, err := w.AskSecret(ctx, req); err != nil || string(got) != "by enter" {
		t.Fatalf("%q %v", got, err)
	}
	for _, away := range []func(*dialog){escape, func(d *dialog) { click(d, "Cancel") },
		func(d *dialog) { _, _, _ = pPostMessage.Call(d.hwnd, wmClose, 0, 0) }} {
		person(t, func(d *dialog) { typeIn(d, 0, "x"); away(d) })
		if got, err := w.AskSecret(ctx, req); got != nil || !errors.Is(err, port.ErrCancelled) {
			t.Fatal(got, err)
		}
	}
	short, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	person(t, func(*dialog) {})
	if _, err := w.AskSecret(short, req); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
}

func TestDarkApproval(t *testing.T) {
	ctx, w := ask(t)
	r := port.ConfirmRequest{Vault: "prod", Reason: "Unlock prod for Claude Code: run kubectl get pods in the payments namespace.", Method: "security key"}
	person(t, func(d *dialog) { enter(d) }) // the keyboard starts on Cancel
	if err := w.ConfirmApproval(ctx, r); !errors.Is(err, port.ErrCancelled) {
		t.Fatal(err)
	}
	person(t, func(d *dialog) { click(d, "Continue") })
	if err := w.ConfirmApproval(ctx, r); err != nil {
		t.Fatal(err)
	}
	if err := w.ReviewHosts(ctx, port.HostReview{Vault: "prod", Plugin: "Kubernetes", Fingerprint: "a1b2-c3d4", Reason: "To call the cluster.",
		Hosts: []string{"api.example.com", "uploads.example.com", "registry.example.com", "a.example.com"}}); err != nil {
		t.Fatal(err)
	}
	person(t, func(d *dialog) { typeIn(d, 0, "1234"); click(d, "Continue") })
	if pin, err := w.AskPIN(ctx, port.PINRequest{Reason: "Use your security key", Retries: 1}); err != nil || string(pin) != "1234" {
		t.Fatal(err)
	}
}

func TestRecovery(t *testing.T) {
	ctx, w := ask(t)
	person(t, func(d *dialog) {
		click(d, "I've written") // not seen yet: Continue stays off
		click(d, "Continue")
		click(d, "Show")
		snapshot(t, d)
		click(d, "Continue")
	})
	if err := w.ShowRecoveryCode(ctx, []byte(words)); err != nil {
		t.Fatal(err)
	}
	for typed, want := range map[string]error{"thank": nil, "year": port.ErrMismatch} {
		person(t, func(d *dialog) { typeIn(d, 0, " Thank "); typeIn(d, 1, typed); click(d, "Confirm") })
		if err := w.check(ctx, []byte(words), 3, 11); !errors.Is(err, want) || want == nil && err != nil {
			t.Fatal(typed, err)
		}
	}
	person(t, func(d *dialog) {
		typeIn(d, 0, "legal winner")
		click(d, "Recover")
		snapshot(t, d)
		typeIn(d, 0, "1. "+words)
		click(d, "Recover")
	})
	if got, err := w.AskRecoveryCode(ctx); err != nil || !strings.HasSuffix(string(got), "yellow") {
		t.Fatalf("%q %v", got, err)
	}
	person(t, func(d *dialog) { click(d, "Continue") })
	if err := w.ShowPairingCode(ctx, "Cursor", []byte("cvp_0000000000000000000000000000000000000000")); err != nil {
		t.Fatal(err)
	}
}

// snapshot saves the window as a picture when CV_PROMPT_PICTURES names a
// folder.
func snapshot(t *testing.T, d *dialog) {
	dir := os.Getenv("CV_PROMPT_PICTURES")
	if dir == "" {
		return
	}
	var r rect
	_, _, _ = user32.NewProc("GetWindowRect").Call(d.hwnd, uintptr(unsafe.Pointer(&r)))
	w, h := int(r.R-r.L), int(r.B-r.T)
	dc, _, _ := pGetDC.Call(0)
	mem, _, _ := gdi32.NewProc("CreateCompatibleDC").Call(dc)
	bmp, _, _ := gdi32.NewProc("CreateCompatibleBitmap").Call(dc, uintptr(w), uintptr(h))
	_, _, _ = pSelectObject.Call(mem, bmp)
	_, _, _ = user32.NewProc("PrintWindow").Call(d.hwnd, mem, 2)
	head := struct {
		Size          uint32
		W, H          int32
		Planes, Bits  uint16
		Comp, Image   uint32
		XP, YP        int32
		Used, Matters uint32
	}{Size: 40, W: int32(w), H: -int32(h), Planes: 1, Bits: 32}
	px := make([]byte, w*h*4)
	_, _, _ = gdi32.NewProc("GetDIBits").Call(mem, bmp, 0, uintptr(h), uintptr(unsafe.Pointer(&px[0])), uintptr(unsafe.Pointer(&head)), 0)
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for i := 0; i < w*h; i++ {
		img.Set(i%w, i/w, color.RGBA{px[i*4+2], px[i*4+1], px[i*4], 255})
	}
	f, err := os.CreateTemp(dir, strings.Fields(d.title)[0]+"-*.png")
	if err == nil {
		_ = png.Encode(f, img)
		_ = f.Close()
		t.Log(filepath.Base(f.Name()))
	}
}
