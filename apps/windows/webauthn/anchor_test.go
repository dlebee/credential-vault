//go:build windows

package webauthn

import (
	"context"
	"os"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/dlebee/credential-vault/apps/windows/keys"
)

// TestPromptLeavesTheAppAlone shows Windows' real prompt for a moment and
// calls it off, so it only runs when asked: CV_REAL_PROMPT=1.
func TestPromptLeavesTheAppAlone(t *testing.T) {
	if os.Getenv("CV_REAL_PROMPT") == "" {
		t.Skip("set CV_REAL_PROMPT=1; a Windows Hello prompt flashes up")
	}
	app, closeApp := anchor(0) // stands in for the app's window, minimized
	defer closeApp()
	_, _, _ = user32.NewProc("ShowWindow").Call(app, 6)
	ctx, cancel := context.WithTimeout(context.Background(), 3500*time.Millisecond)
	defer cancel()
	seen, raised := false, false
	var at struct{ L, T, R, B int32 }
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		for ctx.Err() == nil {
			time.Sleep(20 * time.Millisecond)
			h, _, _ := user32.NewProc("FindWindowW").Call(uintptr(unsafe.Pointer(wide("Credential Dialog Xaml Host"))), 0)
			if v, _, _ := user32.NewProc("IsWindowVisible").Call(h); h != 0 && v != 0 {
				seen = true
				_, _, _ = user32.NewProc("GetWindowRect").Call(h, uintptr(unsafe.Pointer(&at)))
			}
			if min, _, _ := user32.NewProc("IsIconic").Call(app); min == 0 || uintptr(windows.GetForegroundWindow()) == app {
				raised = true
			}
		}
	}()
	d := &Desk{Owner: func() windows.HWND { return windows.HWND(app) }}
	ended := make(chan error, 1)
	go func() {
		_, err := d.Make(ctx, keys.MakeRequest{Kind: keys.Hello, RP: "test.credential-vault.invalid", User: "test, cancels itself", ClientData: []byte("{}")})
		ended <- err
	}()
	<-watched
	t.Logf("prompt seen %v at %+v, app raised %v", seen, at, raised)
	select {
	case err := <-ended:
		t.Log("ended with", err)
		if err == nil {
			t.Error("a key was made")
		}
	case <-time.After(2 * time.Second):
		t.Log("Windows keeps the call; the prompt goes away with this program")
	}
	if !seen || raised {
		t.Fail()
	}
}
