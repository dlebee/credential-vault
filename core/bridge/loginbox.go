package bridge

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/dlebee/credential-vault/core/boximage"
	"github.com/dlebee/credential-vault/core/ports/loginbox"
	"github.com/dlebee/credential-vault/core/ports/releases"
)

// Login box commands. The throwaway login box is an option next to a
// device code: it opens the sign-in page in a short-lived VM with only a
// browser, the code pinned on top. One box is open at a time.
//
// The box closes by itself when the plugin's view no longer shows the
// code (the sign-in finished or was called off) and when the vault
// locks. Its open and close are pushed as loginbox.changed events.

type loginBoxArgs struct {
	Vault  string `json:"vault"`
	Plugin string `json:"plugin"`
	URL    string `json:"url"`
	Code   string `json:"code"`
	Title  string `json:"title"`
}

// boxState is what the open box is for. gen tells a late closed callback
// from an old box apart from the current one.
type boxState struct {
	gen    uint64
	vault  string
	plugin string
	code   string
}

type loginBoxView struct {
	Available bool   `json:"available"`
	Open      bool   `json:"open"`
	Vault     string `json:"vault,omitempty"`
	Plugin    string `json:"plugin,omitempty"`
	// CanGet is true when the image can be downloaded (a release build;
	// a dev build uses a locally built image).
	CanGet bool `json:"canGet"`
	// Getting is true while the image downloads; Done and Total are bytes.
	Getting bool  `json:"getting,omitempty"`
	Done    int64 `json:"done,omitempty"`
	Total   int64 `json:"total,omitempty"`
	// GetError is why the last download failed ("" when it did not).
	GetError string `json:"getError,omitempty"`
}

// BoxImage gets the login box's image on first use (core/boximage).
type BoxImage interface {
	Installed() bool
	Fetch(ctx context.Context, progress func(boximage.Progress)) error
}

// boxGet is the image download's state, guarded by Bridge.mu.
type boxGet struct {
	running     bool
	end         chan struct{} // closed when the download ends
	done, total int64
	err         string
	pushed      time.Time
}

func (b *Bridge) loginBoxView() loginBoxView {
	v := loginBoxView{Available: b.box != nil && b.box.Available(), CanGet: b.boxImage != nil}
	b.mu.Lock()
	v.Getting, v.Done, v.Total, v.GetError = b.boxGet.running, b.boxGet.done, b.boxGet.total, b.boxGet.err
	if b.boxOpen != nil {
		v.Open = true
		v.Vault = b.boxOpen.vault
		v.Plugin = b.boxOpen.plugin
	}
	b.mu.Unlock()
	return v
}

func (b *Bridge) loginBoxState(args json.RawMessage) (any, error) {
	if err := emptyArgs(args); err != nil {
		return nil, err
	}
	return b.loginBoxView(), nil
}

func (b *Bridge) loginBoxOpen(args json.RawMessage) (any, error) {
	var a loginBoxArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if err := checkVault(a.Vault); err != nil {
		return nil, err
	}
	if err := checkPlugin(a.Plugin); err != nil {
		return nil, err
	}
	if b.box == nil {
		return nil, loginbox.ErrUnavailable
	}
	req := loginbox.Request{URL: a.URL, Code: a.Code, Title: a.Title}
	if err := req.Validate(); err != nil {
		return nil, errf("%s", strings.TrimPrefix(err.Error(), "loginbox: "))
	}
	b.mu.Lock()
	b.boxGen++
	st := &boxState{gen: b.boxGen, vault: a.Vault, plugin: a.Plugin, code: a.Code}
	b.boxOpen = st
	b.mu.Unlock()
	err := b.box.Open(req, func() { b.loginBoxClosed(st.gen) })
	if err != nil {
		b.mu.Lock()
		if b.boxOpen == st {
			b.boxOpen = nil
		}
		b.mu.Unlock()
		if errors.Is(err, loginbox.ErrUnavailable) {
			return nil, err
		}
		return nil, errf("the throwaway browser did not open: %v", err)
	}
	b.pushLoginBox()
	return b.loginBoxView(), nil
}

// loginBoxGet starts downloading the box's image, if it is not installed
// and no download runs. It returns at once; progress and the end arrive as
// loginbox.changed events. A failed download can be started again.
func (b *Bridge) loginBoxGet(args json.RawMessage) (any, error) {
	if err := emptyArgs(args); err != nil {
		return nil, err
	}
	if b.boxImage == nil {
		return nil, errf("this build uses a locally built throwaway browser")
	}
	if b.box != nil && b.box.Available() {
		return b.loginBoxView(), nil
	}
	b.mu.Lock()
	if b.boxGet.running {
		b.mu.Unlock()
		return b.loginBoxView(), nil
	}
	b.startBoxGet()
	b.mu.Unlock()
	b.pushLoginBox()
	return b.loginBoxView(), nil
}

// startBoxGet runs one download. The caller holds b.mu and none runs.
func (b *Bridge) startBoxGet() {
	b.boxGet = boxGet{running: true, end: make(chan struct{})}
	go b.runBoxGet(b.boxGet.end)
}

// GetLoginBox installs the box's image and returns when it is there, or why
// it is not. It joins a download that already runs. The engine calls it for
// a plugin's token (engine.SetLoginBoxGetter); the UI shows the progress.
func (b *Bridge) GetLoginBox(ctx context.Context) error {
	if b.box == nil || b.boxImage == nil {
		return loginbox.ErrUnavailable
	}
	if b.box.Available() {
		return nil
	}
	b.mu.Lock()
	if !b.boxGet.running {
		b.startBoxGet()
	}
	end := b.boxGet.end
	b.mu.Unlock()
	b.pushLoginBox()
	select {
	case <-end:
	case <-ctx.Done():
		return ctx.Err()
	}
	if !b.box.Available() {
		return loginbox.ErrUnavailable
	}
	return nil
}

// boxGetTimeout bounds one download.
const boxGetTimeout = 2 * time.Hour

func (b *Bridge) runBoxGet(end chan struct{}) {
	defer close(end)
	ctx, cancel := context.WithTimeout(context.Background(), boxGetTimeout)
	defer cancel()
	err := b.boxImage.Fetch(ctx, func(p boximage.Progress) {
		b.mu.Lock()
		b.boxGet.done, b.boxGet.total = p.Done, p.Total
		push := time.Since(b.boxGet.pushed) >= 250*time.Millisecond || p.Done == p.Total
		if push {
			b.boxGet.pushed = time.Now()
		}
		b.mu.Unlock()
		if push {
			b.pushLoginBox()
		}
	})
	b.mu.Lock()
	b.boxGet.running = false
	if err != nil {
		b.boxGet.err = boxGetError(err)
	}
	b.mu.Unlock()
	b.pushLoginBox()
}

// boxGetError says plainly why the download failed.
func boxGetError(err error) string {
	var limit *releases.RateLimitError
	switch {
	case errors.As(err, &limit):
		return limit.Error()
	case errors.Is(err, boximage.ErrChecksum), errors.Is(err, boximage.ErrAssets), errors.Is(err, boximage.ErrMutable), errors.Is(err, releases.ErrRepoID):
		return "The download did not pass its checks, so nothing was installed."
	case errors.Is(err, releases.ErrNotFound):
		return "This version of the throwaway browser is not published yet."
	default:
		return "The download stopped before it finished. Check your connection and try again."
	}
}

func (b *Bridge) loginBoxClose(args json.RawMessage) (any, error) {
	if err := emptyArgs(args); err != nil {
		return nil, err
	}
	if b.box != nil {
		b.box.Close()
	}
	return map[string]any{}, nil
}

// loginBoxClosed runs when box gen closed, for any reason.
func (b *Bridge) loginBoxClosed(gen uint64) {
	b.mu.Lock()
	if b.boxOpen == nil || b.boxOpen.gen != gen {
		b.mu.Unlock()
		return
	}
	b.boxOpen = nil
	b.mu.Unlock()
	b.pushLoginBox()
}

func (b *Bridge) pushLoginBox() {
	b.send(Event{Event: "loginbox.changed", Data: b.loginBoxView()})
}

// boxFor returns the open box's state when it is for vault (and plugin,
// when plugin is not empty).
func (b *Bridge) boxFor(vault, plugin string) *boxState {
	b.mu.Lock()
	defer b.mu.Unlock()
	st := b.boxOpen
	if st == nil || st.vault != vault || (plugin != "" && st.plugin != plugin) {
		return nil
	}
	cp := *st
	return &cp
}

// checkLoginBox closes the box when the plugin's view no longer shows its
// code: the sign-in finished or was called off.
func (b *Bridge) checkLoginBox(st *boxState) {
	if st.code == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw, err := b.core.PluginView(ctx, st.vault, st.plugin)
	if err != nil {
		return
	}
	if !viewShowsCode(raw, st.code) {
		b.closeBoxIf(st.gen)
	}
}

// viewShowsCode reports whether a deviceCode component in view carries code.
func viewShowsCode(view json.RawMessage, code string) bool {
	var tree any
	if json.Unmarshal(view, &tree) != nil {
		return true // unreadable: leave the box open
	}
	found := false
	var walk func(any)
	walk = func(n any) {
		if found {
			return
		}
		switch v := n.(type) {
		case map[string]any:
			if dc, ok := v["deviceCode"].(map[string]any); ok {
				if c, _ := dc["code"].(string); c == code {
					found = true
					return
				}
			}
			for _, c := range v {
				walk(c)
			}
		case []any:
			for _, c := range v {
				walk(c)
			}
		}
	}
	walk(tree)
	return found
}

func (b *Bridge) closeBoxIf(gen uint64) {
	b.mu.Lock()
	same := b.boxOpen != nil && b.boxOpen.gen == gen
	b.mu.Unlock()
	if same && b.box != nil {
		b.box.Close()
	}
}
