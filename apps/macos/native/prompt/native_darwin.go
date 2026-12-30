//go:build darwin && cgo

package prompt

/*
#cgo LDFLAGS: -L${SRCDIR} -lcvprompt -L/usr/lib/swift -Wl,-rpath,/usr/lib/swift -framework Foundation -framework AppKit -framework Carbon
#include <stdint.h>
#include <stdlib.h>
int cv_prompt_ask_secret(const char *vault, const char *plugin, const char *reason, const char *label, const char *choose, int64_t token, uint8_t **out, long *outLen, char **err);
int cv_prompt_show_recovery(const char *code, int64_t token, char **err);
int cv_prompt_ask_recovery(int64_t token, uint8_t **out, long *outLen, char **err);
int cv_prompt_check_recovery(int32_t groupA, int32_t groupB, const char *skipLabel, int64_t token, uint8_t **outA, long *outALen, uint8_t **outB, long *outBLen, char **err);
int cv_prompt_show_pairing(const char *name, const char *code, int64_t token, char **err);
int cv_prompt_review_hosts(const char *vault, const char *plugin, const char *hosts, const char *reason, const char *fingerprint, int64_t token, char **err);
int cv_prompt_pick(const char *title, const char *sub, const char *groups, const char *allGroups, const char *rows, const char *empty, int64_t token, int32_t *out, char **err);
int cv_prompt_search_finds(const char *query, const char *text);
int cv_prompt_pick_keys(const char *groups, const char *rows, int32_t group, const char *query, const char *keys);
int cv_prompt_ask_pin(const char *reason, int32_t retries, int64_t token, uint8_t **out, long *outLen, char **err);
int cv_prompt_confirm_approval(const char *vault, const char *reason, const char *method, int64_t token, char **err);
void cv_prompt_confirm_layout(const char *reason, double *textHeight, double *reasonHeight, double *panelHeight);
int cv_prompt_snapshot(const char *kind, int32_t theme, const char *iconPath, const char *outPath, double *width, double *height);
void cv_prompt_cancel(int64_t token);
void cv_prompt_main_init(void);
void cv_prompt_main_run(void);
void cv_prompt_main_stop(void);
*/
import "C"

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"
	"unsafe"

	port "github.com/dlebee/credential-vault/core/ports/prompt"
)

type nativeUI struct{}

var nextToken atomic.Int64

func (nativeUI) askSecret(ctx context.Context, req port.Request) ([]byte, error) {
	cvault := C.CString(req.Vault)
	cplugin := C.CString(req.Plugin)
	creason := C.CString(req.Reason)
	clabel := C.CString(req.Label)
	cchoose := C.CString(req.Choose)
	defer C.free(unsafe.Pointer(cvault))
	defer C.free(unsafe.Pointer(cplugin))
	defer C.free(unsafe.Pointer(creason))
	defer C.free(unsafe.Pointer(clabel))
	defer C.free(unsafe.Pointer(cchoose))

	token := nextToken.Add(1)
	stop := withdrawOnDone(ctx, token)
	var out *C.uint8_t
	var outLen C.long
	var cerr *C.char
	rc := C.cv_prompt_ask_secret(cvault, cplugin, creason, clabel, cchoose, C.int64_t(token), &out, &outLen, &cerr)
	stop()
	detail := takeErr(cerr)
	if int32(rc) == codeChoose && ctx.Err() == nil {
		return nil, port.ErrChoose
	}
	return finishBytes(ctx, rc, out, outLen, detail)
}

func (nativeUI) pick(ctx context.Context, req port.PickRequest) (int, error) {
	groups, rows := pickText(req)
	var cs [6]*C.char
	for i, s := range []string{req.Title, req.Sub, groups, req.AllGroups, rows, req.Empty} {
		cs[i] = C.CString(s)
		defer C.free(unsafe.Pointer(cs[i]))
	}
	token := nextToken.Add(1)
	stop := withdrawOnDone(ctx, token)
	var out C.int32_t
	var cerr *C.char
	rc := C.cv_prompt_pick(cs[0], cs[1], cs[2], cs[3], cs[4], cs[5], C.int64_t(token), &out, &cerr)
	stop()
	detail := takeErr(cerr)
	return int(out), finishStatus(ctx, rc, detail)
}

// pickText joins the groups and the rows for the Swift side: one line each.
// Validate refused control characters, so no name holds a separator.
func pickText(req port.PickRequest) (groups, rows string) {
	var b strings.Builder
	for i, r := range req.Rows {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(strconv.Itoa(r.Group) + "\x1f" + r.Name + "\x1f" + r.Detail)
	}
	return strings.Join(req.Groups, "\n"), b.String()
}

// searchFinds reports whether the picker's search finds text. Tests use it.
func searchFinds(query, text string) bool {
	cq, ct := C.CString(query), C.CString(text)
	defer C.free(unsafe.Pointer(cq))
	defer C.free(unsafe.Pointer(ct))
	return C.cv_prompt_search_finds(cq, ct) == 1
}

// pickKeys types query and then keys in a picker that is not shown, and
// returns the chosen row (cv_prompt_pick_keys). Tests use it.
func pickKeys(req port.PickRequest, group int, query, keys string) int {
	groups, rows := pickText(req)
	var cs [4]*C.char
	for i, s := range []string{groups, rows, query, keys} {
		cs[i] = C.CString(s)
		defer C.free(unsafe.Pointer(cs[i]))
	}
	return int(C.cv_prompt_pick_keys(cs[0], cs[1], C.int32_t(group), cs[2], cs[3]))
}

func (nativeUI) askPIN(ctx context.Context, req port.PINRequest) ([]byte, error) {
	creason := C.CString(req.Reason)
	defer C.free(unsafe.Pointer(creason))
	token := nextToken.Add(1)
	stop := withdrawOnDone(ctx, token)
	var out *C.uint8_t
	var outLen C.long
	var cerr *C.char
	rc := C.cv_prompt_ask_pin(creason, C.int32_t(req.Retries), C.int64_t(token), &out, &outLen, &cerr)
	stop()
	detail := takeErr(cerr)
	return finishBytes(ctx, rc, out, outLen, detail)
}

func (nativeUI) confirmApproval(ctx context.Context, req port.ConfirmRequest) error {
	cvault := C.CString(req.Vault)
	creason := C.CString(req.Reason)
	cmethod := C.CString(req.Method)
	defer C.free(unsafe.Pointer(cvault))
	defer C.free(unsafe.Pointer(creason))
	defer C.free(unsafe.Pointer(cmethod))
	token := nextToken.Add(1)
	stop := withdrawOnDone(ctx, token)
	var cerr *C.char
	rc := C.cv_prompt_confirm_approval(cvault, creason, cmethod, C.int64_t(token), &cerr)
	stop()
	detail := takeErr(cerr)
	return finishStatus(ctx, rc, detail)
}

func (nativeUI) showRecovery(ctx context.Context, code []byte) error {
	ccode := C.CString(string(code))
	defer C.free(unsafe.Pointer(ccode))
	token := nextToken.Add(1)
	stop := withdrawOnDone(ctx, token)
	var cerr *C.char
	rc := C.cv_prompt_show_recovery(ccode, C.int64_t(token), &cerr)
	stop()
	detail := takeErr(cerr)
	return finishStatus(ctx, rc, detail)
}

func (nativeUI) askRecovery(ctx context.Context) ([]byte, error) {
	token := nextToken.Add(1)
	stop := withdrawOnDone(ctx, token)
	var out *C.uint8_t
	var outLen C.long
	var cerr *C.char
	rc := C.cv_prompt_ask_recovery(C.int64_t(token), &out, &outLen, &cerr)
	stop()
	detail := takeErr(cerr)
	return finishBytes(ctx, rc, out, outLen, detail)
}

func (nativeUI) checkRecovery(ctx context.Context, groupA, groupB int) ([]byte, []byte, error) {
	token := nextToken.Add(1)
	stop := withdrawOnDone(ctx, token)
	var outA, outB *C.uint8_t
	var lenA, lenB C.long
	var cerr *C.char
	var cskip *C.char
	if l := skipCheckLabel.Load(); l != nil && *l != "" {
		cskip = C.CString(*l)
		defer C.free(unsafe.Pointer(cskip))
	}
	rc := C.cv_prompt_check_recovery(C.int32_t(groupA), C.int32_t(groupB), cskip, C.int64_t(token), &outA, &lenA, &outB, &lenB, &cerr)
	stop()
	detail := takeErr(cerr)
	if int32(rc) == codeSkipped {
		freeBuf(outA, lenA)
		freeBuf(outB, lenB)
		return nil, nil, errCheckSkipped
	}
	a, err := finishBytes(ctx, rc, outA, lenA, detail)
	if err != nil {
		freeBuf(outB, lenB)
		return nil, nil, err
	}
	b, err := finishBytes(ctx, C.int(codeOK), outB, lenB, "")
	if err != nil {
		wipe(a)
		return nil, nil, err
	}
	return a, b, nil
}

func (nativeUI) showPairing(ctx context.Context, name string, code []byte) error {
	cname := C.CString(name)
	ccode := C.CString(string(code))
	defer C.free(unsafe.Pointer(cname))
	defer C.free(unsafe.Pointer(ccode))
	token := nextToken.Add(1)
	stop := withdrawOnDone(ctx, token)
	var cerr *C.char
	rc := C.cv_prompt_show_pairing(cname, ccode, C.int64_t(token), &cerr)
	stop()
	detail := takeErr(cerr)
	return finishStatus(ctx, rc, detail)
}

func (nativeUI) reviewHosts(ctx context.Context, r port.HostReview) error {
	cvault := C.CString(r.Vault)
	cplugin := C.CString(r.Plugin)
	// Validate refused control characters, so no address holds a newline.
	chosts := C.CString(strings.Join(r.Hosts, "\n"))
	creason := C.CString(r.Reason)
	cfp := C.CString(r.Fingerprint)
	defer C.free(unsafe.Pointer(cvault))
	defer C.free(unsafe.Pointer(cplugin))
	defer C.free(unsafe.Pointer(chosts))
	defer C.free(unsafe.Pointer(creason))
	defer C.free(unsafe.Pointer(cfp))
	token := nextToken.Add(1)
	stop := withdrawOnDone(ctx, token)
	var cerr *C.char
	rc := C.cv_prompt_review_hosts(cvault, cplugin, chosts, creason, cfp, C.int64_t(token), &cerr)
	stop()
	detail := takeErr(cerr)
	return finishStatus(ctx, rc, detail)
}

func finishBytes(ctx context.Context, rc C.int, out *C.uint8_t, outLen C.long, detail string) ([]byte, error) {
	if ctx.Err() != nil {
		freeBuf(out, outLen)
		return nil, ctx.Err()
	}
	switch int32(rc) {
	case codeOK:
		var b []byte
		if out != nil && outLen > 0 {
			b = C.GoBytes(unsafe.Pointer(out), C.int(outLen))
		} else {
			b = []byte{}
		}
		freeBuf(out, outLen)
		return b, nil
	case codeCancelled, codeWithdrawn:
		freeBuf(out, outLen)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, port.ErrCancelled
	default:
		freeBuf(out, outLen)
		if detail == "" {
			detail = "prompt failed"
		}
		return nil, fmt.Errorf("%s", detail)
	}
}

func finishStatus(ctx context.Context, rc C.int, detail string) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	switch int32(rc) {
	case codeOK:
		return nil
	case codeCancelled, codeWithdrawn:
		return port.ErrCancelled
	default:
		if detail == "" {
			detail = "prompt failed"
		}
		return fmt.Errorf("%s", detail)
	}
}

func freeBuf(out *C.uint8_t, n C.long) {
	if out == nil {
		return
	}
	if n > 0 {
		p := unsafe.Slice((*byte)(unsafe.Pointer(out)), int(n))
		wipe(p)
	}
	C.free(unsafe.Pointer(out))
}

func withdrawOnDone(ctx context.Context, token int64) func() {
	if ctx.Done() == nil {
		return func() {}
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			C.cv_prompt_cancel(C.int64_t(token))
		case <-done:
		}
	}()
	return func() { close(done) }
}

func takeErr(p *C.char) string {
	if p == nil {
		return ""
	}
	s := C.GoString(p)
	C.free(unsafe.Pointer(p))
	return s
}

// startMainLoop is used by manual tests so AppKit has a run loop.
func startMainLoop() {
	C.cv_prompt_main_init()
}

func runMainLoop() {
	C.cv_prompt_main_run()
}

func stopMainLoop() {
	C.cv_prompt_main_stop()
}

// confirmLayout returns the confirmation window's layout for reason: the
// reason's measured text height, its box height and the window height. It
// draws nothing; tests use it.
func confirmLayout(reason string) (text, box, panel float64) {
	c := C.CString(reason)
	defer C.free(unsafe.Pointer(c))
	var t, b, p C.double
	C.cv_prompt_confirm_layout(c, &t, &b, &p)
	return float64(t), float64(b), float64(p)
}

// snapshot draws one native window (kind: secret, secret-choose, pick and
// the other pick-… ones, pin-8, pin-2, pin-0,
// confirm, recovery-show, recovery-check, recovery-ask, pairing, hosts),
// with stand-in content, to a PNG at out without showing it. theme is
// "light", "dark" or "" (the app's). icon is a PNG for the app icon, or ""
// for the running app's. It needs AppKit's main loop (tests tagged render
// start it). Returns the window's content size in points.
func snapshot(kind, theme, icon, out string) (w, h float64, err error) {
	ckind := C.CString(kind)
	cicon := C.CString(icon)
	cout := C.CString(out)
	defer C.free(unsafe.Pointer(ckind))
	defer C.free(unsafe.Pointer(cicon))
	defer C.free(unsafe.Pointer(cout))
	var t C.int32_t
	switch theme {
	case "light":
		t = 1
	case "dark":
		t = 2
	}
	var cw, ch C.double
	if rc := C.cv_prompt_snapshot(ckind, t, cicon, cout, &cw, &ch); rc != 0 {
		return 0, 0, fmt.Errorf("prompt: %s window snapshot failed (%d)", kind, int(rc))
	}
	return float64(cw), float64(ch), nil
}
