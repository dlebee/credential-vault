//go:build fakes

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	promptfake "github.com/dlebee/credential-vault/core/fakes/prompt"
	"github.com/dlebee/credential-vault/core/ports/biometric"
)

func (h *harness) controlHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/__test/health", h.handleHealth)
	mux.HandleFunc("/__test/touchid", h.handleTouchID)
	mux.HandleFunc("/__test/secret", h.handleSecret)
	mux.HandleFunc("/__test/recovery", h.handleRecovery)
	mux.HandleFunc("/__test/clock", h.handleClock)
	mux.HandleFunc("/__test/prompt", h.handlePrompt)
	mux.HandleFunc("/__test/channels", h.handleChannels)
	mux.HandleFunc("/__test/github/approve", h.handleGitHubApprove)
	mux.HandleFunc("/__test/entra/approve", h.handleEntraApprove)
	mux.HandleFunc("/__test/cloudflare/approve", h.handleCloudflareApprove)
	mux.HandleFunc("/__test/kevaso/invite", h.handleKevasoInvite)
	mux.HandleFunc("/__test/kevaso/end", h.handleKevasoEnd)
	mux.HandleFunc("/__test/approval", h.handleApproval)
	mux.HandleFunc("/__test/nobiometry", h.handleNoBiometry)
	mux.HandleFunc("/__test/nopassword", h.handleNoPassword)
	return mux
}

// handleNoBiometry makes the fake enclave act like a Mac with no usable
// Touch ID (no sensor, none paired, none enrolled): {"on":true|false}.
// With "invalidate":true it also drops the existing key, as removing every
// fingerprint does.
func (h *harness) handleNoBiometry(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		On         bool `json:"on"`
		Invalidate bool `json:"invalidate"`
	}
	if err := decodeBody(r, &body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if body.Invalidate {
		h.Sealer.SimulateEnrollmentChange()
	}
	h.Sealer.SimulateNoBiometry(body.On)
	if body.On {
		h.Touch.Set(biometric.NotAvailable)
	} else {
		h.Touch.Set(biometric.Available)
	}
	writeJSON(w, map[string]any{"ok": true, "on": body.On})
}

// handleNoPassword makes the fake enclave act like a Mac with no login
// password, so the Mac password method cannot be set up or used:
// {"on":true|false}.
func (h *harness) handleNoPassword(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		On bool `json:"on"`
	}
	if err := decodeBody(r, &body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	h.Sealer.SimulateNoPassword(body.On)
	writeJSON(w, map[string]any{"ok": true, "on": body.On})
}

func (h *harness) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, map[string]any{"ok": true, "seed": h.Seed})
}

func (h *harness) handleTouchID(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		reqs := h.Bio.Requests()
		reasons := make([]map[string]string, 0, len(reqs))
		for _, req := range reqs {
			reasons = append(reasons, map[string]string{"vault": req.Vault, "reason": req.Reason})
		}
		writeJSON(w, map[string]any{"requests": reasons})
	case http.MethodPost:
		var body struct {
			Answer string `json:"answer"`
		}
		if err := decodeBody(r, &body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var res biometric.Result
		switch strings.ToLower(strings.TrimSpace(body.Answer)) {
		case "approve", "approved", "yes":
			res = biometric.Approved
		case "cancel", "cancelled", "canceled", "no":
			res = biometric.Cancelled
		case "timeout", "timedout", "timed-out":
			res = biometric.TimedOut
		default:
			http.Error(w, "answer must be approve, cancel, or timeout", http.StatusBadRequest)
			return
		}
		if err := h.Bio.Script(res); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]any{"ok": true, "answer": string(res)})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (h *harness) handleSecret(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Token  string `json:"token"`
		Cancel bool   `json:"cancel"`
	}
	if err := decodeBody(r, &body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if body.Cancel {
		h.Prompt.ScriptSecret(promptfake.Answer{Cancel: true})
		writeJSON(w, map[string]any{"ok": true, "cancel": true})
		return
	}
	if body.Token == "" {
		http.Error(w, "token is required", http.StatusBadRequest)
		return
	}
	h.Prompt.ScriptSecret(promptfake.Answer{Value: []byte(body.Token)})
	writeJSON(w, map[string]any{"ok": true})
}

func (h *harness) handleRecovery(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Code   string `json:"code"`
		Cancel bool   `json:"cancel"`
	}
	if err := decodeBody(r, &body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if body.Cancel {
		h.Prompt.ScriptRecovery(promptfake.Answer{Cancel: true})
		writeJSON(w, map[string]any{"ok": true, "cancel": true})
		return
	}
	if strings.TrimSpace(body.Code) == "" {
		http.Error(w, "code is required", http.StatusBadRequest)
		return
	}
	h.Prompt.ScriptRecovery(promptfake.Answer{Value: []byte(body.Code)})
	writeJSON(w, map[string]any{"ok": true})
}

func (h *harness) handleClock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Advance string `json:"advance"`
	}
	if err := decodeBody(r, &body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	d, err := time.ParseDuration(body.Advance)
	if err != nil || d < 0 {
		http.Error(w, "advance must be a non-negative Go duration", http.StatusBadRequest)
		return
	}
	h.Clock.Advance(d)
	writeJSON(w, map[string]any{"ok": true, "now": h.Clock.Now().Format(time.RFC3339)})
}

func (h *harness) handlePrompt(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	codes := h.Prompt.ShownCodes()
	out := make([]string, len(codes))
	for i, c := range codes {
		out[i] = string(c)
	}
	pairs := h.Prompt.ShownPairingCodes()
	pairOut := make([]string, len(pairs))
	for i, c := range pairs {
		pairOut[i] = string(c)
	}
	secrets := h.Prompt.Requests()
	writeJSON(w, map[string]any{"recoveryCodes": out, "pairingCodes": pairOut, "secrets": secrets})
}

func (h *harness) handleChannels(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	vault := r.URL.Query().Get("vault")
	plugin := r.URL.Query().Get("plugin")
	channel := r.URL.Query().Get("channel")
	if vault == "" || plugin == "" || channel == "" {
		http.Error(w, "vault, plugin, and channel are required", http.StatusBadRequest)
		return
	}
	portFile := filepath.Join(h.Root, "channels", vault, plugin, channel, "port")
	b, err := os.ReadFile(portFile)
	if err != nil {
		http.Error(w, "channel port not found", http.StatusNotFound)
		return
	}
	port := strings.TrimSpace(string(b))
	writeJSON(w, map[string]any{
		"vault":   vault,
		"plugin":  plugin,
		"channel": channel,
		"port":    port,
		"address": "127.0.0.1:" + port,
	})
}

func (h *harness) handleGitHubApprove(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if h.Inet == nil {
		http.Error(w, "internet fake is not running", http.StatusInternalServerError)
		return
	}
	if err := h.Inet.ApproveGitHub(); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (h *harness) handleCloudflareApprove(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if h.Inet == nil {
		http.Error(w, "internet fake is not running", http.StatusInternalServerError)
		return
	}
	if err := h.Inet.ApproveCloudflare(); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

// handleKevasoInvite is an administrator making an invite: it answers with the
// kvo login line and the one-time code.
func (h *harness) handleKevasoInvite(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, map[string]any{"line": h.Kevaso.Login(kevasoAddr), "code": h.Kevaso.Invite("dev", false)})
}

// handleKevasoEnd ends every sign-in to the Kevaso cluster.
func (h *harness) handleKevasoEnd(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	h.Kevaso.EndSessions()
	writeJSON(w, map[string]any{"ok": true})
}

func (h *harness) handleEntraApprove(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if h.Inet == nil {
		http.Error(w, "internet fake is not running", http.StatusInternalServerError)
		return
	}
	if err := h.Inet.ApproveEntra(); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func decodeBody(r *http.Request, dest any) error {
	defer r.Body.Close()
	b, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("read body: %w", err)
	}
	if len(b) == 0 {
		return fmt.Errorf("empty body")
	}
	if err := json.Unmarshal(b, dest); err != nil {
		return fmt.Errorf("json: %w", err)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func loopbackHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
}

func loopbackRequest(r *http.Request) bool {
	if !loopbackHost(r.Host) {
		return false
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

// handleApproval raises or ends the "an app asks to unlock" state an MCP
// unlock shows while its Touch ID prompt is up, without an MCP client.
func (h *harness) handleApproval(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Vault  string `json:"vault"`
		App    string `json:"app"`
		Reason string `json:"reason"`
		Done   bool   `json:"done"`
	}
	if err := decodeBody(r, &body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if body.Done {
		h.Engine.ApprovalDone(body.Vault)
	} else {
		h.Engine.ApprovalPending(body.Vault, body.App, body.Reason)
	}
	writeJSON(w, map[string]any{"ok": true})
}
