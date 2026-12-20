package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// GitHub CLI's public OAuth client id, used for the device flow.
const ghClientID = "178c6fc778ccc68e1d6a"

const (
	loginIdle     = "idle"
	loginStarting = "starting"
	loginWaiting  = "waiting"
	loginError    = "error"
)

// LoginState is the in-progress device sign-in, without the token.
type LoginState struct {
	State string `json:"state"`
	Code  string `json:"code,omitempty"`
	URL   string `json:"url,omitempty"`
	Error string `json:"error,omitempty"`
	// While waiting: when the code expires, when GitHub is asked next, and
	// how often (seconds), so the page can count down.
	ExpiresAt   string `json:"expiresAt,omitempty"`
	NextCheckAt string `json:"nextCheckAt,omitempty"`
	Every       int    `json:"every,omitempty"`
}

type loginSession struct {
	mu         sync.Mutex
	state      LoginState
	cancel     context.CancelFunc
	deviceCode string
	interval   time.Duration
	// changed is called when the sign-in ends (signed in, failed or
	// expired), so the daemon can tell the page to redraw.
	changed func()
}

func (s *loginSession) ended(st LoginState) {
	s.set(st)
	s.mu.Lock()
	fn := s.changed
	s.mu.Unlock()
	if fn != nil {
		fn()
	}
}

func (s *loginSession) snapshot() LoginState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state
}

func (s *loginSession) set(st LoginState) {
	s.mu.Lock()
	s.state = st
	s.mu.Unlock()
}

type deviceCodeResp struct {
	DeviceCode      string `json:"device_code"`
	UserCode        string `json:"user_code"`
	VerificationURI string `json:"verification_uri"`
	ExpiresIn       int    `json:"expires_in"`
	Interval        int    `json:"interval"`
}

type tokenResp struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	Scope       string `json:"scope"`
	Error       string `json:"error"`
	ErrorDesc   string `json:"error_description"`
}

func startLogin(parent context.Context, cfg config, sess *loginSession) (LoginState, error) {
	sess.mu.Lock()
	if sess.state.State == loginStarting || sess.state.State == loginWaiting {
		st := sess.state
		sess.mu.Unlock()
		return st, nil
	}
	if sess.cancel != nil {
		sess.cancel()
	}
	ctx, cancel := context.WithCancel(parent)
	sess.cancel = cancel
	sess.state = LoginState{State: loginStarting}
	sess.mu.Unlock()

	code, err := requestDeviceCode(ctx, cfg)
	if err != nil {
		cancel()
		st := LoginState{State: loginError, Error: redact(err.Error())}
		sess.set(st)
		return st, err
	}
	interval := time.Duration(code.Interval) * time.Second
	if interval <= 0 {
		interval = 5 * time.Second
	}
	if cfg.PollWait > 0 {
		interval = cfg.PollWait
	}
	uri := code.VerificationURI
	if uri == "" {
		uri = "https://github.com/login/device"
	}
	expires := time.Duration(code.ExpiresIn) * time.Second
	if expires <= 0 || expires > 15*time.Minute {
		expires = 15 * time.Minute
	}
	now := cfg.Now()
	st := LoginState{
		State: loginWaiting, Code: code.UserCode, URL: uri,
		ExpiresAt:   now.Add(expires).UTC().Format(time.RFC3339),
		NextCheckAt: now.Add(interval).UTC().Format(time.RFC3339),
		Every:       int((interval + time.Second - 1) / time.Second),
	}
	sess.mu.Lock()
	sess.deviceCode = code.DeviceCode
	sess.interval = interval
	sess.state = st
	sess.mu.Unlock()

	go pollLogin(ctx, cfg, sess, code.DeviceCode, interval, now.Add(expires))
	return st, nil
}

func cancelLogin(sess *loginSession) {
	sess.mu.Lock()
	if sess.cancel != nil {
		sess.cancel()
		sess.cancel = nil
	}
	sess.state = LoginState{State: loginIdle}
	sess.deviceCode = ""
	sess.mu.Unlock()
}

func pollLogin(ctx context.Context, cfg config, sess *loginSession, deviceCode string, interval time.Duration, deadline time.Time) {
	sleep := cfg.Sleep
	if sleep == nil {
		sleep = sleepCtx
	}
	for {
		if err := sleep(ctx, interval); err != nil {
			return
		}
		if cfg.Now().After(deadline) {
			sess.ended(LoginState{State: loginError, Error: "The code expired. Sign in again."})
			return
		}
		sess.mu.Lock()
		if sess.state.State == loginWaiting {
			sess.state.NextCheckAt = cfg.Now().Add(interval).UTC().Format(time.RFC3339)
		}
		sess.mu.Unlock()
		tok, pending, err := pollDeviceToken(ctx, cfg, deviceCode)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			sess.ended(LoginState{State: loginError, Error: redact(err.Error())})
			return
		}
		if pending {
			continue
		}
		if err := loginWithToken(ctx, cfg, tok, defaultHost); err != nil {
			sess.ended(LoginState{State: loginError, Error: redact(err.Error())})
			return
		}
		// Signed in: the page redraws by itself.
		sess.ended(LoginState{State: loginIdle})
		return
	}
}

func requestDeviceCode(ctx context.Context, cfg config) (deviceCodeResp, error) {
	form := url.Values{
		"client_id": {ghClientID},
		"scope":     {"repo read:org workflow gist"},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(cfg.GitHubOrigin, "/")+"/login/device/code", strings.NewReader(form.Encode()))
	if err != nil {
		return deviceCodeResp{}, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := cfg.HTTP.Do(req)
	if err != nil {
		return deviceCodeResp{}, fmt.Errorf("device code: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return deviceCodeResp{}, fmt.Errorf("device code body: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return deviceCodeResp{}, fmt.Errorf("device code: HTTP %d", resp.StatusCode)
	}
	var out deviceCodeResp
	if err := json.Unmarshal(body, &out); err != nil {
		return deviceCodeResp{}, fmt.Errorf("device code json: %w", err)
	}
	if out.DeviceCode == "" || out.UserCode == "" {
		return deviceCodeResp{}, fmt.Errorf("device code: missing code")
	}
	return out, nil
}

func pollDeviceToken(ctx context.Context, cfg config, deviceCode string) (token string, pending bool, err error) {
	form := url.Values{
		"client_id":   {ghClientID},
		"device_code": {deviceCode},
		"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(cfg.GitHubOrigin, "/")+"/login/oauth/access_token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", false, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := cfg.HTTP.Do(req)
	if err != nil {
		return "", false, fmt.Errorf("device token: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", false, fmt.Errorf("device token body: %w", err)
	}
	var out tokenResp
	if err := json.Unmarshal(body, &out); err != nil {
		return "", false, fmt.Errorf("device token json: %w", err)
	}
	switch out.Error {
	case "":
		if out.AccessToken == "" {
			return "", false, fmt.Errorf("device token: empty access_token")
		}
		return out.AccessToken, false, nil
	case "authorization_pending", "slow_down":
		return "", true, nil
	default:
		msg := out.Error
		if out.ErrorDesc != "" {
			msg += ": " + out.ErrorDesc
		}
		return "", false, fmt.Errorf("device token: %s", msg)
	}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
