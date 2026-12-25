package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

const (
	apiBase = "https://api.cloudflare.com/client/v4"
	// checkFor is how long a checked token is taken as still good. Refresh
	// asks again.
	checkFor = 5 * time.Minute
	maxReply = 1 << 20
)

var (
	errRejected    = errors.New("Cloudflare rejected the token")
	errUnreachable = errors.New("Cloudflare could not be reached from this vault")
)

// tokenText is what a token may look like: it goes in a header.
var tokenText = regexp.MustCompile(`^[A-Za-z0-9_.-]{20,512}$`)

// account is what a token turned out to be.
type account struct {
	Names   []string `json:"accounts"`
	Expires string   `json:"expires,omitempty"`
}

func (d *daemon) tokenFile() string { return filepath.Join(d.dataDir, "token") }

// token is the vault's token, or "" when signed out.
func (d *daemon) token() (string, error) {
	raw, err := os.ReadFile(d.tokenFile())
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	return string(raw), err
}

// placeholder is what wrangler gets instead of the token. It is made once per
// vault, so only a program that can read the person's settings can use the
// channel's token.
func (d *daemon) placeholder() (string, error) {
	d.holdMu.Lock()
	defer d.holdMu.Unlock()
	if d.hold != "" {
		return d.hold, nil
	}
	path := filepath.Join(d.dataDir, "placeholder")
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		b := make([]byte, 32)
		_, _ = rand.Read(b)
		raw = []byte("cv-vault-" + hex.EncodeToString(b))
		err = writeFile(path, raw)
	}
	if err != nil {
		return "", errors.New("the vault's disk could not be read")
	}
	d.hold = string(raw)
	return d.hold, nil
}

func writeFile(path string, body []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, body, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// signIn checks token with Cloudflare, then keeps it. A token that fails
// leaves the one the vault had.
func (d *daemon) signIn(ctx context.Context, raw []byte) error {
	tok := string(bytes.TrimSpace(raw))
	if !tokenText.MatchString(tok) {
		return errors.New("That is not a Cloudflare API token")
	}
	acc, err := d.check(ctx, tok)
	if err != nil {
		return err
	}
	if err := writeFile(d.tokenFile(), []byte(tok)); err != nil {
		return errors.New("the token could not be saved in the vault")
	}
	d.remember(acc)
	return nil
}

func (d *daemon) signOut() error {
	err := os.Remove(d.tokenFile())
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	d.mu.Lock()
	d.known, d.signInError = nil, ""
	d.mu.Unlock()
	return err
}

func (d *daemon) remember(acc account) {
	d.mu.Lock()
	d.known, d.checked = &acc, time.Now()
	d.mu.Unlock()
}

// check asks Cloudflare whether tok works and which accounts it reaches. A
// token of a user and one of an account are verified in different places.
func (d *daemon) check(ctx context.Context, tok string) (account, error) {
	var verified struct {
		Status    string `json:"status"`
		ExpiresOn string `json:"expires_on"`
	}
	userErr := d.get(ctx, tok, "/user/tokens/verify", &verified)
	if userErr != nil && !errors.Is(userErr, errRejected) {
		return account{}, userErr
	}
	var list []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	listErr := d.get(ctx, tok, "/accounts?per_page=50", &list)
	if listErr != nil && !errors.Is(listErr, errRejected) {
		return account{}, listErr
	}
	if userErr != nil {
		found := false
		for _, a := range list {
			err := d.get(ctx, tok, "/accounts/"+url.PathEscape(a.ID)+"/tokens/verify", &verified)
			if err == nil {
				found = true
				break
			}
			if !errors.Is(err, errRejected) {
				return account{}, err
			}
		}
		if !found {
			return account{}, errRejected
		}
	}
	if verified.Status != "active" {
		return account{}, fmt.Errorf("%w: it is %s", errRejected, plainStatus(verified.Status))
	}
	out := account{Names: []string{}}
	for _, a := range list {
		out.Names = append(out.Names, a.Name)
	}
	if t, err := time.Parse(time.RFC3339, verified.ExpiresOn); err == nil {
		out.Expires = t.UTC().Format("2 Jan 2006")
	}
	return out, nil
}

func plainStatus(s string) string {
	if s == "disabled" || s == "expired" {
		return s
	}
	return "not active"
}

// get reads one of Cloudflare's answers. errRejected is Cloudflare saying no;
// anything else that goes wrong is errUnreachable. Neither holds the reply.
func (d *daemon) get(ctx context.Context, tok, path string, into any) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiBase+path, nil)
	if err != nil {
		return errUnreachable
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := (&http.Client{Transport: d.upstream}).Do(req)
	if err != nil {
		return errUnreachable
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
		return errUnreachable
	}
	var body struct {
		Success bool            `json:"success"`
		Result  json.RawMessage `json:"result"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxReply)).Decode(&body); err != nil {
		return errUnreachable
	}
	if resp.StatusCode != http.StatusOK || !body.Success {
		return errRejected
	}
	if err := json.Unmarshal(body.Result, into); err != nil {
		return errUnreachable
	}
	return nil
}
