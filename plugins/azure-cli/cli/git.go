package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// The git integration (cv/git). Azure DevOps accepts the Entra token az
// already holds, so a signed-in Azure CLI serves git for dev.azure.com
// and *.visualstudio.com with no personal access token. Git's proxy asks
// through the supervisor; the token never reaches plugin.wasm or the app.
const (
	callGitHosts      = "cv/git/v1/git-hosts"
	callGitCredential = "cv/git/v1/git-credential"

	// azureDevOpsResource is Azure DevOps' application id in Entra.
	azureDevOpsResource = "499b84ac-1321-427f-aa17-267ca6975798"
)

var devOpsHosts = []string{"dev.azure.com", "*.visualstudio.com"}

type gitHostsAnswer struct {
	SignedIn bool     `json:"signedIn"`
	Account  string   `json:"account,omitempty"`
	Hosts    []string `json:"hosts"`
}

type gitCredentialAnswer struct {
	Username  string `json:"username"`
	Token     string `json:"token"`
	Scheme    string `json:"scheme"`
	ExpiresAt string `json:"expiresAt,omitempty"`
}

func (d *daemon) gitHosts(ctx context.Context) gitHostsAnswer {
	acc, err := d.az.account(ctx)
	if err != nil {
		// Signed out: still the Azure DevOps hosts, so Git routes them here
		// and says Azure CLI is not signed in.
		return gitHostsAnswer{Hosts: append([]string(nil), devOpsHosts...)}
	}
	return gitHostsAnswer{SignedIn: true, Account: acc.Name, Hosts: append([]string(nil), devOpsHosts...)}
}

func devOpsHost(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "dev.azure.com" {
		return true
	}
	rest, ok := strings.CutSuffix(host, ".visualstudio.com")
	return ok && rest != "" && !strings.Contains(rest, ".")
}

func (d *daemon) gitCredential(ctx context.Context, host string) (gitCredentialAnswer, error) {
	if !devOpsHost(host) {
		return gitCredentialAnswer{}, fmt.Errorf("Azure CLI serves git only for Azure DevOps, not %s", host)
	}
	tok, exp, err := d.az.devOpsToken(ctx)
	if err != nil {
		return gitCredentialAnswer{}, err
	}
	out := gitCredentialAnswer{Username: "x-access-token", Token: tok, Scheme: "bearer"}
	if !exp.IsZero() {
		out.ExpiresAt = exp.UTC().Format(time.RFC3339)
	}
	return out, nil
}

// devOpsToken runs az account get-access-token for Azure DevOps.
func (c *azClient) devOpsToken(ctx context.Context) (string, time.Time, error) {
	res, err := c.runner.Run(ctx, c.azBin, []string{"account", "get-access-token", "--resource", azureDevOpsResource, "-o", "json"}, c.env, nil)
	if err != nil {
		return "", time.Time{}, errors.New("Azure CLI could not get an Azure DevOps token: sign in again")
	}
	var raw struct {
		AccessToken string `json:"accessToken"`
		ExpiresOn   int64  `json:"expires_on"`
	}
	if err := json.Unmarshal(res.Stdout, &raw); err != nil || raw.AccessToken == "" {
		return "", time.Time{}, errors.New("Azure CLI gave no Azure DevOps token")
	}
	var exp time.Time
	if raw.ExpiresOn > 0 {
		exp = time.Unix(raw.ExpiresOn, 0)
	}
	return raw.AccessToken, exp, nil
}
