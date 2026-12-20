package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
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
	// URLs are remote URL prefixes git should send to the vault besides
	// https://<host>/: Azure DevOps' Clone button writes
	// https://ORG@dev.azure.com/..., and older remotes use
	// https://ORG.visualstudio.com/. Git's insteadOf has no wildcard, so
	// each organization needs its own rule.
	URLs []gitURL `json:"urls,omitempty"`
}

type gitURL struct {
	Prefix string `json:"prefix"`
	Host   string `json:"host"`
}

// orgsTTL is how long the organization list is reused.
const orgsTTL = 10 * time.Minute

var orgName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,48}[A-Za-z0-9]$|^[A-Za-z0-9]$`)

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
	out := gitHostsAnswer{SignedIn: true, Account: acc.Name, Hosts: append([]string(nil), devOpsHosts...)}
	for _, org := range d.devOpsOrgs(ctx, acc.Name) {
		lower := strings.ToLower(org)
		out.URLs = append(out.URLs,
			gitURL{Prefix: "https://" + org + "@dev.azure.com/", Host: "dev.azure.com"},
			gitURL{Prefix: "https://" + lower + ".visualstudio.com/", Host: lower + ".visualstudio.com"},
		)
	}
	return out
}

// devOpsOrgs lists the Azure DevOps organizations the account belongs to,
// with Azure DevOps' own token (az rest --resource). A failure gives none:
// plain https://dev.azure.com/ URLs still work.
func (d *daemon) devOpsOrgs(ctx context.Context, account string) []string {
	d.orgsMu.Lock()
	if d.orgsOf == account && time.Since(d.orgsAt) < orgsTTL {
		out := d.orgs
		d.orgsMu.Unlock()
		return out
	}
	d.orgsMu.Unlock()
	orgs := d.az.devOpsOrgs(ctx)
	d.orgsMu.Lock()
	d.orgs, d.orgsAt, d.orgsOf = orgs, time.Now(), account
	d.orgsMu.Unlock()
	return orgs
}

func (c *azClient) devOpsOrgs(ctx context.Context) []string {
	rest := func(url string, out any) error {
		res, err := c.runner.Run(ctx, c.azBin, []string{"rest", "--method", "get", "--url", url, "--resource", azureDevOpsResource, "-o", "json"}, c.env, nil)
		if err != nil {
			return err
		}
		return json.Unmarshal(res.Stdout, out)
	}
	var me struct {
		ID string `json:"id"`
	}
	if err := rest("https://app.vssps.visualstudio.com/_apis/profile/profiles/me?api-version=7.1", &me); err != nil || !orgID.MatchString(me.ID) {
		return nil
	}
	var accounts struct {
		Value []struct {
			Name string `json:"accountName"`
		} `json:"value"`
	}
	if err := rest("https://app.vssps.visualstudio.com/_apis/accounts?memberId="+me.ID+"&api-version=7.1", &accounts); err != nil {
		return nil
	}
	var out []string
	for _, a := range accounts.Value {
		if orgName.MatchString(a.Name) {
			out = append(out, a.Name)
		}
	}
	sort.Strings(out)
	return out
}

var orgID = regexp.MustCompile(`^[0-9a-fA-F-]{36}$`)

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
