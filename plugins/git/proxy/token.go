package main

import (
	"context"
	"fmt"
)

// hostToken picks the credential for one request to h. With the auto
// source, the plugin in this vault that signs in to the host answers
// (GitHub CLI for github.com, Azure CLI for Azure DevOps, ...); a token
// pasted for the host is the fallback. With paste, only the pasted token.
func hostToken(ctx context.Context, cfg *config, h Host, host string) (token string, bearer bool, user string, err error) {
	user = "x-access-token"
	if h.ID == "bitbucket" {
		user = "x-token-auth"
	}
	// Only a token set for this very host: never one pasted for another
	// host that happens to share the row id.
	pasted := cfg.store.pastedFor(h, host)
	again := pasted == "" && cfg.store.pasteAgain(h.ID)
	if h.Token != tokenPaste {
		s, ok := cfg.providers.serving(ctx, host)
		if ok && !s.SignedIn {
			// Signed out as of the cached answer: ask again before saying
			// so, in case the person just signed in.
			cfg.providers.forget("")
			s, ok = cfg.providers.serving(ctx, host)
		}
		if ok && (s.SignedIn || (pasted == "" && !again)) {
			if !s.SignedIn {
				return "", false, user, fmt.Errorf("%s is not signed in in this vault: sign in on its tab", s.Title)
			}
			c, err := cfg.providers.credential(ctx, s, host)
			if err != nil {
				return "", false, user, err
			}
			if c.Username != "" {
				user = c.Username
			}
			return c.Token, c.Scheme == "bearer", user, nil
		}
	}
	if again {
		return "", false, user, fmt.Errorf("the token stored for %s could not be tied to one host, so it was deleted: set the token again on Git's Hosts tab", host)
	}
	if pasted == "" {
		if h.Token == tokenPaste {
			return "", false, user, fmt.Errorf("no pasted token for %s: paste one on Git's Hosts tab", h.Name)
		}
		return "", false, user, fmt.Errorf("no plugin in this vault is signed in to %s: sign in with GitHub CLI or Azure CLI, or paste a token on Git's Hosts tab", host)
	}
	return pasted, false, user, nil
}
