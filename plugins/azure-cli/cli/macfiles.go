package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// azClientID is az's own application id in Entra: the public client every
// az uses, so its token cache is keyed by it.
const azClientID = "04b07795-8ddb-461a-bbee-02f9e1bf7b46"

// macFiles are the files of an AZURE_CONFIG_DIR for az on the Mac. They
// name the vault's account and subscriptions; where az keeps its refresh
// token there is a placeholder.
type macFiles struct {
	SignedIn bool   `json:"signedIn"`
	Profile  string `json:"profile"`
	Cache    string `json:"cache"`
	CA       string `json:"ca"`
}

// azProfile is the part of az's azureProfile.json the Mac gets. Fields that
// are not listed here stay in the vault.
type azProfile struct {
	InstallationID string           `json:"installationId"`
	Subscriptions  []azSubscription `json:"subscriptions"`
}

type azSubscription struct {
	ID               string            `json:"id"`
	Name             string            `json:"name"`
	State            string            `json:"state"`
	User             azUser            `json:"user"`
	IsDefault        bool              `json:"isDefault"`
	TenantID         string            `json:"tenantId"`
	TenantDomain     string            `json:"tenantDefaultDomain,omitempty"`
	TenantName       string            `json:"tenantDisplayName,omitempty"`
	EnvironmentName  string            `json:"environmentName"`
	HomeTenantID     string            `json:"homeTenantId"`
	ManagedByTenants []json.RawMessage `json:"managedByTenants"`
}

type azUser struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

// macSetup renders the Mac's files from the vault's own az profile. Signed
// out gives SignedIn false and no profile or cache.
func (d *daemon) macSetup() (macFiles, error) {
	id, err := d.macIdentity()
	if err != nil {
		return macFiles{}, err
	}
	out := macFiles{CA: string(id.caPEM)}
	raw, err := os.ReadFile(filepath.Join(d.cfg.ConfigDir, "azureProfile.json"))
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return macFiles{}, err
	}
	var prof azProfile
	if err := json.Unmarshal(bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf")), &prof); err != nil {
		return macFiles{}, errors.New("az's profile in the vault could not be read")
	}
	var def *azSubscription
	for i := range prof.Subscriptions {
		s := &prof.Subscriptions[i]
		if s.EnvironmentName == "AzureCloud" && s.User.Name != "" && (def == nil || s.IsDefault) {
			def = s
		}
	}
	if def == nil {
		return out, nil
	}
	user := def.User.Name
	var subs []azSubscription
	for _, s := range prof.Subscriptions {
		// Tokens come from the default subscription's account, so only that
		// account's subscriptions are offered.
		if s.EnvironmentName != "AzureCloud" || s.User.Name != user {
			continue
		}
		s.IsDefault = s.ID == def.ID
		s.User.Type = "user"
		if s.ManagedByTenants == nil {
			s.ManagedByTenants = []json.RawMessage{}
		}
		subs = append(subs, s)
	}
	if err := id.needSecret(); err != nil {
		return macFiles{}, err
	}
	tenant := def.HomeTenantID
	if tenant == "" {
		tenant = def.TenantID
	}
	oid := stableID("account " + user)
	profile, err := json.Marshal(azProfile{InstallationID: stableID("installation " + d.cfg.Vault), Subscriptions: subs})
	if err != nil {
		return macFiles{}, err
	}
	const env = "login.microsoftonline.com"
	home := oid + "." + tenant
	cache, err := json.Marshal(map[string]any{
		"Account": map[string]any{home + "-" + env + "-" + tenant: map[string]string{
			"home_account_id": home, "environment": env, "realm": tenant,
			"local_account_id": oid, "username": user, "authority_type": "MSSTS",
		}},
		"RefreshToken": map[string]any{home + "-" + env + "-refreshtoken-1--": map[string]string{
			"credential_type": "RefreshToken", "secret": id.refreshPlaceholder(), "home_account_id": home,
			"environment": env, "client_id": azClientID, "family_id": "1", "target": "",
		}},
		"AppMetadata": map[string]any{"appmetadata-" + env + "-" + azClientID: map[string]string{
			"client_id": azClientID, "environment": env, "family_id": "1",
		}},
	})
	if err != nil {
		return macFiles{}, err
	}
	out.SignedIn, out.Profile, out.Cache = true, string(profile), string(cache)
	return out, nil
}

// stableID is a made-up id in the form of a UUID, the same every time.
func stableID(of string) string {
	b := sha256.Sum256([]byte("credential-vault " + of))
	b[6], b[8] = b[6]&0x0f|0x50, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
