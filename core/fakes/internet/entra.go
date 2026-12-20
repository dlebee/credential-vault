//go:build fakes

package internet

import (
	"fmt"
	"net/http"
	"time"
)

func (n *Internet) entraHandler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /{tenant}/v2.0/.well-known/openid-configuration", n.wrap(ServiceEntra, n.entraOpenID))
	mux.Handle("GET /{tenant}/discovery/v2.0/keys", n.wrap(ServiceEntra, n.entraJWKS))
	mux.Handle("POST /{tenant}/oauth2/v2.0/devicecode", n.wrap(ServiceEntra, n.entraDeviceCode))
	mux.Handle("POST /{tenant}/oauth2/devicecode", n.wrap(ServiceEntra, n.entraDeviceCode))
	mux.Handle("POST /{tenant}/oauth2/v2.0/token", n.wrap(ServiceEntra, n.entraToken))
	mux.Handle("POST /{tenant}/oauth2/token", n.wrap(ServiceEntra, n.entraToken))
	return mux
}

func (n *Internet) entraOpenID(w http.ResponseWriter, r *http.Request) {
	tenant := r.PathValue("tenant")
	if tenant == "" {
		http.Error(w, "missing tenant", http.StatusBadRequest)
		return
	}
	base := "https://login.microsoftonline.com/" + tenant
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                base + "/v2.0",
		"authorization_endpoint":                base + "/oauth2/v2.0/authorize",
		"token_endpoint":                        base + "/oauth2/v2.0/token",
		"device_authorization_endpoint":         base + "/oauth2/v2.0/devicecode",
		"jwks_uri":                              base + "/discovery/v2.0/keys",
		"response_types_supported":              []string{"code", "token", "id_token"},
		"subject_types_supported":               []string{"pairwise"},
		"id_token_signing_alg_values_supported": []string{"ES256"},
	})
}

func (n *Internet) entraJWKS(w http.ResponseWriter, r *http.Request) {
	raw, err := jwksDocument(n.sign)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (n *Internet) entraDeviceCode(w http.ResponseWriter, r *http.Request) {
	params, err := readParams(w, r)
	if err != nil {
		writeOAuthErr(w, http.StatusBadRequest, true, "invalid_request", err.Error())
		return
	}
	if params["client_id"] == "" {
		writeOAuthErr(w, http.StatusBadRequest, true, "invalid_request", "client_id is required")
		return
	}
	n.entra.begin(params["client_id"])
	writeJSON(w, http.StatusOK, map[string]any{
		"user_code":        EntraUserCode,
		"device_code":      EntraDeviceCode,
		"verification_uri": EntraVerificationURL,
		"expires_in":       900,
		"interval":         5,
		"message":          entraMessage(),
	})
}

func entraMessage() string {
	return "To sign in, use a web browser to open the page " + EntraVerificationURL +
		" and enter the code " + EntraUserCode + " to authenticate."
}

func (n *Internet) entraToken(w http.ResponseWriter, r *http.Request) {
	params, err := readParams(w, r)
	if err != nil {
		writeOAuthErr(w, http.StatusBadRequest, true, "invalid_request", err.Error())
		return
	}
	switch params["grant_type"] {
	case "refresh_token":
		n.entraRefresh(w, r, params)
	case "urn:ietf:params:oauth:grant-type:device_code":
		n.entraDeviceToken(w, r, params)
	default:
		writeOAuthErr(w, http.StatusBadRequest, true, "unsupported_grant_type", "unsupported grant_type")
	}
}

func (n *Internet) entraDeviceToken(w http.ResponseWriter, r *http.Request, params map[string]string) {
	if params["client_id"] == "" || params["device_code"] == "" {
		writeOAuthErr(w, http.StatusBadRequest, true, "invalid_request", "client_id and device_code are required")
		return
	}
	approved, known, clientID := n.entra.poll(params["device_code"], EntraDeviceCode)
	if !known {
		writeOAuthErr(w, http.StatusBadRequest, true, "expired_token", "device code expired")
		return
	}
	if !approved {
		writeOAuthErr(w, http.StatusBadRequest, true, "authorization_pending", "authorization pending")
		return
	}
	if clientID == "" {
		clientID = params["client_id"]
	}
	n.writeEntraSuccess(w, r, clientID, params["scope"])
}

func (n *Internet) entraRefresh(w http.ResponseWriter, r *http.Request, params map[string]string) {
	if params["refresh_token"] != DefaultEntraRefreshToken {
		writeOAuthErr(w, http.StatusBadRequest, true, "invalid_grant", "refresh token rejected")
		return
	}
	clientID := params["client_id"]
	if clientID == "" {
		_, _, clientID = n.entra.poll("", "")
	}
	n.writeEntraSuccess(w, r, clientID, params["scope"])
}

func (n *Internet) writeEntraSuccess(w http.ResponseWriter, r *http.Request, clientID, scope string) {
	if clientID == "" {
		clientID = "lab-client"
	}
	if scope == "" {
		scope = "https://management.azure.com/.default"
	}
	tenant := r.PathValue("tenant")
	if tenant == "" || tenant == "common" || tenant == "organizations" {
		tenant = EntraTenantID
	}
	idToken, err := n.mintIDToken(tenant, clientID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"token_type":     "Bearer",
		"scope":          scope,
		"expires_in":     3600,
		"ext_expires_in": 3600,
		"access_token":   n.cfg.entraToken(),
		"refresh_token":  DefaultEntraRefreshToken,
		"id_token":       idToken,
	})
}

func (n *Internet) mintIDToken(tenant, clientID string) (string, error) {
	now := time.Now().Unix()
	iss := "https://login.microsoftonline.com/" + tenant + "/v2.0"
	claims := map[string]any{
		"ver":                "2.0",
		"iss":                iss,
		"aud":                clientID,
		"iat":                now,
		"nbf":                now,
		"exp":                now + 3600,
		"tid":                EntraTenantID,
		"oid":                EntraObjectID,
		"sub":                EntraObjectID,
		"preferred_username": EntraAccount,
		"name":               "Lab User",
	}
	tok, err := signES256(n.sign, claims)
	if err != nil {
		return "", fmt.Errorf("internet: id_token: %w", err)
	}
	return tok, nil
}
