//go:build fakes

package internet

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"strings"
	"testing"
)

func TestEntraDeviceFlow(t *testing.T) {
	t.Parallel()
	n := start(t)
	c := n.Client()
	paths := []struct {
		name string
		code string
		tok  string
	}{
		{"organizations v2", "/organizations/oauth2/v2.0/devicecode", "/organizations/oauth2/v2.0/token"},
		{"common v2", "/common/oauth2/v2.0/devicecode", "/common/oauth2/v2.0/token"},
		{"tenant v2", "/" + EntraTenantID + "/oauth2/v2.0/devicecode", "/" + EntraTenantID + "/oauth2/v2.0/token"},
		{"organizations v1", "/organizations/oauth2/devicecode", "/organizations/oauth2/token"},
	}
	formHdr := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	for _, tt := range paths {
		t.Run(tt.name, func(t *testing.T) {
			code, _, body := doReq(t, c, http.MethodPost, "https://login.microsoftonline.com"+tt.code,
				"", "client_id=lab-client&scope=https%3A%2F%2Fmanagement.azure.com%2F.default", formHdr)
			if code != http.StatusOK {
				t.Fatalf("device status %d body %s", code, body)
			}
			var dev struct {
				UserCode        string `json:"user_code"`
				DeviceCode      string `json:"device_code"`
				VerificationURI string `json:"verification_uri"`
				Message         string `json:"message"`
				ExpiresIn       int    `json:"expires_in"`
				Interval        int    `json:"interval"`
			}
			if err := json.Unmarshal(body, &dev); err != nil {
				t.Fatal(err)
			}
			wantMsg := "To sign in, use a web browser to open the page https://microsoft.com/devicelogin and enter the code LABCODE1 to authenticate."
			if dev.UserCode != EntraUserCode || dev.DeviceCode != EntraDeviceCode || dev.VerificationURI != EntraVerificationURL || dev.Message != wantMsg || dev.ExpiresIn != 900 || dev.Interval != 5 {
				t.Fatalf("device %+v", dev)
			}

			poll := "client_id=lab-client&device_code=" + EntraDeviceCode + "&grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code"
			code, _, body = doReq(t, c, http.MethodPost, "https://login.microsoftonline.com"+tt.tok, "", poll, formHdr)
			assertOAuthErr(t, code, body, http.StatusBadRequest, "authorization_pending")

			if err := n.ApproveEntra(); err != nil {
				t.Fatal(err)
			}
			code, _, body = doReq(t, c, http.MethodPost, "https://login.microsoftonline.com"+tt.tok, "", poll, formHdr)
			if code != http.StatusOK {
				t.Fatalf("token status %d body %s", code, body)
			}
			var tok struct {
				AccessToken  string `json:"access_token"`
				RefreshToken string `json:"refresh_token"`
				TokenType    string `json:"token_type"`
				IDToken      string `json:"id_token"`
				ExpiresIn    int    `json:"expires_in"`
			}
			if err := json.Unmarshal(body, &tok); err != nil {
				t.Fatal(err)
			}
			if tok.AccessToken != DefaultEntraToken || tok.RefreshToken != DefaultEntraRefreshToken || tok.TokenType != "Bearer" || tok.ExpiresIn != 3600 {
				t.Fatalf("token %+v", tok)
			}
			claims := verifyIDToken(t, c, tok.IDToken)
			if claims["preferred_username"] != EntraAccount || claims["tid"] != EntraTenantID || claims["aud"] != "lab-client" {
				t.Fatalf("claims %#v", claims)
			}
		})
	}
}

func TestEntraDiscoveryAndRefresh(t *testing.T) {
	t.Parallel()
	n := start(t)
	c := n.Client()
	code, _, body := doReq(t, c, http.MethodGet, "https://login.microsoftonline.com/organizations/v2.0/.well-known/openid-configuration", "", "", nil)
	if code != http.StatusOK {
		t.Fatalf("openid status %d body %s", code, body)
	}
	var doc struct {
		TokenEndpoint string `json:"token_endpoint"`
		Device        string `json:"device_authorization_endpoint"`
		JWKS          string `json:"jwks_uri"`
		Issuer        string `json:"issuer"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.TokenEndpoint != "https://login.microsoftonline.com/organizations/oauth2/v2.0/token" ||
		doc.Device != "https://login.microsoftonline.com/organizations/oauth2/v2.0/devicecode" ||
		doc.JWKS != "https://login.microsoftonline.com/organizations/discovery/v2.0/keys" ||
		doc.Issuer != "https://login.microsoftonline.com/organizations/v2.0" {
		t.Fatalf("discovery %+v", doc)
	}

	formHdr := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	code, _, body = doReq(t, c, http.MethodPost, doc.TokenEndpoint, "", "grant_type=refresh_token&refresh_token="+DefaultEntraRefreshToken+"&client_id=lab-client", formHdr)
	if code != http.StatusOK || !strings.Contains(string(body), DefaultEntraToken) {
		t.Fatalf("refresh status %d body %s", code, body)
	}
	code, _, body = doReq(t, c, http.MethodPost, doc.TokenEndpoint, "", "grant_type=refresh_token&refresh_token=nope&client_id=lab-client", formHdr)
	assertOAuthErr(t, code, body, http.StatusBadRequest, "invalid_grant")

	code, _, body = doReq(t, c, http.MethodPost, doc.Device, "", "", formHdr)
	assertOAuthErr(t, code, body, http.StatusBadRequest, "invalid_request")

	code, _, body = doReq(t, c, http.MethodPost, doc.TokenEndpoint, "", "grant_type=client_credentials&client_id=lab-client", formHdr)
	assertOAuthErr(t, code, body, http.StatusBadRequest, "unsupported_grant_type")

	// JSON body is accepted too.
	code, _, body = doReq(t, c, http.MethodPost, doc.Device, "", `{"client_id":"lab-client"}`, map[string]string{"Content-Type": "application/json"})
	if code != http.StatusOK || !strings.Contains(string(body), EntraUserCode) {
		t.Fatalf("json device status %d body %s", code, body)
	}
}

func verifyIDToken(t *testing.T, c *http.Client, token string) map[string]any {
	t.Helper()
	code, _, body := doReq(t, c, http.MethodGet, "https://login.microsoftonline.com/organizations/discovery/v2.0/keys", "", "", nil)
	if code != http.StatusOK {
		t.Fatalf("jwks status %d body %s", code, body)
	}
	var jwks struct {
		Keys []struct {
			Kty string `json:"kty"`
			Crv string `json:"crv"`
			Kid string `json:"kid"`
			X   string `json:"x"`
			Y   string `json:"y"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(body, &jwks); err != nil {
		t.Fatal(err)
	}
	if len(jwks.Keys) != 1 || jwks.Keys[0].Kid != "lab" || jwks.Keys[0].Crv != "P-256" {
		t.Fatalf("jwks %+v", jwks.Keys)
	}
	x, err := base64.RawURLEncoding.DecodeString(jwks.Keys[0].X)
	if err != nil {
		t.Fatal(err)
	}
	y, err := base64.RawURLEncoding.DecodeString(jwks.Keys[0].Y)
	if err != nil {
		t.Fatal(err)
	}
	pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token %q", token)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		t.Fatalf("sig: %v len %d", err, len(sig))
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(pub, sum[:], r, s) {
		t.Fatal("id_token signature did not verify")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	return claims
}
