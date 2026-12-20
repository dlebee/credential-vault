//go:build fakes

package internet

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func writeJSON(w http.ResponseWriter, code int, v any) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(buf.Bytes())
}

func writeForm(w http.ResponseWriter, code int, v url.Values) {
	w.Header().Set("Content-Type", "application/x-www-form-urlencoded")
	w.WriteHeader(code)
	_, _ = io.WriteString(w, v.Encode())
}

func wantsJSON(r *http.Request) bool {
	acc := r.Header.Get("Accept")
	return strings.Contains(acc, "application/json") || strings.Contains(acc, "+json")
}

// readParams reads a JSON object or an HTML form into a string map.
// Numbers become their decimal text. A body that is not either is an error.
func readParams(w http.ResponseWriter, r *http.Request) (map[string]string, error) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	ct := r.Header.Get("Content-Type")
	if strings.Contains(ct, "application/json") {
		var raw map[string]any
		dec := json.NewDecoder(r.Body)
		if err := dec.Decode(&raw); err != nil {
			return nil, fmt.Errorf("internet: read json body: %w", err)
		}
		out := make(map[string]string, len(raw))
		for k, v := range raw {
			out[k] = scalarString(v)
		}
		return out, nil
	}
	if err := r.ParseForm(); err != nil {
		return nil, fmt.Errorf("internet: read form body: %w", err)
	}
	out := make(map[string]string, len(r.PostForm))
	for k, vs := range r.PostForm {
		if len(vs) > 0 {
			out[k] = vs[0]
		}
	}
	return out, nil
}

func scalarString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		if t {
			return "true"
		}
		return "false"
	case nil:
		return ""
	default:
		return fmt.Sprint(t)
	}
}

func tokenMatches(r *http.Request, want string) bool {
	if want == "" {
		return false
	}
	scheme, rest, found := strings.Cut(r.Header.Get("Authorization"), " ")
	if !found {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(scheme)) {
	case "bearer", "token":
		return strings.TrimSpace(rest) == want
	case "basic":
		_, pass, ok := r.BasicAuth()
		return ok && pass == want
	default:
		return false
	}
}

func writeUnauthorized(w http.ResponseWriter, service string) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="fake-internet"`)
	switch service {
	case ServiceGitHub:
		writeJSON(w, http.StatusUnauthorized, map[string]string{
			"message":           "Bad credentials",
			"documentation_url": "https://docs.github.com/rest",
		})
	case ServiceARM:
		w.Header().Set("WWW-Authenticate", `Bearer authorization_uri="https://login.microsoftonline.com/"`)
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"error": map[string]string{
				"code":    "AuthenticationFailed",
				"message": "Authentication failed.",
			},
		})
	case ServiceAKS:
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"kind":       "Status",
			"apiVersion": "v1",
			"status":     "Failure",
			"message":    "Unauthorized",
			"reason":     "Unauthorized",
			"code":       http.StatusUnauthorized,
		})
	case ServiceDigitalOcean:
		writeJSON(w, http.StatusUnauthorized, map[string]string{
			"id":      "unauthorized",
			"message": "Unable to authenticate you.",
		})
	case ServiceLinode:
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"errors": []map[string]string{{"reason": "Invalid Token"}},
		})
	default:
		writeJSON(w, http.StatusUnauthorized, map[string]string{
			"error":             "invalid_token",
			"error_description": "unauthorized",
		})
	}
}

func writeGitUnauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Basic realm="GitHub"`)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = io.WriteString(w, "unauthorized\n")
}

func (n *Internet) allow(w http.ResponseWriter, r *http.Request, service, token string) bool {
	if n.rejected(service) || !tokenMatches(r, token) {
		writeUnauthorized(w, service)
		return false
	}
	return true
}

func (n *Internet) wait(r *http.Request, service string) bool {
	d := n.delayFor(service)
	if d <= 0 {
		return r.Context().Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return r.Context().Err() == nil
	case <-r.Context().Done():
		return false
	}
}

func (n *Internet) wrap(service string, h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !n.wait(r, service) {
			return
		}
		h(w, r)
	})
}

func drain(r *http.Request) {
	if r.Body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
}

func armNotFound(w http.ResponseWriter, message string) {
	writeJSON(w, http.StatusNotFound, map[string]any{
		"error": map[string]string{
			"code":    "ResourceNotFound",
			"message": message,
		},
	})
}
