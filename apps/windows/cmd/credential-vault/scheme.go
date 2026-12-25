package main

import (
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// CSP is sent on every page response. The brief names this exact policy.
const CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'"

const (
	// The origin Wails gives every window on Windows.
	schemeName = "http"
	schemeHost = "wails.localhost"
	maxUIFile  = 32 << 20
)

// Asset is one scheme-handler response.
type Asset struct {
	Status  int
	MIME    string
	Body    []byte
	Headers map[string]string
}

func assetHeaders(mime string, n int) map[string]string {
	return map[string]string{
		"Content-Type":            mime,
		"Content-Length":          itoa(n),
		"Content-Security-Policy": CSP,
		"X-Content-Type-Options":  "nosniff",
		"Cache-Control":           "no-store",
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// ServeUI maps a page URL onto a file inside uiDir. Only http://wails.localhost
// is served. Path traversal, encoded dots, and any path that resolves
// outside uiDir after EvalSymlinks (files or directories) are 404.
func ServeUI(uiDir, rawURL string) Asset {
	deny := func(status int) Asset {
		body := []byte("not found\n")
		if status == 400 {
			body = []byte("bad request\n")
		}
		mime := "text/plain; charset=utf-8"
		return Asset{Status: status, MIME: mime, Body: body, Headers: assetHeaders(mime, len(body))}
	}
	if uiDir == "" || !filepath.IsAbs(uiDir) {
		return deny(404)
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return deny(400)
	}
	if !strings.EqualFold(u.Scheme, schemeName) {
		return deny(404)
	}
	if u.Host != schemeHost {
		return deny(404)
	}
	rel, ok := safeRel(u)
	if !ok {
		return deny(404)
	}
	root, err := filepath.EvalSymlinks(uiDir)
	if err != nil {
		return deny(404)
	}
	full := filepath.Join(root, filepath.FromSlash(rel))
	if !insideDir(root, full) {
		return deny(404)
	}
	resolved, err := filepath.EvalSymlinks(full)
	if err != nil {
		return deny(404)
	}
	if !insideDir(root, resolved) {
		return deny(404)
	}
	info, err := os.Lstat(resolved)
	if err != nil || !info.Mode().IsRegular() {
		return deny(404)
	}
	if info.Size() > maxUIFile {
		return deny(404)
	}
	body, err := os.ReadFile(resolved)
	if err != nil {
		return deny(404)
	}
	mime := mimeFor(rel)
	return Asset{Status: 200, MIME: mime, Body: body, Headers: assetHeaders(mime, len(body))}
}

func safeRel(u *url.URL) (string, bool) {
	p := u.EscapedPath()
	if p == "" || p == "/" {
		return "index.html", true
	}
	if strings.Contains(p, "\\") || strings.Contains(p, "\x00") {
		return "", false
	}
	decoded, err := url.PathUnescape(p)
	if err != nil {
		return "", false
	}
	if strings.Contains(decoded, "\x00") || strings.Contains(decoded, "\\") {
		return "", false
	}
	if !strings.HasPrefix(decoded, "/") {
		return "", false
	}
	cleaned := path.Clean(decoded)
	if cleaned == "/" || cleaned == "." {
		return "index.html", true
	}
	if !strings.HasPrefix(cleaned, "/") {
		return "", false
	}
	rel := strings.TrimPrefix(cleaned, "/")
	if rel == "" || rel == "." {
		return "index.html", true
	}
	for _, part := range strings.Split(rel, "/") {
		if part == "" || part == "." || part == ".." {
			return "", false
		}
	}
	if strings.HasSuffix(decoded, "/") {
		rel = path.Join(rel, "index.html")
	}
	return rel, true
}

func insideDir(root, full string) bool {
	root = filepath.Clean(root)
	full = filepath.Clean(full)
	sep := string(os.PathSeparator)
	return full == root || strings.HasPrefix(full, root+sep)
}

func mimeFor(name string) string {
	switch strings.ToLower(path.Ext(name)) {
	case ".html", ".htm":
		return "text/html; charset=utf-8"
	case ".js", ".mjs":
		return "text/javascript; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".json":
		return "application/json"
	case ".png":
		return "image/png"
	case ".jpg", ".jpeg":
		return "image/jpeg"
	case ".gif":
		return "image/gif"
	case ".svg":
		return "image/svg+xml"
	case ".webp":
		return "image/webp"
	case ".ico":
		return "image/x-icon"
	case ".woff":
		return "font/woff"
	case ".woff2":
		return "font/woff2"
	case ".ttf":
		return "font/ttf"
	case ".map":
		return "application/json"
	case ".txt":
		return "text/plain; charset=utf-8"
	case ".wasm":
		return "application/wasm"
	default:
		return "application/octet-stream"
	}
}
