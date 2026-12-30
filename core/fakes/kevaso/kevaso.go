//go:build fakes

// Package kevaso is a stand-in Kevaso cluster for tests: the sign-in of kvo
// login (an invite code, PKCE, tokens that rotate), who a person is, a few
// silos and a host, a watch, exec over an upgraded connection, and an
// administrator's users and invites. It answers as much as the Kevaso plugins
// and the plain commands of kvo and kvoadm ask for.
package kevaso

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"math/big"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

const adminGroup = "kevaso:cluster-admins"

// Server is one cluster with one control plane.
type Server struct {
	// Hook, when set, may answer a request to /apis/ itself. It is set
	// before the first request.
	Hook func(w http.ResponseWriter, r *http.Request) bool

	ca    []byte // PEM
	caKey *ecdsa.PrivateKey
	tls   tls.Certificate
	ln    net.Listener
	srv   *http.Server

	mu       sync.Mutex
	invites  map[string]person
	people   map[string]*Person
	bindings map[string]Binding // by kind and name, "clusterrolebindings/ann"
	codes    map[string]grant
	sessions map[string]*session // by refresh token
	access   map[string]access
	ttl      time.Duration
	requests []Request
	watches  int
	broken   bool
	inviting string
	certs    map[string]*Certificate // by serial
}

// Certificate is one that SignUser made.
type Certificate struct {
	Name        string
	Used, Ended bool
}

// Request is one the server got.
type Request struct {
	Method, Path, Proto string
	Cert                string // the user of the client certificate, if any
	Header              http.Header
}

// Person is a user as GET /admin/users has them.
type Person struct {
	Name     string    `json:"name"`
	Groups   []string  `json:"groups,omitempty"`
	Disabled bool      `json:"disabled,omitempty"`
	Created  time.Time `json:"created"`
}

// Binding gives a user a role.
type Binding struct{ User, Role string }

type person struct {
	name  string
	admin bool
}

type grant struct {
	person
	challenge, redirect string
}

type session struct {
	person
	prev  string
	ended bool
}

type access struct {
	s       *session
	expires time.Time
}

// Start serves a cluster on a loopback port. Its certificate is for hosts,
// names or addresses, and for 127.0.0.1.
func Start(hosts ...string) (*Server, error) {
	s := newServer()
	var err error
	if s.tls, err = s.certificates(append(hosts, "127.0.0.1")); err != nil {
		return nil, err
	}
	return s, s.serve()
}

// State is a cluster at one moment: its certificate and who is signed in.
type State struct {
	CA, CAKey, Cert, Key []byte
	SignIns              []SignIn
}

// SignIn is one person's, with an access token when there is one.
type SignIn struct {
	Name, Refresh, Access string
	Admin                 bool
	Expires               time.Time
}

// State is what Resume takes.
func (s *Server) State() (State, error) {
	key, err := x509.MarshalPKCS8PrivateKey(s.tls.PrivateKey)
	if err != nil {
		return State{}, err
	}
	caKey, err := x509.MarshalPKCS8PrivateKey(s.caKey)
	if err != nil {
		return State{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := State{CA: s.ca, CAKey: caKey, Cert: s.tls.Certificate[0], Key: key}
	for refresh, ses := range s.sessions {
		if ses.ended {
			continue
		}
		in := SignIn{Name: ses.name, Admin: ses.admin, Refresh: refresh}
		for token, a := range s.access {
			if a.s == ses && a.expires.After(in.Expires) {
				in.Access, in.Expires = token, a.expires
			}
		}
		st.SignIns = append(st.SignIns, in)
	}
	return st, nil
}

// Resume serves the cluster of an earlier State, on another port.
func Resume(st State) (*Server, error) {
	key, err := x509.ParsePKCS8PrivateKey(st.Key)
	if err != nil {
		return nil, err
	}
	caKey, err := x509.ParsePKCS8PrivateKey(st.CAKey)
	if err != nil {
		return nil, err
	}
	s := newServer()
	s.caKey, _ = caKey.(*ecdsa.PrivateKey)
	s.ca, s.tls = st.CA, tls.Certificate{Certificate: [][]byte{st.Cert}, PrivateKey: key}
	for _, in := range st.SignIns {
		ses := &session{person: person{in.Name, in.Admin}}
		s.sessions[in.Refresh] = ses
		if in.Access != "" {
			s.access[in.Access] = access{ses, in.Expires}
		}
	}
	return s, s.serve()
}

func newServer() *Server {
	return &Server{invites: map[string]person{}, people: map[string]*Person{}, bindings: map[string]Binding{}, codes: map[string]grant{}, sessions: map[string]*session{}, access: map[string]access{}, certs: map[string]*Certificate{}, ttl: 15 * time.Minute}
}

func (s *Server) serve() error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	s.ln = ln
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ca.crt", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(s.ca) })
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") })
	mux.HandleFunc("POST /oidc/login", s.login)
	mux.HandleFunc("POST /oidc/token", s.token)
	mux.HandleFunc("POST /oidc/revoke", s.revoke)
	mux.HandleFunc("GET /auth/whoami", s.signedIn(func(w http.ResponseWriter, _ *http.Request, p person) {
		groups := []string{"kevaso:authenticated"}
		if p.admin {
			groups = append(groups, adminGroup)
		}
		reply(w, http.StatusOK, map[string]any{"type": "user", "name": p.name, "groups": groups})
	}))
	mux.HandleFunc("GET /auth/can-i", s.signedIn(func(w http.ResponseWriter, r *http.Request, p person) {
		admins := slices.Contains([]string{"invites", "jointokens", "clusterrolebindings"}, r.URL.Query().Get("resource"))
		reply(w, http.StatusOK, map[string]any{"allowed": p.admin || !admins, "reason": "fake"})
	}))
	// As on a real one, whoever is signed in is let in here.
	mux.HandleFunc("POST /renew", s.signedIn(func(w http.ResponseWriter, _ *http.Request, _ person) {
		reply(w, http.StatusOK, map[string]string{"certificate": "a certificate"})
	}))
	admins := func(pattern string, h http.HandlerFunc) { mux.HandleFunc(pattern, s.admins(h)) }
	admins("GET /admin/users", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, http.StatusOK, map[string]any{"items": s.users()})
	})
	admins("POST /admin/users/{name}/disable", func(w http.ResponseWriter, r *http.Request) {
		if !slices.ContainsFunc(s.users(), func(p Person) bool { return p.Name == r.PathValue("name") }) {
			reply(w, http.StatusNotFound, map[string]any{"code": 404, "reason": "NotFound", "message": "no such user"})
			return
		}
		s.end(r.PathValue("name"))
		s.AddUser(r.PathValue("name"), true)
		reply(w, http.StatusOK, map[string]string{"user": r.PathValue("name"), "status": "disabled"})
	})
	admins("POST /admin/invites", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		mode := s.inviting
		s.mu.Unlock()
		if mode == "refused" {
			reply(w, http.StatusForbidden, map[string]any{"code": 403, "reason": "Forbidden", "message": "not now"})
			return
		}
		if mode == "cut" {
			panic(http.ErrAbortHandler)
		}
		var req struct {
			User   string
			Groups []string
			TTL    string
		}
		if json.NewDecoder(r.Body).Decode(&req) != nil || req.User == "" {
			reply(w, http.StatusBadRequest, map[string]any{"code": 400, "reason": "BadRequest", "message": "no user"})
			return
		}
		ttl := 15 * time.Minute
		if req.TTL != "" {
			var err error
			if ttl, err = time.ParseDuration(req.TTL); err != nil {
				reply(w, http.StatusBadRequest, map[string]any{"code": 400, "reason": "BadRequest", "message": "ttl must be a duration"})
				return
			}
		}
		// The user is there, and enabled, from now on.
		s.AddUser(req.User, false, req.Groups...)
		reply(w, http.StatusOK, map[string]any{"user": req.User, "code": s.Invite(req.User, slices.Contains(req.Groups, adminGroup)), "expires": time.Now().Add(ttl), "caFingerprint": s.Fingerprint()})
	})
	mux.HandleFunc("/apis/", s.signedIn(s.apis))
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(s.ca)
	s.srv = &http.Server{ErrorLog: log.New(io.Discard, "", 0), TLSConfig: &tls.Config{Certificates: []tls.Certificate{s.tls}, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: pool, MinVersion: tls.VersionTLS13},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s.mu.Lock()
			s.requests = append(s.requests, Request{r.Method, r.URL.RequestURI(), r.Proto, certUser(r), r.Header.Clone()})
			s.mu.Unlock()
			mux.ServeHTTP(w, r)
		})}
	go func() { _ = s.srv.ServeTLS(s.ln, "", "") }()
	return nil
}

// Close ends the server and its connections.
func (s *Server) Close() error { return s.srv.Close() }

// Addr is where it listens, 127.0.0.1:PORT.
func (s *Server) Addr() string { return s.ln.Addr().String() }

// Login is the line an administrator sends, for servers given as host:port.
func (s *Server) Login(servers ...string) string {
	return "kvo login https://" + strings.Join(servers, ",https://") + " --ca " + s.Fingerprint()
}

// CA is the cluster's CA certificate, PEM.
func (s *Server) CA() []byte { return s.ca }

// Fingerprint is the CA's, sha256:….
func (s *Server) Fingerprint() string {
	block, _ := pem.Decode(s.ca)
	sum := sha256.Sum256(block.Bytes)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Invite makes a one-time code for a person.
func (s *Server) Invite(name string, admin bool) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	code := "kvi_" + random()
	s.invites[code] = person{name, admin}
	return code
}

// AddUser makes a user, or switches one on or off. An existing one's groups
// change only when some are given.
func (s *Server) AddUser(name string, disabled bool, groups ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.people[name]
	if p == nil {
		p = &Person{Name: name, Created: time.Now()}
		s.people[name] = p
	}
	if p.Disabled = disabled; len(groups) > 0 {
		p.Groups = groups
	}
}

// People are the users there are, those who were made or invited by request.
func (s *Server) People() []Person {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Person{}
	for _, p := range s.people {
		out = append(out, *p)
	}
	return out
}

// Bind gives a user a role, through a binding of the kind clusterrolebindings
// or rolebindings.
func (s *Server) Bind(kind, name, user, role string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bindings[kind+"/"+name] = Binding{user, role}
}

// Bindings are those there are, by kind and name.
func (s *Server) Bindings() map[string]Binding {
	s.mu.Lock()
	defer s.mu.Unlock()
	return maps.Clone(s.bindings)
}

// Invites are the codes that nobody used yet.
func (s *Server) Invites() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Collect(maps.Keys(s.invites))
}

// BreakLogins makes every sign-in with an invite code fail, or work again.
func (s *Server) BreakLogins(broken bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.broken = broken
}

// Inviting is how requests for invites go: "" well, "refused", or "cut" without
// an answer.
func (s *Server) Inviting(how string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.inviting = how
}

// SetTTL is how long access tokens are good for, from the next one on.
func (s *Server) SetTTL(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ttl = d
}

// Promote makes everyone who is signed in an administrator, or a plain user.
func (s *Server) Promote(admin bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, ses := range s.sessions {
		ses.admin = admin
	}
}

// end ends the sign-ins of one person.
func (s *Server) end(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, ses := range s.sessions {
		if ses.name == name {
			ses.ended = true
		}
	}
}

// users are the people with a sign-in or an invite, as GET /admin/users has
// them.
func (s *Server) users() []Person {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Person{}
	for _, p := range s.people {
		out = append(out, *p)
	}
	for _, ses := range s.sessions {
		if !slices.ContainsFunc(out, func(p Person) bool { return p.Name == ses.name }) {
			out = append(out, Person{Name: ses.name, Created: time.Now()})
		}
	}
	return out
}

// rbac answers for roles and bindings. Only administrators get here.
func (s *Server) rbac(w http.ResponseWriter, r *http.Request) {
	kind, name, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/apis/kevaso/v1/"), "/")
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case kind == "clusterroles" && r.Method == http.MethodGet && slices.Contains([]string{"viewer", "editor", "admin", "cluster-admin"}, name):
		reply(w, http.StatusOK, map[string]any{"apiVersion": "kevaso/v1", "kind": "ClusterRole", "metadata": map[string]any{"name": name, "labels": map[string]string{"kevaso.com/builtin": "true"}}})
	case kind != "clusterroles" && r.Method == http.MethodGet && name == "":
		items := []any{}
		for key, b := range s.bindings {
			if n, ok := strings.CutPrefix(key, kind+"/"); ok {
				items = append(items, map[string]any{"metadata": map[string]string{"name": n}, "roleRef": map[string]string{"kind": "ClusterRole", "name": b.Role}, "subjects": []any{map[string]string{"kind": "User", "name": b.User}}})
			}
		}
		reply(w, http.StatusOK, map[string]any{"apiVersion": "kevaso/v1", "items": items})
	case kind == "clusterrolebindings" && r.Method == http.MethodPost && name == "":
		var in struct {
			APIVersion, Kind string
			Metadata         struct{ Name string }
			RoleRef          struct{ Kind, Name string }
			Subjects         []struct{ Kind, Name string }
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil || in.APIVersion != "kevaso/v1" || in.Kind != "ClusterRoleBinding" || in.Metadata.Name == "" || in.RoleRef.Kind != "ClusterRole" || len(in.Subjects) != 1 || in.Subjects[0].Kind != "User" {
			reply(w, http.StatusBadRequest, map[string]any{"code": 400, "reason": "BadRequest", "message": "not a binding"})
			return
		}
		if _, there := s.bindings[kind+"/"+in.Metadata.Name]; there {
			reply(w, http.StatusConflict, map[string]any{"code": 409, "reason": "AlreadyExists", "message": "it exists"})
			return
		}
		s.bindings[kind+"/"+in.Metadata.Name] = Binding{in.Subjects[0].Name, in.RoleRef.Name}
		reply(w, http.StatusCreated, in)
	case kind == "clusterrolebindings" && r.Method == http.MethodDelete && name != "":
		if _, there := s.bindings[kind+"/"+name]; !there {
			reply(w, http.StatusNotFound, map[string]any{"code": 404, "reason": "NotFound", "message": "not found"})
			return
		}
		delete(s.bindings, kind+"/"+name)
		reply(w, http.StatusOK, map[string]any{})
	default:
		reply(w, http.StatusNotFound, map[string]any{"code": 404, "reason": "NotFound", "message": "not found: " + r.URL.Path})
	}
}

// EndSessions ends every sign-in, as disabling the users does.
func (s *Server) EndSessions() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, ses := range s.sessions {
		ses.ended = true
	}
}

// Sessions is how many sign-ins have not ended.
func (s *Server) Sessions() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, ses := range s.sessions {
		if !ses.ended {
			n++
		}
	}
	return n
}

// Secrets are the tokens given out so far.
func (s *Server) Secrets() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for t := range s.access {
		out = append(out, t)
	}
	for t, ses := range s.sessions {
		out = append(out, t)
		if ses.prev != "" {
			out = append(out, ses.prev)
		}
	}
	return out
}

// Requests are those the server got so far.
func (s *Server) Requests() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.requests)
}

// Watches is how many watches and streams are open.
func (s *Server) Watches() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.watches
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	invite := r.PostFormValue("invite")
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.broken {
		http.Error(w, "broken", http.StatusInternalServerError)
		return
	}
	p, ok := s.invites[invite]
	if !ok {
		http.Error(w, "invite code is not valid", http.StatusUnauthorized)
		return
	}
	delete(s.invites, invite)
	if who := s.people[p.name]; who != nil && who.Disabled {
		http.Error(w, "invite code is not valid", http.StatusUnauthorized)
		return
	}
	code := random()
	s.codes[code] = grant{p, r.PostFormValue("code_challenge"), r.PostFormValue("redirect_uri")}
	http.Redirect(w, r, r.PostFormValue("redirect_uri")+"?code="+code+"&state="+r.PostFormValue("state"), http.StatusFound)
}

func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	bad := func(why string) {
		reply(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant", "error_description": why})
	}
	form := func(k string) string { return r.PostFormValue(k) }
	s.mu.Lock()
	defer s.mu.Unlock()
	var ses *session
	switch form("grant_type") {
	case "authorization_code":
		g, ok := s.codes[form("code")]
		delete(s.codes, form("code"))
		sum := sha256.Sum256([]byte(form("code_verifier")))
		if !ok || g.redirect != form("redirect_uri") || g.challenge != base64.RawURLEncoding.EncodeToString(sum[:]) {
			bad("unknown code")
			return
		}
		ses = &session{person: g.person}
	case "refresh_token":
		old := form("refresh_token")
		for _, x := range s.sessions {
			if x.prev == old && !x.ended {
				bad("refresh raced with another; try again")
				return
			}
		}
		ses = s.sessions[old]
		if ses == nil || ses.ended {
			bad("session ended; run kvo login again")
			return
		}
		delete(s.sessions, old)
		ses.prev = old
	}
	if ses == nil || form("client_id") != "kvo" {
		bad("not a kvo request")
		return
	}
	a, refresh := "kva_"+random(), "kvr_"+random()
	s.sessions[refresh] = ses
	s.access[a] = access{ses, time.Now().Add(s.ttl)}
	reply(w, http.StatusOK, map[string]any{"access_token": a, "refresh_token": refresh, "token_type": "Bearer", "expires_in": int(s.ttl / time.Second)})
}

func (s *Server) revoke(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ses := s.sessions[r.PostFormValue("token")]; ses != nil {
		ses.ended = true
	}
}

func (s *Server) signedIn(next func(http.ResponseWriter, *http.Request, person)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		a, ok := s.access[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
		ok = ok && !a.s.ended && time.Now().Before(a.expires)
		var p person
		if ok {
			p = a.s.person
			for key, b := range s.bindings {
				p.admin = p.admin || strings.HasPrefix(key, "clusterrolebindings/") && b == Binding{p.name, "cluster-admin"}
			}
		}
		s.mu.Unlock()
		if !ok {
			reply(w, http.StatusUnauthorized, map[string]any{"code": 401, "reason": "Unauthorized", "message": "not signed in"})
			return
		}
		next(w, r, p)
	}
}

// admins lets only administrators in.
func (s *Server) admins(next http.HandlerFunc) http.HandlerFunc {
	token := s.signedIn(func(w http.ResponseWriter, r *http.Request, p person) {
		if !p.admin {
			reply(w, http.StatusForbidden, map[string]any{"code": 403, "reason": "Forbidden", "message": "only a cluster-admin may do that"})
			return
		}
		next(w, r)
	})
	return func(w http.ResponseWriter, r *http.Request) {
		if certUser(r) == "" {
			token(w, r)
			return
		}
		s.mu.Lock()
		c := s.certs[r.TLS.PeerCertificates[0].SerialNumber.String()]
		ok := c != nil && !c.Ended
		if ok {
			c.Used = true
		}
		s.mu.Unlock()
		if !ok {
			reply(w, http.StatusUnauthorized, map[string]any{"code": 401, "reason": "UserCertReplaced", "message": "no longer accepted"})
			return
		}
		next(w, r)
	}
}

func certUser(r *http.Request) string {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return ""
	}
	return strings.TrimPrefix(r.TLS.PeerCertificates[0].Subject.CommonName, "user:")
}

// SignUser is kevasod admin sign-user: an administrator's certificate for the
// key of a request. With replace the earlier ones of that name end.
func (s *Server) SignUser(name string, csrPEM []byte, replace bool) ([]byte, error) {
	block, _ := pem.Decode(csrPEM)
	if block == nil {
		return nil, errors.New("not a request")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, err
	}
	caBlock, _ := pem.Decode(s.ca)
	ca, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "user:" + name},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(30 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, ca, csr.PublicKey, s.caKey)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.certs {
		c.Ended = c.Ended || replace && c.Name == name
	}
	s.certs[serial.String()] = &Certificate{Name: name}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

// Certificates are those SignUser made.
func (s *Server) Certificates() []Certificate {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Certificate{}
	for _, c := range s.certs {
		out = append(out, *c)
	}
	return out
}

func host(name string) map[string]any {
	return map[string]any{"apiVersion": "kevaso/v1", "kind": "Host", "metadata": map[string]any{"name": name, "resourceVersion": "1"},
		"spec": map[string]any{"internalIP": "192.0.2.9", "components": map[string]any{"worker": map[string]any{}}}}
}

func silo(name string) map[string]any {
	return map[string]any{"apiVersion": "kevaso/v1", "kind": "Silo", "metadata": map[string]any{"name": name, "namespace": "demo", "resourceVersion": "1"},
		"spec": map[string]any{"image": "lab"}, "status": map[string]any{"phase": "Running"}}
}

var rbacRE = regexp.MustCompile(`^/apis/kevaso/v1/(clusterroles|clusterrolebindings|rolebindings)(/|$)`)

func (s *Server) apis(w http.ResponseWriter, r *http.Request, p person) {
	if s.Hook != nil && s.Hook(w, r) {
		return
	}
	switch {
	case p.admin && rbacRE.MatchString(r.URL.Path):
		s.rbac(w, r)
	case strings.EqualFold(r.Header.Get("Upgrade"), "kevaso-exec"):
		s.exec(w, r)
	case r.URL.Query().Get("watch") == "true":
		s.open(1)
		defer s.open(-1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"type": "ADDED", "object": silo("web")})
		_ = http.NewResponseController(w).Flush()
		<-r.Context().Done()
	case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/silos"):
		reply(w, http.StatusOK, map[string]any{"apiVersion": "kevaso/v1", "kind": "SiloList", "metadata": map[string]any{"resourceVersion": "1"}, "items": []any{silo("web")}})
	case !p.admin && strings.HasPrefix(r.URL.Path, "/apis/kevaso/v1/hosts"):
		reply(w, http.StatusForbidden, map[string]any{"code": 403, "reason": "Forbidden", "message": "no role lets " + p.name + " list hosts"})
	case r.Method == http.MethodGet && r.URL.Path == "/apis/kevaso/v1/hosts":
		reply(w, http.StatusOK, map[string]any{"apiVersion": "kevaso/v1", "kind": "HostList", "metadata": map[string]any{"resourceVersion": "1"}, "items": []any{host("home1")}})
	case r.Method == http.MethodGet:
		reply(w, http.StatusNotFound, map[string]any{"code": 404, "reason": "NotFound", "message": "not found: " + r.URL.Path})
	default:
		body, _ := io.ReadAll(r.Body)
		reply(w, http.StatusOK, map[string]any{"method": r.Method, "path": r.URL.Path, "body": string(body)})
	}
}

func (s *Server) open(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.watches += n
}

// exec answers with what it reads: every stdin frame as a stdout frame, and
// exit code 7 when stdin is closed.
func (s *Server) exec(w http.ResponseWriter, r *http.Request) {
	_, _ = io.Copy(io.Discard, r.Body)
	c, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer c.Close()
	s.open(1)
	defer s.open(-1)
	_, _ = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: kevaso-exec\r\n\r\n")
	const stdin, stdout, closed, exit = 1, 2, 4, 5
	for {
		var hdr [5]byte
		if _, err := io.ReadFull(rw, hdr[:]); err != nil {
			return
		}
		body := make([]byte, binary.BigEndian.Uint32(hdr[1:]))
		if _, err := io.ReadFull(rw, body); err != nil {
			return
		}
		switch hdr[0] {
		case stdin:
			hdr[0] = stdout
			_, _ = c.Write(append(hdr[:], body...))
		case closed:
			_, _ = c.Write([]byte{exit, 0, 0, 0, 4, 0, 0, 0, 7})
			return
		}
	}
}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func random() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *Server) certificates(hosts []string) (tls.Certificate, error) {
	var none tls.Certificate
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return none, err
	}
	from, to := time.Now().Add(-time.Hour), time.Now().AddDate(1, 0, 0)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "kevaso-ca"}, NotBefore: from, NotAfter: to,
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		return none, err
	}
	s.caKey = caKey
	s.ca = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return none, err
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "kevaso"}, NotBefore: from, NotAfter: to,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			leaf.IPAddresses = append(leaf.IPAddresses, ip)
		} else {
			leaf.DNSNames = append(leaf.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
	if err != nil {
		return none, fmt.Errorf("fake kevaso: %w", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}
