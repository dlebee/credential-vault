package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// A kubeconfig user with an exec entry signs in with a command. kubed
// never runs one. It hands the entry and the cluster's address, as data,
// to the plugins in the vault that sign in for clusters, and one of them
// may answer that the sign-in is its own and give the token. Which
// commands exist, and what each needs, is those plugins' knowledge.
const callKubeCredential = "v1/kube-credential"

// signInExec is an exec entry as it goes to a provider plugin (the
// command's base name and the arguments as the file wrote them, never its
// env), and as a provider gives one back for kubectl in the vault's shell.
type signInExec struct {
	APIVersion string   `json:"apiVersion,omitempty"`
	Command    string   `json:"command"`
	Args       []string `json:"args"`
}

// credentialParams is the question. With Check the provider only says
// whether the sign-in is its own and acceptable, and fetches no token.
type credentialParams struct {
	Server string     `json:"server"`
	Exec   signInExec `json:"exec"`
	Check  bool       `json:"check,omitempty"`
}

// credentialAnswer is a provider's answer. Mine false: not its sign-in.
// Mine with Refused: its own, and why it gives no token. Otherwise Token
// and ExpiresAt (none for a Check), and Exec: the entry to write for
// kubectl in the vault's shell. Problem comes with a Check: acceptable,
// but a token cannot be had right now, and why.
type credentialAnswer struct {
	Mine      bool        `json:"mine"`
	Refused   string      `json:"refused,omitempty"`
	Problem   string      `json:"problem,omitempty"`
	Token     string      `json:"token,omitempty"`
	ExpiresAt string      `json:"expiresAt,omitempty"`
	Exec      *signInExec `json:"exec,omitempty"`
}

// signedBy is the provider that claimed a cluster's sign-in, with its
// answer.
type signedBy struct {
	Plugin string
	Title  string
	Answer credentialAnswer
}

var (
	// errNoSignIn refuses a kubeconfig whose sign-in command no plugin in
	// the vault claims.
	errNoSignIn = errors.New("its sign-in command is not one a plugin in this vault can do: add or update the plugin that signs in for this cluster")
	// errNoSignInAtUse is what a stored cluster answers then, with the
	// ways out.
	errNoSignInAtUse = errors.New("no plugin in this vault can sign in for this cluster: add or update the plugin that signs in for it, or remove this cluster")
)

// refusedSignIn is a provider's own reason for giving no token.
type refusedSignIn string

func (r refusedSignIn) Error() string { return string(r) }

// signIns asks provider plugins for cluster sign-ins and remembers, per
// cluster, the last reason one could not be had, for the tab's status.
type signIns struct {
	integ integrator
	now   func() time.Time

	mu       sync.Mutex
	problems map[string]problemNote
	checked  map[string]time.Time // when a cluster's provider was last asked to check
}

// problemNote is why a cluster's sign-in could not be had. A note a token
// ask left stays until a token is really got: a check, which fetches none,
// cannot tell that the sign-in works again. A look at the status asks for
// that token itself now and then, so the note does not wait for a request.
type problemNote struct {
	reason    string
	fromToken bool
}

// recheckEvery is how often, at most, a look at the status asks a
// cluster's provider again about a remembered problem: a check for a
// problem a check reported, a token for one a token ask left.
const recheckEvery = time.Minute

// ask finds the provider of k's sign-in. Only the plugins the supervisor
// lists as providers of the call are asked. When recorded, the plugin that
// claimed the cluster before, is among them, it alone is asked: also when
// it does not answer, so a provider that is stopped for a moment keeps its
// clusters. When it is not in the list (it was removed from the vault, or
// is being updated), or none is recorded, every listed provider is asked,
// and the caller records the one that claims the sign-in. A provider that
// gives a token comes before one that refuses, and a refusal before one
// that could not be reached.
func (s *signIns) ask(ctx context.Context, k kubeFile, check bool, recorded string) (signedBy, error) {
	none := errNoSignIn
	if !check {
		none = errNoSignInAtUse
	}
	if s == nil || s.integ == nil || k.Exec == nil {
		return signedBy{}, none
	}
	provs, err := s.integ.Providers(ctx, callKubeCredential)
	if err != nil {
		return signedBy{}, fmt.Errorf("could not ask the other plugins for this cluster's sign-in: %s", oneLine(err.Error()))
	}
	only := ""
	for _, p := range provs {
		if recorded != "" && p.Plugin == recorded {
			only = recorded
		}
	}
	params := credentialParams{
		Server: k.Server,
		Exec:   signInExec{APIVersion: k.Exec.APIVersion, Command: baseName(k.Exec.Command), Args: append([]string{}, k.Exec.Args...)},
		Check:  check,
	}
	var refused, failed error
	for _, p := range provs {
		if only != "" && p.Plugin != only {
			continue
		}
		title := p.Title
		if title == "" {
			title = p.Plugin
		}
		var ans credentialAnswer
		if err := s.integ.Call(ctx, p.Plugin, callKubeCredential, params, &ans); err != nil {
			if failed == nil {
				failed = fmt.Errorf("%s did not answer for this cluster's sign-in: %s", title, oneLine(err.Error()))
			}
			continue
		}
		if !ans.Mine {
			continue
		}
		if ans.Refused != "" {
			if refused == nil {
				refused = refusedSignIn(oneLine(ans.Refused))
			}
			continue
		}
		if !check && !usableToken(ans.Token) {
			if failed == nil {
				failed = fmt.Errorf("%s gave no token for this cluster", title)
			}
			continue
		}
		ans.Problem = oneLine(ans.Problem)
		ans.Exec = shellExec(ans.Exec)
		return signedBy{Plugin: p.Plugin, Title: title, Answer: ans}, nil
	}
	switch {
	case refused != nil:
		return signedBy{}, refused
	case failed != nil:
		return signedBy{}, failed
	}
	return signedBy{}, none
}

// noteToken remembers how a token ask for cluster ended: the reason it
// gave none, or "" when it gave one, which forgets every earlier problem.
func (s *signIns) noteToken(cluster, reason string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if reason == "" {
		delete(s.problems, cluster)
		return
	}
	if s.problems == nil {
		s.problems = map[string]problemNote{}
	}
	s.problems[cluster] = problemNote{reason: reason, fromToken: true}
}

// noteCheck remembers what a check said about cluster: the problem, or ""
// for none. It leaves a note of a token ask as it is.
func (s *signIns) noteCheck(cluster, reason string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.problems[cluster].fromToken {
		return
	}
	if reason == "" {
		delete(s.problems, cluster)
		return
	}
	if s.problems == nil {
		s.problems = map[string]problemNote{}
	}
	s.problems[cluster] = problemNote{reason: reason}
}

func (s *signIns) problem(cluster string) problemNote {
	if s == nil {
		return problemNote{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.problems[cluster]
}

// forget drops what is remembered about removed clusters.
func (s *signIns) forget(names []string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, n := range names {
		delete(s.problems, n)
		delete(s.checked, n)
	}
}

// due reports whether cluster's provider may be asked to check now, and
// counts the ask: at most one every recheckEvery, unless force.
func (s *signIns) due(cluster string, force bool) bool {
	if s == nil {
		return false
	}
	now := time.Now()
	if s.now != nil {
		now = s.now()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if last, ok := s.checked[cluster]; ok && !force && now.Sub(last) < recheckEvery {
		return false
	}
	if s.checked == nil {
		s.checked = map[string]time.Time{}
	}
	s.checked[cluster] = now
	return true
}

// signInProblem is one cluster whose sign-in cannot be had, for the
// status line.
type signInProblem struct {
	Cluster string `json:"cluster"`
	Reason  string `json:"reason"`
}

// checkSignIns looks at the stored clusters that sign in through a
// provider plugin and returns those with a remembered problem. It asks a
// provider (a check: no token is fetched) only for a cluster nobody has
// claimed yet, which is one stored by a version that ran the command
// itself, and for one whose problem a check reported; and for each of those
// at most once every recheckEvery, unless force. A problem a token ask left
// goes only when a token is got, so for such a cluster the look starts a
// token ask of its own (retrySignIn), with the same bound, and shows what
// is remembered now: the answer does not wait for the provider, and the
// next look shows how the ask ended. Nothing is asked for a cluster
// without a problem.
func (d *daemon) checkSignIns(ctx context.Context, force bool) []signInProblem {
	var out []signInProblem
	for _, c := range d.store.list() {
		if c.CertUnconfirmed {
			continue
		}
		meta, creds, err := d.store.get(c.Name)
		if err != nil || creds.Exec == nil {
			continue
		}
		note := d.signIns.problem(c.Name)
		if note.fromToken && meta.SignIn != "" {
			if d.signIns.due(c.Name, force) {
				d.retrySignIn(c.Name, meta.SignIn, creds)
			}
		} else if (meta.SignIn == "" || note.reason != "" && !note.fromToken) && d.signIns.due(c.Name, force) {
			got, err := d.signIns.ask(ctx, creds, true, meta.SignIn)
			if err != nil {
				reason := err.Error()
				if errors.Is(err, errNoSignIn) {
					reason = errNoSignInAtUse.Error()
				}
				d.signIns.noteCheck(c.Name, reason)
			} else {
				d.store.setSignIn(c.Name, creds, got.Plugin, got.Answer.Exec)
				d.signIns.noteCheck(c.Name, got.Answer.Problem)
			}
			note = d.signIns.problem(c.Name)
		}
		if note.reason != "" {
			out = append(out, signInProblem{Cluster: c.Name, Reason: note.reason})
		}
	}
	return out
}

// retrySignIn asks, in the background, for the token of a cluster whose
// last token ask failed, the way a request would: one ask per cluster at a
// time, at most maxExecRuns across clusters. A token that comes back is
// cached for the next request and the remembered problem goes; a refusal
// replaces it with the new reason.
func (d *daemon) retrySignIn(cluster, signedBy string, creds kubeFile) {
	if d.proxy == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), signInTimeout)
		defer cancel()
		_, _ = d.proxy.authorize(ctx, cluster, signedBy, creds)
	}()
}

// baseName is a command without its folders.
func baseName(command string) string {
	if i := strings.LastIndexAny(command, `/\`); i >= 0 {
		return command[i+1:]
	}
	return command
}

// maxReason keeps a provider's reason short enough for a status line.
const maxReason = 240

// oneLine is s as one short line of printable text: what a provider says
// is shown to the person and written to the log.
func oneLine(s string) string {
	s = strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)), " ")
	if r := []rune(s); len(r) > maxReason {
		s = string(r[:maxReason]) + "…"
	}
	return s
}

// usableToken reports whether t can be a bearer token: not empty, of a
// sane length, and with nothing that could break out of a header.
func usableToken(t string) bool {
	if t == "" || len(t) > 64<<10 {
		return false
	}
	for i := 0; i < len(t); i++ {
		if t[i] <= 0x20 || t[i] >= 0x7f {
			return false
		}
	}
	return true
}

// shellExec is a provider's exec entry for kubectl in the vault's shell,
// or nil when it gave none that can be written. kubed keeps it as the
// provider gave it and never runs it.
func shellExec(e *signInExec) *signInExec {
	if e == nil || e.Command == "" || len(e.Command) > 256 || len(e.Args) > 64 || hasControl(e.Command) || hasControl(e.APIVersion) {
		return nil
	}
	for _, a := range e.Args {
		if len(a) > 1024 || hasControl(a) {
			return nil
		}
	}
	out := &signInExec{APIVersion: e.APIVersion, Command: e.Command, Args: append([]string{}, e.Args...)}
	if out.APIVersion == "" || len(out.APIVersion) > 64 {
		out.APIVersion = "client.authentication.k8s.io/v1beta1"
	}
	return out
}

func hasControl(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
}
