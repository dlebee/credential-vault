package mcp

import (
	"context"
	"strconv"
	"time"
)

const (
	// maxCalls is how many tool calls one connection may have in progress.
	maxCalls = 8
	// preAuthLineBytes bounds what is read from a connection that is refused.
	preAuthLineBytes = 64 << 10
	// preAuthLines is how many messages a refused connection may send
	// before it is closed without an answer.
	preAuthLines = 8

	// promptFailures is how many approvals in a row a pairing may have
	// refused or left unanswered before its requests are paused.
	promptFailures = 3
	// promptPause is how long a paused pairing waits.
	promptPause = 10 * time.Minute

	// wrongCodeLimit is how many wrong pairing codes are answered at once.
	// After that, one code is checked every wrongCodeDelay.
	wrongCodeLimit = 20
	wrongCodeDelay = 3 * time.Second
	// wrongCodeQueue is the longest a connection waits for its code to be
	// checked. A longer queue refuses the connection unchecked.
	wrongCodeQueue = 30 * time.Second
	// wrongCodeForget is how long after the last wrong code the count starts over.
	wrongCodeForget = 10 * time.Minute

	// callRepeatGap is how long repeats of the same read by the same
	// pairing are left out of the audit log.
	callRepeatGap = time.Minute

	defaultActivity = 20
	maxActivity     = 50
)

// Audit kinds the server records.
const (
	// AuditConnect is a paired app starting a session.
	AuditConnect = "mcp.connect"
	// AuditCall is one tool call and how it ended.
	AuditCall = "mcp.call"
	// AuditRefused is a connection with a pairing code nobody has.
	AuditRefused = "mcp.refused"
	// AuditPaused is a pairing paused after approvals it did not get.
	AuditPaused = "mcp.paused"
)

// Peer is what the transport knows about the other end of a connection.
type Peer struct {
	// PID is the process on the other end. Zero when unknown.
	PID int
}

// pairLimit is one pairing's approval state.
type pairLimit struct {
	prompting   bool
	failures    int
	pausedUntil time.Time
}

// beginPrompt claims the pairing's one approval prompt. gate is "" when
// the caller may ask, "busy" while another of the pairing's prompts is up,
// and "paused" (with until) after promptFailures prompts in a row that
// were refused, left unanswered or withdrawn. When gate is "", the caller
// reports how the prompt ended with done.
func (s *Server) beginPrompt(pair Pair) (gate string, until time.Time, done func(outcome string)) {
	s.limMu.Lock()
	defer s.limMu.Unlock()
	if s.limits == nil {
		s.limits = map[string]*pairLimit{}
	}
	l := s.limits[pair.ID]
	if l == nil {
		l = &pairLimit{}
		s.limits[pair.ID] = l
	}
	now := s.clock.Now()
	if now.Before(l.pausedUntil) {
		return "paused", l.pausedUntil, nil
	}
	if l.prompting {
		return "busy", time.Time{}, nil
	}
	l.prompting = true
	return "", time.Time{}, func(outcome string) {
		var paused time.Time
		s.limMu.Lock()
		l.prompting = false
		switch outcome {
		case "denied", "timeout", "cancelled":
			// A prompt the app withdrew was still shown: counting it
			// keeps an app from showing prompts without end.
			l.failures++
			if l.failures >= promptFailures {
				l.failures = 0
				l.pausedUntil = s.clock.Now().Add(promptPause)
				paused = l.pausedUntil
			}
		case "unlocked", "extended", "allowed":
			l.failures = 0
		}
		s.limMu.Unlock()
		if !paused.IsZero() {
			s.audit("", AuditPaused, pairFields(pair, map[string]string{"until": paused.UTC().Format(time.RFC3339)}))
		}
	}
}

func pausedMessage() string {
	return "your last " + strconv.Itoa(promptFailures) + " requests were not approved, so your requests are paused until the time in until; nothing was asked"
}

const busyMessage = "another approval you asked for is still waiting for the user; nothing was asked. Wait for its answer, then call again"

// codeTurn waits for this connection's turn to have its pairing code
// checked. It returns false when too many are waiting. Until
// wrongCodeLimit wrong codes have been seen there is no wait.
func (s *Server) codeTurn(ctx context.Context) bool {
	s.limMu.Lock()
	now := s.clock.Now()
	if s.wrongCodes > 0 && now.Sub(s.lastWrongCode) > wrongCodeForget {
		s.wrongCodes = 0
	}
	var wait time.Duration
	if s.wrongCodes >= wrongCodeLimit {
		if s.nextCode.Before(now) {
			s.nextCode = now
		}
		wait = s.nextCode.Sub(now)
		if wait > wrongCodeQueue {
			s.limMu.Unlock()
			return false
		}
		s.nextCode = s.nextCode.Add(wrongCodeDelay)
	}
	s.limMu.Unlock()
	if wait > 0 {
		s.sleep(ctx, wait)
	}
	return true
}

func (s *Server) wrongCode(peer Peer) {
	s.limMu.Lock()
	s.wrongCodes++
	s.lastWrongCode = s.clock.Now()
	s.limMu.Unlock()
	fields := map[string]string{}
	if peer.PID > 0 {
		fields["pid"] = strconv.Itoa(peer.PID)
	}
	s.audit("", AuditRefused, fields)
}

func sleepCtx(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
}

func (s *Server) audit(vault, kind string, fields map[string]string) {
	if s.engine != nil {
		s.engine.Audit(vault, kind, fields)
	}
}

// pairFields are extra with the pairing's id and name.
func pairFields(pair Pair, extra map[string]string) map[string]string {
	out := map[string]string{"pair": pair.ID, "app": pair.Name}
	for k, v := range extra {
		if v != "" {
			out[k] = v
		}
	}
	return out
}

// auditCall records one tool call: the tool, the vault and how it ended.
// Arguments other than the vault are never recorded. A call for a vault
// that exists goes to that vault's log, any other to the installation's.
func (s *Server) auditCall(ctx context.Context, pair Pair, tool string, args map[string]any, res any, err error) {
	t, known := toolByName(tool)
	if !known {
		tool = "unknown"
	}
	result := callResult(res, err)
	vault, _ := args["vault"].(string)
	if !vaultNameRE.MatchString(vault) {
		vault = ""
	}
	fields := map[string]string{"tool": tool, "result": result}
	log := ""
	if vault != "" {
		if list, lerr := s.engine.ListVaults(ctx); lerr == nil {
			for _, v := range list {
				if v.Name == vault {
					log = vault
				}
			}
		}
		if log == "" {
			fields["vault"] = vault
		}
	}
	if known && t.ReadOnly {
		key := pair.ID + "\x00" + tool + "\x00" + vault + "\x00" + result
		now := s.clock.Now()
		s.limMu.Lock()
		if s.repeats == nil {
			s.repeats = map[string]*callRepeat{}
		}
		for k, r := range s.repeats {
			if now.Sub(r.last) > 10*callRepeatGap {
				delete(s.repeats, k)
			}
		}
		r := s.repeats[key]
		if r == nil {
			r = &callRepeat{}
			s.repeats[key] = r
		} else if now.Sub(r.last) < callRepeatGap {
			r.skipped++
			s.limMu.Unlock()
			return
		}
		if r.skipped > 0 {
			fields["repeats"] = strconv.Itoa(r.skipped)
		}
		r.last, r.skipped = now, 0
		s.limMu.Unlock()
	}
	s.audit(log, AuditCall, pairFields(pair, fields))
}

type callRepeat struct {
	last    time.Time
	skipped int
}

// callResult is a tool call's outcome in one word: the tool's own result
// when it has one, "ok" for an answer without one, "refused" for an error.
func callResult(res any, err error) string {
	if err != nil {
		return "refused"
	}
	switch r := res.(type) {
	case unlockJSON:
		return r.Result
	case ruleJSON:
		return r.Result
	case map[string]any:
		if s, ok := r["result"].(string); ok && s != "" {
			return s
		}
	}
	return "ok"
}
