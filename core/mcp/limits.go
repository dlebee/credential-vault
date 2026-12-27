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
	// After that, the answer to each wrong code waits wrongCodeDelay. A
	// code that is right is never made to wait, whatever came before it.
	wrongCodeLimit = 20
	wrongCodeDelay = 3 * time.Second
	// wrongCodeForget is how long after the last wrong code the count starts over.
	wrongCodeForget = 10 * time.Minute

	// callRepeatGap is how long repeats of the same read by the same
	// pairing are left out of the audit log.
	callRepeatGap = time.Minute
	// maxRepeats is how many different reads are remembered for that.
	maxRepeats = 1024

	// auditBurst is how many tool calls of one pairing are recorded one by
	// one within auditWindow. The rest of the window is one entry with
	// their number. Calls that asked the user or changed a vault are
	// always recorded.
	auditBurst  = 30
	auditWindow = time.Minute

	// lockLimit is how many vaults a pairing may lock within lockWindow
	// that it did not itself get the approval to open.
	lockLimit  = 3
	lockWindow = 10 * time.Minute

	// activityReuse is how long an activity answer is given again without
	// reading the log.
	activityReuse = 2 * time.Second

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

	// opened are the vaults this pairing got the approval to open or to
	// keep open, until the time the approval was for.
	opened map[string]time.Time
	// locks are when it locked a vault it did not open.
	locks []time.Time

	// auditStart begins the current window of recorded calls, auditCount
	// is how many were recorded in it and auditMore how many were not.
	auditStart time.Time
	auditCount int
	auditMore  int
	auditTimer bool
}

// limitLocked is the pairing's state. The caller holds s.limMu.
func (s *Server) limitLocked(id string) *pairLimit {
	if s.limits == nil {
		s.limits = map[string]*pairLimit{}
	}
	l := s.limits[id]
	if l == nil {
		l = &pairLimit{}
		s.limits[id] = l
	}
	return l
}

// beginPrompt claims the pairing's one approval prompt. gate is "" when
// the caller may ask, "busy" while another of the pairing's prompts is up,
// and "paused" (with until) after promptFailures prompts in a row that
// were refused, left unanswered, withdrawn or failed. When gate is "", the
// caller reports how the prompt ended with done.
//
// Only an approval the user gave starts the count over: "unlocked",
// "extended" and "allowed". An answer that showed no prompt, such as a
// host that was already allowed, changes nothing.
func (s *Server) beginPrompt(pair Pair) (gate string, until time.Time, done func(outcome string)) {
	s.limMu.Lock()
	defer s.limMu.Unlock()
	l := s.limitLocked(pair.ID)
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
		case "denied", "timeout", "cancelled", "failed":
			// A prompt the app withdrew was still shown: counting it
			// keeps an app from showing prompts without end. So was one
			// whose unlock failed for a reason nobody can name.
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

// noteOpened remembers that pair got the approval that keeps vault open
// until the given time, so it may lock that vault again without limit.
func (s *Server) noteOpened(pair Pair, vault string, until time.Time) {
	s.limMu.Lock()
	defer s.limMu.Unlock()
	l := s.limitLocked(pair.ID)
	if l.opened == nil {
		l.opened = map[string]time.Time{}
	}
	now := s.clock.Now()
	for v, t := range l.opened {
		if !now.Before(t) {
			delete(l.opened, v)
		}
	}
	l.opened[vault] = until
}

// lockTurn says whether pair may lock vault now. A vault the pairing got
// the approval to open is always its to lock. Any other costs one of
// lockLimit turns per lockWindow; with none left, until is when the next
// one comes back.
func (s *Server) lockTurn(pair Pair, vault string) (ok bool, until time.Time) {
	s.limMu.Lock()
	defer s.limMu.Unlock()
	l := s.limitLocked(pair.ID)
	now := s.clock.Now()
	if t, mine := l.opened[vault]; mine {
		delete(l.opened, vault)
		if now.Before(t) {
			return true, time.Time{}
		}
	}
	kept := l.locks[:0]
	for _, t := range l.locks {
		if now.Sub(t) < lockWindow && !now.Before(t) {
			kept = append(kept, t)
		}
	}
	l.locks = kept
	if len(l.locks) >= lockLimit {
		return false, l.locks[0].Add(lockWindow)
	}
	l.locks = append(l.locks, now)
	return true, time.Time{}
}

func pausedMessage() string {
	return "your last " + strconv.Itoa(promptFailures) + " requests were not approved, so your requests are paused until the time in until; nothing was asked"
}

const busyMessage = "another approval you asked for is still waiting for the user; nothing was asked. Wait for its answer, then call again"

// wrongCode records a connection with a pairing code nobody has, and
// slows its answer down once wrongCodeLimit of them have been seen. Each
// wrong code waits on its own: none of them is in the way of a connection
// whose code is right, which is looked up and served before this runs.
func (s *Server) wrongCode(ctx context.Context, peer Peer) {
	s.limMu.Lock()
	now := s.clock.Now()
	if s.wrongCodes > 0 && now.Sub(s.lastWrongCode) > wrongCodeForget {
		s.wrongCodes, s.refusedMore = 0, 0
	}
	s.wrongCodes++
	s.lastWrongCode = now
	slow := s.wrongCodes > wrongCodeLimit
	// Past the limit the log gets one entry a minute, with how many
	// more there were.
	record, more := true, 0
	if slow {
		if now.Sub(s.lastRefusedNote) < time.Minute && !now.Before(s.lastRefusedNote) {
			s.refusedMore++
			record = false
		} else {
			more, s.refusedMore = s.refusedMore, 0
		}
	}
	if record {
		s.lastRefusedNote = now
	}
	s.limMu.Unlock()
	if record {
		fields := map[string]string{}
		if peer.PID > 0 {
			fields["pid"] = strconv.Itoa(peer.PID)
		}
		if more > 0 {
			fields["more"] = strconv.Itoa(more)
		}
		s.audit("", AuditRefused, fields)
	}
	if slow {
		s.sleep(ctx, wrongCodeDelay)
	}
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
	now := s.clock.Now()
	s.limMu.Lock()
	if known && t.ReadOnly {
		key := pair.ID + "\x00" + tool + "\x00" + vault + "\x00" + result
		if s.repeats == nil {
			s.repeats = map[string]*callRepeat{}
		}
		for k, r := range s.repeats {
			if now.Sub(r.last) > 10*callRepeatGap {
				delete(s.repeats, k)
			}
		}
		r := s.repeats[key]
		switch {
		case r == nil && len(s.repeats) >= maxRepeats:
			// No room to remember this one: it is counted with the
			// pairing's other calls below.
		case r == nil:
			s.repeats[key] = &callRepeat{last: now}
		case now.Sub(r.last) < callRepeatGap:
			r.skipped++
			s.limMu.Unlock()
			return
		default:
			if r.skipped > 0 {
				fields["repeats"] = strconv.Itoa(r.skipped)
			}
			r.last, r.skipped = now, 0
		}
	}
	// A pairing's calls are recorded one by one up to auditBurst a
	// window; the rest of the window is one entry. Calls that asked the
	// user or changed a vault are always recorded.
	more := 0
	l := s.limitLocked(pair.ID)
	if now.Sub(l.auditStart) >= auditWindow || now.Before(l.auditStart) {
		more = l.auditMore
		l.auditStart, l.auditCount, l.auditMore = now, 0, 0
	}
	record := true
	if !alwaysRecorded(tool, result) {
		if l.auditCount >= auditBurst {
			l.auditMore++
			record = false
			if !l.auditTimer {
				// The count is written when the window ends, also if the
				// app makes no further call.
				l.auditTimer = true
				time.AfterFunc(auditWindow, func() { s.flushMore(pair) })
			}
		} else {
			l.auditCount++
		}
	}
	s.limMu.Unlock()
	if more > 0 {
		s.audit("", AuditCall, pairFields(pair, map[string]string{"more": strconv.Itoa(more)}))
	}
	if record {
		s.audit(log, AuditCall, pairFields(pair, fields))
	}
}

// flushMore writes how many of pair's calls were left out of the log in a
// window that has ended.
func (s *Server) flushMore(pair Pair) {
	s.limMu.Lock()
	l := s.limitLocked(pair.ID)
	l.auditTimer = false
	more := 0
	if now := s.clock.Now(); now.Sub(l.auditStart) >= auditWindow || now.Before(l.auditStart) {
		more, l.auditMore = l.auditMore, 0
	} else if l.auditMore > 0 {
		// The clock the server runs on has not reached the end yet.
		l.auditTimer = true
		time.AfterFunc(auditWindow, func() { s.flushMore(pair) })
	}
	s.limMu.Unlock()
	if more > 0 {
		s.audit("", AuditCall, pairFields(pair, map[string]string{"more": strconv.Itoa(more)}))
	}
}

// alwaysRecorded reports whether a call's outcome is one that asked the
// user or changed a vault. Those are few by nature, and no number of other
// calls keeps them out of the log.
func alwaysRecorded(tool, result string) bool {
	switch tool {
	case "unlock_vault":
		switch result {
		case "unlocked", "extended", "denied", "timeout", "cancelled", "failed":
			return true
		}
	case "add_temporary_rule":
		switch result {
		case "allowed", "denied", "timeout", "cancelled":
			return true
		}
	case "lock_vault":
		return result == "locked"
	case "remove_temporary_rule":
		return result == "removed"
	}
	return false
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
