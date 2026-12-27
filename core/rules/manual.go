package rules

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/statemac"
)

// MaxManualTTL is the longest time limit a manual rule can have. A rule
// that should last longer is added without a limit.
const MaxManualTTL = 24 * time.Hour

// AddRequest is a rule a person adds to a vault, or that a paired app asks
// the person to add. No plugin owns it.
type AddRequest struct {
	// Host is a name, name:port or *.domain:port. A missing port means 443.
	Host string
	// For is how long the rule lasts, counted from the approval, in whole
	// minutes up to MaxManualTTL. Zero means until it is removed.
	For time.Duration
	// App is the paired app that asked, from its pairing record. Empty
	// when the person added the rule in the app. An app's rule always has
	// a time limit and names one exact host.
	App string
	// AppID is that pairing's id. It is what says whose rule it is.
	AppID string
	// Reason is the app's own words, already cleaned. They are shown in
	// quotes as the app's. Only used with App.
	Reason string
}

// Add adds a manual rule after an approval and returns it.
//
// The approval names the vault, the host and the time limit. A host that
// is already allowed for at least as long returns the rule that allows it
// and does not prompt; the returned rule's Asked says which happened. A host that a blocked rule covers is ErrBlocked and
// does not prompt. Adding a host again with a later end replaces the end.
func (s *Store) Add(ctx context.Context, vault string, req AddRequest) (Rule, error) {
	if err := s.ready(); err != nil {
		return Rule{}, err
	}
	if ctx == nil {
		return Rule{}, errors.New("rules: add: nil context")
	}
	if err := checkVault(vault); err != nil {
		return Rule{}, fmt.Errorf("rules: add: %w", err)
	}
	canon, err := parseManual(req.Host)
	if err != nil {
		return Rule{}, fmt.Errorf("rules: add: %w", err)
	}
	if req.For < 0 || req.For%time.Minute != 0 || req.For > MaxManualTTL {
		return Rule{}, fmt.Errorf("rules: add: a time limit is 1 minute to %s", ttlText(MaxManualTTL))
	}
	if req.App != "" && req.For == 0 {
		return Rule{}, errors.New("rules: add: a rule an app asks for needs a time limit")
	}
	if req.App != "" && strings.HasPrefix(canon, "*.") {
		return Rule{}, errors.New("rules: add: an app can only ask for an exact host, not a wildcard")
	}
	why := addText(vault, canon, req)
	if err := checkReason(why); err != nil {
		return Rule{}, err
	}
	if err := s.needKey(ctx, vault, saveReason(vault)); err != nil {
		return Rule{}, err
	}

	h := s.hold()
	defer h.unlock()
	if r, done, err := s.covered(vault, canon, req.For); err != nil || done {
		return r, err
	}
	h.unlock()
	if err := s.approve(ctx, vault, why); err != nil {
		return Rule{}, err
	}
	// The app that asked may have been unpaired while the prompt was up.
	if err := statemac.RunGate(ctx); err != nil {
		return Rule{}, fmt.Errorf("rules: add: %w", err)
	}
	h.lock()
	if r, done, err := s.covered(vault, canon, req.For); err != nil || done {
		// Allowed by someone else while the prompt was up: the person
		// still answered this one.
		r.Asked = err == nil
		return r, err
	}
	st, err := s.load(vault)
	if err != nil {
		return Rule{}, err
	}
	now, err := s.now()
	if err != nil {
		return Rule{}, err
	}
	src := source{Kind: Manual, How: s.howName() + ", " + formatWhen(now), App: req.App, AppID: req.AppID, Reason: req.Reason}
	fields := map[string]string{"host": canon}
	if req.For > 0 {
		src.ExpiresAt = now.Add(req.For).Round(0).UTC()
		fields["until"] = src.ExpiresAt.Format(time.RFC3339)
	}
	if req.App != "" {
		fields["app"] = req.App
		fields["reason"] = req.Reason
		if req.AppID != "" {
			fields["pair"] = req.AppID
		}
	}
	st.setManual(canon, src, now)
	if err := s.commit(vault, st, audit.Entry{Vault: vault, Kind: EventAdd, Fields: fields}); err != nil {
		return Rule{}, err
	}
	idx := st.index(canon)
	if idx < 0 {
		return Rule{}, fmt.Errorf("rules: add %s: rule was not stored", canon)
	}
	out := st.view(st.Rules[idx])
	out.Asked = true
	return out, nil
}

// covered reports the rule that already allows canon for at least d from
// now, or ErrBlocked when a blocked rule refuses it.
func (s *Store) covered(vault, canon string, d time.Duration) (Rule, bool, error) {
	st, err := s.load(vault)
	if err != nil {
		return Rule{}, false, err
	}
	if i := st.index(canon); i >= 0 && st.Rules[i].Blocked {
		return Rule{}, false, fmt.Errorf("rules: add %s: %w", canon, ErrBlocked)
	}
	host, portText, _ := splitHostPort(canon)
	port, err := portNumber(portText)
	if err != nil {
		return Rule{}, false, err
	}
	// A name under the wildcard stands for the wildcard itself.
	if rest, ok := strings.CutPrefix(host, "*."); ok {
		host = "cv-any-name." + rest
	}
	dec := st.decide(ShellPlugin, "", host, port)
	if !dec.Allow {
		if dec.Rule != nil && dec.Rule.Blocked {
			return Rule{}, false, fmt.Errorf("rules: add %s: %w", canon, ErrBlocked)
		}
		return Rule{}, false, nil
	}
	if dec.Rule.ExpiresAt.IsZero() {
		return *dec.Rule, true, nil
	}
	now, err := s.now()
	if err != nil {
		return Rule{}, false, err
	}
	return *dec.Rule, d > 0 && !now.Add(d).After(dec.Rule.ExpiresAt), nil
}

// Remove deletes a manual rule. Taking access away needs no approval. A
// host a plugin also lists stays allowed through that plugin's claim.
// Rules only plugins claim are ErrNotManual: those are blocked instead. A
// blocked rule is ErrBlocked, so a block never goes away without approval.
func (s *Store) Remove(vault, host string) error { return s.remove(vault, host, "") }

// RemoveAsked deletes a manual rule only when the paired app who asked for
// it. who is the app's pairing id. A rule recorded before ids were kept
// has only the app's name, and for those who may be that name. Any other
// rule, the person's own included, is ErrNoRule.
func (s *Store) RemoveAsked(vault, host, who string) error {
	if who == "" {
		return errors.New("rules: remove: no app")
	}
	return s.remove(vault, host, who)
}

// askedBy reports whether src is the manual claim who asked for: by
// pairing id when the claim has one, else by the name it was recorded with.
func askedBy(src source, who string) bool {
	if src.Kind != Manual || who == "" {
		return false
	}
	if src.AppID != "" {
		return src.AppID == who
	}
	return src.App == who
}

func (s *Store) remove(vault, host, app string) error {
	if err := s.ready(); err != nil {
		return err
	}
	if err := checkVault(vault); err != nil {
		return fmt.Errorf("rules: remove: %w", err)
	}
	parse := canonical
	if app != "" {
		parse = parseAsk // an app may leave out port 443, as when it asked
	}
	canon, err := parse(host)
	if err != nil {
		return fmt.Errorf("rules: remove: %w", err)
	}
	if err := s.needKey(context.Background(), vault, saveReason(vault)); err != nil {
		return err
	}
	h := s.hold()
	defer h.unlock()
	st, err := s.load(vault)
	if err != nil {
		return err
	}
	i := st.index(canon)
	if i < 0 {
		return fmt.Errorf("rules: remove %s: %w", canon, ErrNoRule)
	}
	if app != "" && !slices.ContainsFunc(st.Rules[i].Sources, func(src source) bool { return askedBy(src, app) }) {
		return fmt.Errorf("rules: remove %s: %w", canon, ErrNoRule)
	}
	if st.Rules[i].Blocked {
		return fmt.Errorf("rules: remove %s: %w", canon, ErrBlocked)
	}
	var removed []source
	kept := slices.DeleteFunc(slices.Clone(st.Rules[i].Sources), func(src source) bool {
		if src.Kind == Manual {
			removed = append(removed, src)
		}
		return src.Kind == Manual
	})
	if len(kept) == len(st.Rules[i].Sources) {
		return fmt.Errorf("rules: remove %s: %w", canon, ErrNotManual)
	}
	st.Rules[i].Sources = kept
	fields := map[string]string{"host": canon}
	if app != "" {
		// The name the rule was asked under, and the pairing id when the
		// record has one.
		for _, src := range removed {
			if src.App != "" {
				fields["app"] = src.App
			}
			if src.AppID != "" {
				fields["pair"] = src.AppID
			}
		}
	}
	return s.commit(vault, st, audit.Entry{Vault: vault, Kind: EventDelete, Fields: fields})
}

// Expire deletes the vault's manual rules whose time is up from the file
// and records them in the audit log. It returns their hosts and the end of
// the next rule to expire, or zero.
//
// An expired rule allows nothing whether or not Expire has run: every read
// of the file leaves it out. Expire never prompts. Without the state key
// in memory the file is left for the next change.
func (s *Store) Expire(vault string) (ended []string, next time.Time, err error) {
	if err := s.ready(); err != nil {
		return nil, time.Time{}, err
	}
	if err := checkVault(vault); err != nil {
		return nil, time.Time{}, fmt.Errorf("rules: expire: %w", err)
	}
	h := s.hold()
	defer h.unlock()
	st, err := s.load(vault)
	if errors.Is(err, statemac.ErrNoKey) {
		return nil, time.Time{}, nil
	}
	if err != nil {
		return nil, time.Time{}, err
	}
	ended, next = st.expired, st.nextExpiry()
	if len(ended) == 0 {
		return nil, next, nil
	}
	return ended, next, s.commit(vault, st)
}

func (st *fileState) nextExpiry() time.Time {
	var next time.Time
	for _, r := range st.Rules {
		for _, src := range r.Sources {
			if !src.ExpiresAt.IsZero() && (next.IsZero() || src.ExpiresAt.Before(next)) {
				next = src.ExpiresAt
			}
		}
	}
	return next
}

// dropExpired leaves out manual claims whose time is up and remembers
// their hosts, so the next commit records them.
func (st *fileState) dropExpired(now time.Time) {
	for i := range st.Rules {
		st.Rules[i].Sources = slices.DeleteFunc(st.Rules[i].Sources, func(src source) bool {
			if src.ExpiresAt.IsZero() || now.Before(src.ExpiresAt) {
				return false
			}
			st.expired = append(st.expired, st.Rules[i].Host)
			return true
		})
	}
	if len(st.expired) > 0 {
		st.normalize()
	}
}

// setManual puts the one manual claim a host can have.
func (st *fileState) setManual(host string, src source, at time.Time) {
	if i := st.index(host); i >= 0 {
		st.Rules[i].Sources = slices.DeleteFunc(st.Rules[i].Sources, func(old source) bool { return old.Kind == Manual })
	}
	st.addSource(host, src, at)
	st.normalize()
}

func addText(vault, canon string, req AddRequest) string {
	how := "until you remove it"
	if req.For > 0 {
		how = "for " + ttlText(req.For)
	}
	text := fmt.Sprintf("Allow vault %s to reach %s %s", vault, canon, how)
	if req.App == "" {
		return text
	}
	text += ". " + req.App + " asked"
	// The app's words stay inside their quotes: a quote mark in them
	// would end the quote early and pass the rest off as the vault's.
	if words := quotedWords(req.Reason); words != "" {
		text += ": “" + words + "”"
	}
	return text
}

func ttlText(d time.Duration) string {
	unit, n := "minute", int(d/time.Minute)
	if d%time.Hour == 0 {
		unit, n = "hour", int(d/time.Hour)
	}
	if n != 1 {
		unit += "s"
	}
	return fmt.Sprintf("%d %s", n, unit)
}

// parseManual is parseAsk that also takes *.domain.
func parseManual(host string) (string, error) {
	if rest, ok := strings.CutPrefix(host, "*."); ok {
		if _, err := parseAsk(rest); err != nil {
			return "", err
		}
		if !strings.Contains(host, ":") {
			host += ":443"
		}
		return canonical(host)
	}
	return parseAsk(host)
}
