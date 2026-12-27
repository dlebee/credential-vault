package egress

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
)

// refusalWindow is how long repeated refusals of the same destination
// stay one audit entry.
const refusalWindow = time.Minute

// Record is one connection, or one connection that is still open.
type Record struct {
	// Time is when the connection was established, in UTC.
	Time time.Time `json:"time"`
	// Host is the CONNECT destination, host:port.
	Host string `json:"host"`
	// Plugin is the plugin that opened the connection.
	Plugin string `json:"plugin"`
	// Daemon is the daemon that opened the connection.
	Daemon string `json:"daemon"`
	// BytesIn is the number of bytes received from the internet.
	BytesIn int64 `json:"bytesIn"`
	// BytesOut is the number of bytes sent to the internet.
	BytesOut int64 `json:"bytesOut"`
	// Duration is how long the connection has been open, or how long it lasted.
	Duration time.Duration `json:"duration"`
	// Result is "open", "closed", or "cut".
	Result string `json:"result"`
}

// Refusal is one burst of refused connections to the same destination.
type Refusal struct {
	// Time is when the first refusal in the burst happened, in UTC.
	Time time.Time `json:"time"`
	// Host is the destination that was refused, host:port.
	Host string `json:"host"`
	// Plugin is the plugin that tried the connection.
	Plugin string `json:"plugin"`
	// Daemon is the daemon that tried the connection.
	Daemon string `json:"daemon"`
	// Rule is the rule that decided the refusal, or empty.
	Rule string `json:"rule"`
	// Reason is the short refusal text.
	Reason string `json:"reason"`
	// Count is how many refusals are in this burst.
	Count int `json:"count"`
	// Generation is the rules generation of the latest refusal in the burst.
	Generation uint64 `json:"generation"`
}

// RuleStat is the Network-tab counters for one rule.
type RuleStat struct {
	// Rule is the rule's host:port.
	Rule string `json:"rule"`
	// Connections is how many tunnels this rule has carried.
	Connections int64 `json:"connections"`
	// BytesIn is the number of bytes received from the internet, including
	// tunnels that are still open.
	BytesIn int64 `json:"bytesIn"`
	// BytesOut is the number of bytes sent to the internet, including
	// tunnels that are still open.
	BytesOut int64 `json:"bytesOut"`
	// LastUsed is the latest time this rule carried traffic.
	LastUsed time.Time `json:"lastUsed"`
	// Records are recent connections, newest first, filtered by the
	// snapshot's since time. Open tunnels are included.
	Records []Record `json:"records"`
}

// Snapshot is the Network-tab activity for one vault.
type Snapshot struct {
	// Vault is the vault these counters belong to.
	Vault string `json:"vault"`
	// Rules are the rules that have carried a connection, sorted by rule.
	Rules []RuleStat `json:"rules"`
	// Refused are refusal bursts, newest first, filtered by since.
	Refused []Refusal `json:"refused"`
}

// Result values on a [Record].
const (
	// ResultOpen means the tunnel is still spliced.
	ResultOpen = "open"
	// ResultClosed means the tunnel ended.
	ResultClosed = "closed"
	// ResultCut means [Proxy.Recheck] closed the tunnel because its rule
	// no longer allows it.
	ResultCut = "cut"
)

// ruleKey identifies one rule's counters inside a vault.
type ruleKey struct {
	vault string
	rule  string
}

// ruleState is the live counters and the bounded ring for one rule.
type ruleState struct {
	connections int64
	bytesIn     int64
	bytesOut    int64
	last        time.Time
	ring        []Record
}

// refusalKey is the identity a refusal burst is merged on.
// The reason is part of the key so one audit entry never mixes two reasons.
type refusalKey struct {
	vault    string
	plugin   string
	daemon   string
	hostport string
	reason   string
}

// refusalBucket is a refusal burst that has not been written to the audit
// log yet. The entry is written when the one-minute window closes.
type refusalBucket struct {
	start time.Time
	count int
	entry audit.Entry
	// sample are the first few different destinations merged into a
	// bucket that names none (see maxPendingRefusals).
	sample []string
}

// Snapshot returns the activity counters and recent connections for vault.
//
// Counters are cumulative for the life of this proxy and include tunnels
// that are still open. Records and refused bursts are those whose time is
// at or after since. A zero since keeps every retained record. Records
// that have fallen out of the ring are not returned, but their bytes stay
// in the counters.
//
// Snapshot also writes refusal audit entries whose one-minute window has
// closed. See [Proxy.Flush].
func (p *Proxy) Snapshot(vault string, since time.Time) (Snapshot, error) {
	if p == nil {
		return Snapshot{}, fmt.Errorf("egress: snapshot: nil proxy")
	}
	if vault == "" {
		return Snapshot{}, fmt.Errorf("egress: snapshot: vault is empty")
	}
	if err := p.Flush(); err != nil {
		return Snapshot{}, err
	}
	now := p.now()
	p.mu.Lock()
	defer p.mu.Unlock()

	out := Snapshot{Vault: vault, Rules: []RuleStat{}, Refused: []Refusal{}}
	for key, st := range p.stats {
		if key.vault != vault || st == nil {
			continue
		}
		rs := RuleStat{
			Rule:        key.rule,
			Connections: st.connections,
			BytesIn:     st.bytesIn,
			BytesOut:    st.bytesOut,
			LastUsed:    st.last,
			Records:     []Record{},
		}
		for _, rec := range st.ring {
			if since.IsZero() || !rec.Time.Before(since) {
				rs.Records = append(rs.Records, rec)
			}
		}
		out.Rules = append(out.Rules, rs)
	}
	// Open tunnels add their current bytes and a live record.
	for t := range p.tunnels[vault] {
		if t == nil || t.rule == "" {
			continue
		}
		idx := indexRule(out.Rules, t.rule)
		if idx < 0 {
			out.Rules = append(out.Rules, RuleStat{Rule: t.rule, Records: []Record{}})
			idx = len(out.Rules) - 1
		}
		in := t.bytesIn.Load()
		outb := t.bytesOut.Load()
		out.Rules[idx].BytesIn += in
		out.Rules[idx].BytesOut += outb
		if since.IsZero() || !t.started.Before(since) {
			dur := now.Sub(t.started)
			if dur < 0 {
				dur = 0
			}
			rec := Record{
				Time:     t.started,
				Host:     t.hostport,
				Plugin:   t.id.Plugin,
				Daemon:   t.id.Daemon,
				BytesIn:  in,
				BytesOut: outb,
				Duration: dur,
				Result:   ResultOpen,
			}
			out.Rules[idx].Records = append([]Record{rec}, out.Rules[idx].Records...)
		}
	}
	sortRuleStats(out.Rules)
	for _, ref := range p.refusals[vault] {
		if since.IsZero() || !ref.Time.Before(since) {
			out.Refused = append(out.Refused, ref)
		}
	}
	return out, nil
}

func indexRule(rules []RuleStat, rule string) int {
	for i := range rules {
		if rules[i].Rule == rule {
			return i
		}
	}
	return -1
}

func sortRuleStats(rules []RuleStat) {
	for i := 1; i < len(rules); i++ {
		j := i
		for j > 0 && rules[j].Rule < rules[j-1].Rule {
			rules[j], rules[j-1] = rules[j-1], rules[j]
			j--
		}
	}
}

// noteOpen records that a tunnel was established under rule.
func (p *Proxy) noteOpen(t *live) {
	p.mu.Lock()
	defer p.mu.Unlock()
	st := p.statLocked(t.id.Vault, t.rule)
	st.connections++
	if t.started.After(st.last) || st.last.IsZero() {
		st.last = t.started
	}
}

func (p *Proxy) statLocked(vault, rule string) *ruleState {
	key := ruleKey{vault: vault, rule: rule}
	st := p.stats[key]
	if st == nil {
		st = &ruleState{}
		p.stats[key] = st
	}
	return st
}

// noteRefusalActivity merges a refusal into the vault's refusal list.
// Repeats of the same destination within one minute increment the count.
func (p *Proxy) noteRefusalActivity(id Identity, hostport, rule, reason string, gen uint64, at time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	list := p.refusals[id.Vault]
	for i := range list {
		r := &list[i]
		if r.Plugin == id.Plugin && r.Daemon == id.Daemon && r.Host == hostport && r.Reason == reason &&
			at.Sub(r.Time) < refusalWindow && !at.Before(r.Time) {
			r.Count++
			r.Generation = gen
			r.Rule = rule
			p.refusals[id.Vault] = list
			return
		}
	}
	list = append([]Refusal{{
		Time:       at,
		Host:       hostport,
		Plugin:     id.Plugin,
		Daemon:     id.Daemon,
		Rule:       rule,
		Reason:     reason,
		Count:      1,
		Generation: gen,
	}}, list...)
	if len(list) > p.ring*4 {
		list = list[:p.ring*4]
	}
	p.refusals[id.Vault] = list
}

// maxPendingRefusals is how many different refusals (destination, daemon
// and reason) of one vault are kept apart within one window. A vault's
// daemons choose where they connect, so without a cap they choose how many
// entries the log gets. Past it, the rest of the window is one entry that
// names no single destination. It keeps the first maxRefusalSample
// different ones in "sample", so a burst of junk does not hide every
// destination that follows it.
const maxPendingRefusals = 64

const maxRefusalSample = 8

// maxSampleLen is how much of one destination the sample keeps.
const maxSampleLen = 80

const reasonManyRefusals = "more refused connections than are listed one by one"

// pendingLocked counts vault's open refusal bursts. The caller holds p.mu.
func (p *Proxy) pendingLocked(vault string) int {
	n := 0
	for key, b := range p.buckets {
		if b != nil && key.vault == vault {
			n++
		}
	}
	return n
}

// bucketRefusal merges a refusal into the pending audit burst, or starts
// a new one. A burst whose window has closed is written first.
func (p *Proxy) bucketRefusal(key refusalKey, entry audit.Entry, at time.Time) error {
	p.mu.Lock()
	sample := ""
	if p.buckets[key] == nil && p.pendingLocked(key.vault) >= maxPendingRefusals {
		sample = key.hostport
		if sample == "" {
			sample = entry.Fields["dst_host"]
		}
		key = refusalKey{vault: key.vault, reason: reasonManyRefusals}
		fields := make(map[string]string, len(entry.Fields))
		for k, v := range entry.Fields {
			fields[k] = v
		}
		fields["actor"] = key.vault
		fields["dst_host"], fields["dst_ip"], fields["dst_port"], fields["rule"] = "", "", "", ""
		fields["status_detail"] = reasonManyRefusals
		entry.Plugin, entry.Fields = "", fields
	}
	var flush *refusalBucket
	if b := p.buckets[key]; b != nil {
		if at.Sub(b.start) < refusalWindow && !at.Before(b.start) {
			b.count++
			b.entry = entry
			b.addSample(sample)
			p.mu.Unlock()
			return nil
		}
		flush = b
		delete(p.buckets, key)
	}
	nb := &refusalBucket{start: at, count: 1, entry: entry}
	nb.addSample(sample)
	p.buckets[key] = nb
	p.scheduleLocked()
	p.mu.Unlock()
	if flush != nil {
		return p.writeBucket(flush)
	}
	return nil
}

// Flush writes refusal audit entries whose one-minute window has closed.
//
// [Proxy.Serve], [Proxy.Recheck], and [Proxy.Snapshot] call Flush as well.
// A window that is still open stays buffered, so repeated refusals of the
// same vault, daemon, and host:port become one entry with a count.
// A timer also calls Flush when the window ends, even if nothing else
// runs. [Proxy.Close] writes every pending bucket, including a window
// that is still open.
func (p *Proxy) Flush() error {
	if p == nil {
		return fmt.Errorf("egress: flush: nil proxy")
	}
	now := p.now()
	p.mu.Lock()
	var due []*refusalBucket
	for key, b := range p.buckets {
		if b == nil {
			delete(p.buckets, key)
			continue
		}
		if now.Sub(b.start) >= refusalWindow || now.Before(b.start) {
			due = append(due, b)
			delete(p.buckets, key)
		}
	}
	p.scheduleLocked()
	p.mu.Unlock()
	var first error
	for _, b := range due {
		if err := p.writeBucket(b); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// Close writes every pending coalesced refusal, including windows that
// have not ended. It stops the flush timer. Close is idempotent. A later
// [Proxy.Serve] returns an error.
func (p *Proxy) Close() error {
	if p == nil {
		return fmt.Errorf("egress: close: nil proxy")
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	if p.stopTick != nil {
		p.stopTick()
		p.stopTick = nil
	}
	var due []*refusalBucket
	for key, b := range p.buckets {
		if b != nil {
			due = append(due, b)
		}
		delete(p.buckets, key)
	}
	p.mu.Unlock()
	var first error
	for _, b := range due {
		if err := p.writeBucket(b); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// scheduleLocked arms one timer for the earliest open refusal window.
// The caller holds p.mu. A closed proxy does not schedule.
func (p *Proxy) scheduleLocked() {
	if p.closed || p.after == nil {
		return
	}
	if p.stopTick != nil {
		p.stopTick()
		p.stopTick = nil
	}
	var earliest time.Time
	for _, b := range p.buckets {
		if b == nil {
			continue
		}
		due := b.start.Add(refusalWindow)
		if earliest.IsZero() || due.Before(earliest) {
			earliest = due
		}
	}
	if earliest.IsZero() {
		return
	}
	delay := earliest.Sub(p.now())
	if delay < 0 {
		delay = 0
	}
	p.stopTick = p.after(delay, func() {
		if p.isClosed() {
			return
		}
		_ = p.Flush()
	})
}

// writeBucket appends one aggregated refusal. The count field is the
// number of refusals in the window.
// addSample keeps dest among the bucket's sample destinations while there
// is room for another different one.
func (b *refusalBucket) addSample(dest string) {
	if dest == "" || len(b.sample) >= maxRefusalSample {
		return
	}
	if len(dest) > maxSampleLen {
		dest = dest[:maxSampleLen] + "..."
	}
	for _, have := range b.sample {
		if have == dest {
			return
		}
	}
	b.sample = append(b.sample, dest)
}

func (p *Proxy) writeBucket(b *refusalBucket) error {
	if b == nil {
		return nil
	}
	e := b.entry
	fields := make(map[string]string, len(e.Fields)+1)
	for k, v := range e.Fields {
		fields[k] = v
	}
	fields["count"] = strconv.Itoa(b.count)
	if len(b.sample) > 0 {
		fields["sample"] = strings.Join(b.sample, ", ")
	}
	e.Fields = fields
	return p.append(e.Vault, e)
}

// append writes one audit entry for vault.
func (p *Proxy) append(vault string, e audit.Entry) error {
	if p.logs == nil {
		return fmt.Errorf("egress: audit: nil log")
	}
	lg, err := p.logs(vault)
	if err != nil {
		return fmt.Errorf("egress: audit %s: %w", vault, err)
	}
	if lg == nil {
		return fmt.Errorf("egress: audit %s: nil log", vault)
	}
	if _, err := lg.Append(e); err != nil {
		return fmt.Errorf("egress: audit %s: %w", vault, err)
	}
	return nil
}
