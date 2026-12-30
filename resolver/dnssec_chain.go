package resolver

import (
	"container/list"
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// DNSSEC: the chain of trust from the root down to an answer, asked for in queries of its own with DO=1. Nothing that
// answers people waits for it (dnssec_count.go only counts its verdicts), and it changes nothing they depend on. It
// borrows the delegations that recursion has learnt; which servers answer and how fast it notes in a recursor of its own,
// so large signed answers that do not get through make no server look dead to people.

// releasedAt is a time before this code was released, 2026-12-01: a clock before it is wrong, and signature times mean nothing to
// it. Checking is not silently turned off: whoever is on the path can also set the clock.
const releasedAt = 1796083200

const (
	maxChainQueries = 16 // DS and DNSKEY questions of one audit, within the 32 queries of any lookup
	keepKeys        = 24 * time.Hour
	keepBogus       = 60 * time.Second
)

var (
	keyMemoryBytes = 4 << 20     // what the zone keys may take; tests shrink it
	auditNow       = time.Now    // the clock of signatures and of the key memory; tests set it
	trustAnchors   = rootAnchors // tests have a root of their own
)

// uncheckedWhy says why a verdict is secUnchecked.
type uncheckedWhy uint8

const (
	whyLimit    uncheckedWhy = iota + 1 // queries, signature checks, hashes, sizes or CNAMEs
	whyTime                             // cancelled, or out of time
	whyNoAnswer                         // no server gave an answer to judge
	whyKey                              // an algorithm or a key that we do not use
	whyRootKey                          // no key of the root matched an anchor: the anchors may be out of date
	whyClock                            // the clock is before releasedAt
	whyNotAsked                         // nothing to check: forwarding, the DS of the root, a type not signed as a set
)

func unchecked(why uncheckedWhy) verdict { return verdict{why: why} }

// auditor is what the audits of a resolver share.
type auditor struct {
	rec  *recursor // servers as the audits have found them
	keys *keyMemory
}

func newAuditor(opts *Options) *auditor {
	keys := &keyMemory{items: map[string]*list.Element{}, asking: map[string]chan struct{}{}}
	return &auditor{rec: newRecursor(opts), keys: keys}
}

// audit is one check of one question: its walker, what it may still spend, and what it took from memory.
type audit struct {
	w       *walker
	v       *validation
	chain   int      // DS and DNSKEY questions left
	used    []string // names whose part of the chain came from memory and is more than a minute old
	refused bool     // memory already knew a zone to be bogus
	again   bool     // the second reading, after the names in used were forgotten
}

// step is what one name of the chain, or one answer, says: the verdict so far and where to go on.
type step struct {
	verdict
	zone string   // secSecure: the signed zone that holds the name and, until a cut, what is below it
	keys []dns.RR // the keys of zone
	done bool     // there is nothing further down: no such name, or a DNAME
	once bool     // not to be remembered
	old  bool     // from memory, and more than a minute old
	next string   // where a CNAME or DNAME leads
}

// audit checks name and qtype from the root down, as DNSSEC has it, following CNAME and DNAME. It asks for itself and
// may take as long as a recursion; it is for a background check, not for the path of an answer.
func (r *Resolver) audit(ctx context.Context, name string, qtype uint16) verdict {
	name, ok := plainName(name)
	now := auditNow()
	switch {
	case r.opts.NoRecursion || len(r.opts.Upstreams) > 0 || !ok || qtype == dns.TypeRRSIG || qtype == dns.TypeANY:
		return unchecked(whyNotAsked)
	case now.Unix() < releasedAt:
		return unchecked(whyClock)
	}
	ctx, cancel := context.WithTimeout(ctx, recursionBudget)
	defer cancel()
	a := &audit{w: &walker{r: r, rc: r.aud.rec, ctx: ctx, left: maxUpstreamQueries}, v: newValidation(ctx, now),
		chain: maxChainQueries}
	out := a.follow(name, qtype)
	// Keys from memory may be older than a rollover: read them again, once, before calling an answer forged.
	if out.status == secBogus && len(a.used) > 0 && !a.refused {
		r.aud.keys.forget(a.used)
		a.again = true
		out = a.follow(name, qtype)
	}
	switch out.status {
	case secBogus:
		out.ttl = 0
	case secUnchecked:
		out.ttl = 0
		if out.why == 0 { // the checks of signatures and proofs do not say which of the two stopped them
			out.why = whyLimit
			if ctx.Err() != nil {
				out.why = whyTime
			}
		}
	}
	return out
}

// follow checks name and every name its CNAMEs lead to. One bogus link makes the chain bogus; then unchecked, insecure
// and secure count in that order. But once a link is insecure, not being able to check a later one makes it no worse:
// whoever is on the path could have changed where the unsigned CNAME leads.
func (a *audit) follow(name string, qtype uint16) verdict {
	out := verdict{status: secSecure, ttl: uint32(keepKeys / time.Second)}
	seen := map[string]bool{}
	for range maxCNAMEs + 1 {
		seen[name] = true
		s := a.one(name, qtype)
		if out.status == secInsecure && s.status == secUnchecked {
			return out
		}
		out = worse(out, s.verdict)
		if s.next == "" || out.status == secBogus {
			return out
		}
		next, ok := plainName(s.next)
		if !ok || seen[next] {
			break
		}
		name = next
	}
	if out.status == secInsecure {
		return out
	}
	return worse(out, unchecked(whyLimit))
}

func worse(a, b verdict) verdict {
	rank := [...]int{secSecure: 0, secInsecure: 1, secUnchecked: 2, secBogus: 3}
	ttl := min(a.ttl, b.ttl)
	if rank[b.status] > rank[a.status] {
		a = b
	}
	a.ttl = ttl
	return a
}

// one checks the answer about name itself.
func (a *audit) one(name string, qtype uint16) step {
	if _, soa := a.w.r.localName(name); soa != nil {
		return step{verdict: verdict{status: secInsecure}} // answered here, and no zone signs it
	}
	if qtype == dns.TypeDS && name == "." {
		return step{verdict: unchecked(whyNotAsked)} // the root has no parent to ask
	}
	at := a.descend(name, qtype)
	switch {
	case at.done:
		return at
	case at.status == secInsecure:
		return step{verdict: at.verdict, next: a.unsigned(name, qtype)}
	case at.status != secSecure:
		return at
	}
	s := a.question(at.zone, name, qtype, func(m *dns.Msg) step { return a.answer(at, name, qtype, m) })
	s.ttl = min(s.ttl, at.ttl)
	return s
}

// unsigned follows a name below an unsigned delegation as people's lookups do, only to see where a CNAME or DNAME
// leads: its target may be in a signed zone. Without an answer it leads nowhere.
func (a *audit) unsigned(name string, qtype uint16) string {
	a.borrow(name)
	m, err := a.w.iterate(name, qtype, dns.ClassINET, 0)
	if err != nil || qtype == dns.TypeCNAME || hasQType(m.Answer, name, qtype) {
		return ""
	}
	return findCNAME(m.Answer, name)
}

// descend walks from the root to the signed zone that holds name, one label at a time: every name on the way is asked
// for its DS set at the zone above it, so no zone is sent more of the name than one label below it, and a cut is found
// even where the servers of the parent answer for the child. A DS set is asked for at the parent, so the walk for it
// stops one label short.
func (a *audit) descend(name string, qtype uint16) step {
	at := a.zone(step{}, ".", name)
	labels := dns.CountLabel(name)
	if qtype == dns.TypeDS {
		labels--
	}
	for i := 1; i <= labels && at.status == secSecure && !at.done; i++ {
		s := a.zone(at, lastLabels(name, i), name)
		s.ttl = min(s.ttl, at.ttl)
		at = s
	}
	return at
}

// zone is the step from at, the zone above, to c: out of memory, or asked for by one audit while the others wait.
func (a *audit) zone(at step, c, name string) step {
	s, ok, done := a.w.r.aud.keys.get(a.w.ctx, c)
	switch {
	case ok:
		if s.status == secBogus {
			a.refused = true
		} else if s.old {
			a.used = append(a.used, c)
		}
		if s.status == secSecure && s.zone == "" { // no cut: c belongs to the zone above
			s.zone, s.keys = at.zone, at.keys
		}
		return s
	case done == nil:
		return step{verdict: unchecked(whyTime)}
	}
	defer done()
	if c == "." {
		s = a.root()
	} else {
		s = a.question(at.zone, c, dns.TypeDS, func(m *dns.Msg) step { return a.cut(at, c, name, m) })
	}
	// Bogus by keys from memory may only mean that the keys are old: the second reading decides.
	old := s.status == secBogus && len(a.used) > 0 && !a.again
	if !s.done && !s.once && !old && (s.status != secUnchecked || s.why == whyRootKey) {
		kept := s
		if kept.zone != c { // no cut: the keys are those of the zone above
			kept.zone, kept.keys = "", nil
		}
		if kept.status != secSecure {
			kept.keys = nil // nobody needs them, and a bogus answer may bring many
		}
		a.w.r.aud.keys.put(c, kept)
	}
	return s
}

// root reads the keys of the root and checks them against the anchors.
func (a *audit) root() step {
	s := a.keysOf(".", trustAnchors(), uint32(keepKeys/time.Second))
	// The one failure that our own age explains: the root has a key that this build does not know.
	if s.status == secBogus && s.reason == bogusNoKey {
		return step{verdict: unchecked(whyRootKey)}
	}
	return s
}

// keysOf reads the DNSKEY set of zone and checks it against its DS set, which is already verified and good for ttl.
func (a *audit) keysOf(zone string, ds []dns.RR, ttl uint32) step {
	// A DS set with nothing we can check decides alone: the keys are not even asked for.
	if out := a.v.dnskeys(zone, ds, nil, nil); out.status == secInsecure {
		out.ttl = min(out.ttl, ttl)
		return step{verdict: out, zone: zone}
	}
	s := a.question(zone, zone, dns.TypeDNSKEY, func(m *dns.Msg) step {
		set := recordsOf(m.Answer, zone, dns.TypeDNSKEY)
		return step{verdict: a.v.dnskeys(zone, ds, set, sigsFor(m.Answer, zone, dns.TypeDNSKEY)), zone: zone, keys: set}
	})
	s.ttl = min(s.ttl, ttl)
	return s
}

// cut judges what the zone above says about c when asked for its DS set: a signed zone, an unsigned one, no zone at all
// or no such name.
func (a *audit) cut(at step, c, name string, m *dns.Msg) step {
	proofs := ofZone(at.zone, m.Ns)
	ans := authoritative(m.Answer, c, at.zone, dns.TypeDS)
	if d, ok := redirect(ans); ok {
		out := step{verdict: a.signed(at, ans[:1], m.Answer, proofs), done: true}
		if to := synthDNAME(d, name); to != nil {
			out.next = to.Target
		}
		return out
	}
	stay := step{zone: at.zone, keys: at.keys}
	if len(ans) == 1 && ans[0].Header().Rrtype == dns.TypeCNAME { // a name with a CNAME is no cut
		stay.verdict = a.signed(at, ans, m.Answer, proofs)
		stay.once = stay.status != secSecure
		return stay
	}
	section := m.Answer
	if len(ans) == 0 { // a referral brings the DS set in the authority section
		section, ans = m.Ns, recordsOf(m.Ns, c, dns.TypeDS)
	}
	if len(ans) > 0 {
		set := a.v.rrset(at.zone, at.keys, ans, sigsFor(section, c, dns.TypeDS))
		if set.status != secSecure {
			return step{verdict: set}
		}
		return a.keysOf(c, ans, set.ttl)
	}
	// No such name, or a delegation or none: the proof says which, and it need not agree with the response code (an empty
	// non-terminal is sometimes answered with NXDOMAIN).
	asks := []func(absence) secStatus{func(p absence) secStatus { return p.delegation(c) }}
	nx := m.Rcode == dns.RcodeNameError
	if nx {
		asks = slices.Insert(asks, 0, func(p absence) secStatus { return p.noName(c) })
	}
	out, held := a.absent(at, proofs, nx || len(recordsOf(proofs, at.zone, dns.TypeSOA)) > 0, asks...) // a referral has no SOA
	stay.verdict = out
	stay.done = nx && held == 0
	return stay
}

// absent reads the proofs of a response once, however much is asked of them, and returns what the first question that
// they answer says, and which one that was; the first one stands for no answer at all.
func (a *audit) absent(at step, proofs []dns.RR, soa bool, asks ...func(absence) secStatus) (verdict, int) {
	proof, read := a.v.read(at.zone, at.keys, proofs, soa)
	if proof == nil {
		return read, 0
	}
	for i, ask := range asks {
		switch status := ask(proof); status {
		case secSecure, secInsecure:
			return verdict{status: status, ttl: read.ttl}, i
		case secUnchecked:
			return verdict{}, i
		}
	}
	return bogus(bogusNoProof), 0
}

// answer judges what a signed zone says about the question itself.
func (a *audit) answer(at step, name string, qtype uint16, m *dns.Msg) step {
	proofs := ofZone(at.zone, m.Ns)
	section, ans := m.Answer, authoritative(m.Answer, name, at.zone, qtype)
	if d, ok := redirect(ans); ok {
		return step{verdict: a.signed(at, []dns.RR{d}, section, proofs), next: ans[1].(*dns.CNAME).Target}
	}
	if len(ans) == 0 && qtype == dns.TypeDS {
		section, ans = m.Ns, recordsOf(m.Ns, name, dns.TypeDS)
	}
	switch {
	case len(ans) > 0:
		out := step{verdict: a.signed(at, ans, section, proofs)}
		if c, ok := ans[0].(*dns.CNAME); ok && qtype != dns.TypeCNAME {
			out.next = c.Target
		}
		return out
	}
	asks := []func(absence) secStatus{func(p absence) secStatus { return p.noData(name, qtype) }}
	if m.Rcode == dns.RcodeNameError {
		asks = slices.Insert(asks, 0, func(p absence) secStatus { return p.noName(name) })
	} else if ns, _ := referral(m, at.zone, name); len(ns) > 0 { // the walk found no cut here
		return step{verdict: unchecked(whyNoAnswer)}
	}
	out, _ := a.absent(at, proofs, true, asks...)
	return step{verdict: out}
}

// signed checks one set of an answer. One made from a wildcard also needs the proof that nothing closer exists.
func (a *audit) signed(at step, set, section, proofs []dns.RR) verdict {
	owner, rrtype := set[0].Header().Name, set[0].Header().Rrtype
	out := a.v.rrset(at.zone, at.keys, set, sigsFor(section, owner, rrtype))
	return a.v.expansion(at.zone, at.keys, proofs, owner, out)
}

// redirect reports the DNAME and synthesised CNAME that authoritative returns for a redirected name.
func redirect(ans []dns.RR) (*dns.DNAME, bool) {
	if len(ans) != 2 {
		return nil, false
	}
	d, isDNAME := ans[0].(*dns.DNAME)
	_, isCNAME := ans[1].(*dns.CNAME)
	return d, isDNAME && isCNAME
}

// question asks the servers of zone and judges the answer. A bogus one is asked for once more, over TCP and of another
// server of the zone, the first that answers, or else of the same: a forged datagram or one server that lags behind is
// not a broken zone.
func (a *audit) question(zone, name string, qtype uint16, judge func(*dns.Msg) step) step {
	from, servers, err := a.serversOf(zone)
	if err == nil {
		err = a.count(qtype)
	}
	if err != nil {
		return a.failed(err)
	}
	var m *dns.Msg
	var answered netip.AddrPort
	err = errNoServers
	for _, s := range a.w.rc.order(servers) { // one at a time, to know which of them answered
		a.w.do = true
		m, err = a.w.ask(from, []netip.AddrPort{s}, name, qtype, dns.ClassINET)
		a.w.do = false
		if answered = s; err == nil || errors.Is(err, errBudget) || a.w.ctx.Err() != nil {
			break
		}
	}
	if err != nil {
		return a.failed(err)
	}
	out := judge(m)
	if out.status != secBogus {
		return out
	}
	others := slices.DeleteFunc(a.w.rc.order(servers), func(s netip.AddrPort) bool { return s == answered })
	for _, s := range append(others, answered) { // itself last: over TCP it may tell the truth
		if err = a.count(qtype); err != nil {
			break
		}
		a.w.do = true
		m, err = a.w.overTCP(s, name, qtype, dns.ClassINET)
		a.w.do = false
		if err == nil && m.Rcode != dns.RcodeSuccess && m.Rcode != dns.RcodeNameError {
			err = &serverRcode{rcode: m.Rcode}
		}
		if err == nil && lame(m, from, name) {
			err = errNoServers // it does not know the zone
		}
		if err == nil || errors.Is(err, errBudget) || a.w.ctx.Err() != nil {
			break
		}
	}
	if err != nil {
		return a.failed(err)
	}
	return judge(m)
}

// count takes one DS or DNSKEY question from what the audit may ask.
func (a *audit) count(qtype uint16) error {
	if qtype != dns.TypeDS && qtype != dns.TypeDNSKEY {
		return nil
	}
	if a.chain == 0 {
		return errBudget
	}
	a.chain--
	return nil
}

func (a *audit) failed(err error) step {
	why := whyNoAnswer
	switch {
	case a.w.ctx.Err() != nil:
		why = whyTime
	case errors.Is(err, errBudget):
		why = whyLimit
	}
	return step{verdict: unchecked(why)}
}

// borrow copies what recursion knows about the servers on the way to name. Nothing is written back.
func (a *audit) borrow(name string) {
	theirs := a.w.r.rec.closest(name)
	if theirs == nil {
		return
	}
	if ours := a.w.rc.closest(name); ours == nil || dns.CountLabel(ours.zone) < dns.CountLabel(theirs.zone) {
		a.w.rc.store(theirs)
	}
}

// serversOf finds servers that answer for zone, and the zone they are delegated: from the delegations at hand, or by
// asking down for the name of the zone only. The servers of a parent may answer for the child too (uk and co.uk).
func (a *audit) serversOf(zone string) (string, []netip.AddrPort, error) {
	a.borrow(zone)
	from, servers := a.w.start(zone)
	for !strings.EqualFold(from, zone) {
		resp, err := a.w.lookup(from, servers, zone, dns.TypeNS, dns.ClassINET)
		if err != nil {
			return "", nil, err
		}
		ns, child := referral(resp, from, zone)
		if len(ns) == 0 {
			d := a.w.rc.closest(from)
			if from == "." { // the root is no delegation, and arpa is served there too
				d = &delegation{zone: from, expires: delegationNow().Add(time.Hour)}
				for _, s := range a.w.rc.roots {
					if a.w.r.addrPort(s.Addr()) == s { // a delegation has no room for a port of its own
						d.addrs = append(d.addrs, s.Addr())
					}
				}
			}
			if d != nil && strings.EqualFold(d.zone, from) && hasQType(resp.Answer, zone, dns.TypeNS) {
				d.zone = zone // the child is served here too: remember it, or every question would ask for this first
				a.w.rc.store(d)
				from = zone
			}
			break
		}
		if servers, err = a.w.delegate(from, child, ns, resp, 0); err != nil {
			return "", nil, err
		}
		from = child
	}
	return from, servers, nil
}

// ofZone keeps of an authority section what zone says. A server of a parent and its child may put records of both into
// one section, and a proof is read as that of one zone. Unsigned records under zone stay, to be found unsigned.
func ofZone(zone string, section []dns.RR) []dns.RR {
	type set struct {
		owner  string
		rrtype uint16
	}
	ours, others := map[set]bool{}, map[set]bool{}
	for _, rr := range section {
		if s, ok := rr.(*dns.RRSIG); ok {
			key := set{dns.CanonicalName(s.Hdr.Name), s.TypeCovered}
			if strings.EqualFold(s.SignerName, zone) {
				ours[key] = true
			} else {
				others[key] = true
			}
		}
	}
	var out []dns.RR
	for _, rr := range section {
		h := rr.Header()
		key := set{dns.CanonicalName(h.Name), h.Rrtype}
		if s, ok := rr.(*dns.RRSIG); ok {
			if !strings.EqualFold(s.SignerName, zone) {
				continue
			}
		} else if !within(h.Name, zone) || others[key] && !ours[key] ||
			h.Rrtype == dns.TypeSOA && !strings.EqualFold(h.Name, zone) {
			continue
		}
		out = append(out, rr)
	}
	return out
}

// recordsOf returns the records of one set.
func recordsOf(section []dns.RR, owner string, rrtype uint16) []dns.RR {
	var out []dns.RR
	for _, rr := range section {
		if h := rr.Header(); h.Rrtype == rrtype && h.Class == dns.ClassINET && strings.EqualFold(h.Name, owner) {
			out = append(out, rr)
		}
	}
	return out
}

func sigsFor(section []dns.RR, owner string, covered uint16) []*dns.RRSIG {
	var out []*dns.RRSIG
	for _, rr := range section {
		if s, ok := rr.(*dns.RRSIG); ok && s.TypeCovered == covered && strings.EqualFold(s.Hdr.Name, owner) {
			out = append(out, s)
		}
	}
	return out
}

// keyMemory remembers per name what the chain found there: the keys of a signed zone, an unsigned delegation, no cut, or
// for a short while a bogus zone. It is bounded in bytes, least recently used first out. What could not be checked is
// not remembered, but for a root whose key we do not know.
type keyMemory struct {
	mu     sync.Mutex
	items  map[string]*list.Element
	lru    list.List
	size   int
	asking map[string]chan struct{} // names one audit is asking about; closed when it has
}

type keyEntry struct {
	name  string
	step  step
	since time.Time
	until time.Time
	size  int
}

// get returns what is remembered about name. If nothing is, it gives the caller its turn to find out, to be ended with
// done; others wait for it. Without ok and without done the context ended while waiting.
func (k *keyMemory) get(ctx context.Context, name string) (s step, ok bool, done func()) {
	for {
		k.mu.Lock()
		if e := k.items[name]; e != nil {
			v := e.Value.(*keyEntry)
			if left := v.until.Sub(auditNow()); left > 0 {
				k.lru.MoveToFront(e)
				s = v.step
				s.ttl = min(s.ttl, uint32(left/time.Second))
				s.old = auditNow().Sub(v.since) >= keepBogus
				k.mu.Unlock()
				return s, true, nil
			}
			k.drop(e)
		}
		busy := k.asking[name]
		if busy == nil {
			turn := make(chan struct{})
			k.asking[name] = turn
			k.mu.Unlock()
			return step{}, false, func() {
				k.mu.Lock()
				delete(k.asking, name)
				k.mu.Unlock()
				close(turn)
			}
		}
		k.mu.Unlock()
		select {
		case <-busy:
		case <-ctx.Done():
			return step{}, false, nil
		}
	}
}

// put remembers s for as long as its records and signatures allow, a day at most; a bogus zone, or a root whose key we do
// not know, for a minute.
// The keys of the zone above do not shorten it: a verified set lives by its own TTL and signature (RFC 4035 5.3.3).
func (k *keyMemory) put(name string, s step) {
	life := min(time.Duration(s.ttl)*time.Second, keepKeys)
	if s.status == secBogus || s.why == whyRootKey {
		life = keepBogus
	}
	if life <= 0 {
		return
	}
	// A rough count of what the entry holds: a key is kept as text, longer than on the wire.
	size := 300 + 2*len(name)
	for _, rr := range s.keys {
		size += 150 + 2*dns.Len(rr)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if e := k.items[name]; e != nil {
		k.drop(e)
	}
	if size > keyMemoryBytes {
		return
	}
	k.items[name] = k.lru.PushFront(&keyEntry{name: name, step: s, since: auditNow(), until: auditNow().Add(life), size: size})
	k.size += size
	for k.size > keyMemoryBytes {
		k.drop(k.lru.Back())
	}
}

func (k *keyMemory) forget(names []string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, name := range names {
		if e := k.items[name]; e != nil {
			k.drop(e)
		}
	}
}

// drop removes an entry; the caller holds the lock.
func (k *keyMemory) drop(e *list.Element) {
	v := k.lru.Remove(e).(*keyEntry)
	delete(k.items, v.name)
	k.size -= v.size
}
