package resolver

import (
	"context"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Counting DNSSEC: one lookup in Options.AuditDNSSEC that recursion answered for a client is checked again by audit, in
// the background, once its answer is ready. The answer, its time and its errors do not depend on the check, and only
// counts are kept of it: no name, no client, nothing in a log.

// maxAudits is how many checks run at one time. A check takes one goroutine, mostly waiting; two keep up with auditGap
// where servers are near.
const maxAudits = 2

// auditGap is the least time between the starts of two checks, so at most 5 a second however busy the resolver is. A
// check asks 32 questions and verifies 32 signatures at most, mostly a few: that bounds what the checks add at 160 of each
// a second, and still gives hundreds of thousands of verdicts a day. Tests shorten it.
var auditGap = 200 * time.Millisecond

// sampler picks the lookups to check.
type sampler struct {
	mu      sync.Mutex
	since   int       // lookups since the last check started
	running int       // checks running
	next    time.Time // the next one may start then
}

// sample notes a lookup that recursion answered and starts a check if one is due. A check that cannot start, because of
// the limits, is not missed out: the next lookup starts it.
func (r *Resolver) sample(q dns.Question) {
	// Signatures are not a set of their own, and only the Internet class is signed.
	if r.opts.AuditDNSSEC <= 0 || q.Qclass != dns.ClassINET || q.Qtype == dns.TypeRRSIG || r.skipRecursion() {
		return
	}
	s := &r.sampled
	s.mu.Lock()
	defer s.mu.Unlock()
	s.since++
	now := time.Now()
	if s.since < r.opts.AuditDNSSEC || s.running >= maxAudits || now.Before(s.next) {
		return
	}
	s.since, s.running, s.next = 0, s.running+1, now.Add(auditGap)
	go r.auditAndCount(q.Name, q.Qtype)
}

func (r *Resolver) auditAndCount(name string, qtype uint16) {
	defer func() {
		if recover() != nil {
			r.stats.panics.Add(1)
		}
		r.sampled.mu.Lock()
		defer r.sampled.mu.Unlock()
		r.sampled.running--
	}()
	// Not the client's context, which ends with its query. The audit gives itself the time of a recursion.
	r.count(r.audit(context.Background(), name, qtype))
}

// count adds a verdict to the one counter it belongs to.
func (r *Resolver) count(v verdict) {
	s := &r.stats
	switch {
	case v.status == secSecure:
		s.secure.Add(1)
	case v.status == secInsecure:
		s.insecure.Add(1)
	case v.status == secBogus && v.reason == bogusNoSig:
		s.noSignature.Add(1)
	case v.status == secBogus && v.reason == bogusExpired:
		s.expired.Add(1)
	case v.status == secBogus && v.reason == bogusNoProof:
		s.noProof.Add(1)
	case v.status == secBogus: // no key that fits, or a signature that does not
		s.badSignature.Add(1)
	case v.why == whyRootKey:
		s.rootKey.Add(1)
	case v.why == whyClock:
		s.clock.Add(1)
	case v.why != whyNotAsked: // there was nothing to check
		s.unchecked.Add(1)
	}
}
