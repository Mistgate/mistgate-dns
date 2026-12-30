package resolver

import (
	"bytes"
	"container/list"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

type Options struct {
	Upstreams  []string
	Fallback   []string
	Roots      []netip.AddrPort
	IPv6       bool
	CacheBytes int // memory the cache may take, overhead included; 0 = no cache
	Dial       func(context.Context, string, string) (net.Conn, error)
	RootCAs    *x509.CertPool

	NoRecursion bool // never ask the root: without Upstreams every query goes to Fallback

	// AuditDNSSEC checks one in this many lookups that recursion answered for a client, but at most 5 a second and 2 at
	// once, in the background, and counts the DNSSEC verdict; answers are not changed. 0 = no checks.
	AuditDNSSEC int

	labPort func(netip.Addr) uint16 // test-only: port for a loopback lab address
}

type Counters struct {
	Queries, Hits, StaleServed, NXDOMAIN, SERVFAIL, Refused, UpstreamErrors, Panics, Recursions, Fallbacks, BreakerTrips uint64
	Busy                                                                                                                 uint64 // queries refused because their client had too many waiting; also in SERVFAIL or StaleServed
	Blocked                                                                                                              uint64 // answers of ExchangeBlocking that a list replaced
	Forged                                                                                                               uint64 // lookups where an encrypted fallback knew a name that recursion said did not exist without SOA

	// What the checks of AuditDNSSEC found. A check adds one to one of these, unless there was nothing to check.
	DNSSECSecure, DNSSECInsecure uint64 // signed and right; unsigned
	// Wrong: signatures missing; no key or signature that fits; out of their time; no proof that there is nothing.
	DNSSECNoSignature, DNSSECBadSignature, DNSSECExpired, DNSSECNoProof uint64
	DNSSECUnchecked                                                     uint64 // could not be checked, for another reason
	DNSSECRootKey, DNSSECClock                                          uint64 // old anchors in this build; a clock set back
}
type counters struct {
	queries, hits, stale, nxdomain, servfail, refused, upstreamErrors, panics, recursions, fallbacks, busy, blocked, forged atomic.Uint64

	secure, insecure, noSignature, badSignature, expired, noProof, unchecked, rootKey, clock atomic.Uint64 // dnssec_count.go
}
type entry struct {
	servfail        bool
	key             [32]byte
	wire            []byte
	stored, expires time.Time
	ttl             time.Duration
	prefetching     bool
}

// entryOverhead is what an entry takes besides its message: the entry itself, its place in the list and in the map with its
// free slots, and rounding by the allocator. Most answers are shorter than that.
const entryOverhead = 350

func (e *entry) cost() int { return cap(e.wire) + entryOverhead }

type shard struct {
	sync.Mutex
	items       map[[32]byte]*list.Element
	lru         list.List
	size, limit int
}
type bucket struct {
	tokens float64
	at     time.Time
}
type flight struct {
	done chan struct{}
	wire []byte
	err  error
}
type Resolver struct {
	opts      Options
	shards    [16]shard
	buckets   map[[32]byte]bucket
	busy      map[[32]byte]*share // what each client uses of slots, under bucketMu
	bucketMu  sync.Mutex
	lastSweep time.Time
	flights   map[[32]byte]*flight
	flightMu  sync.Mutex
	slots     chan struct{}
	dohs      map[string]*http.Client // one per DoH upstream, so HTTP/2 connections are reused
	dead      map[string]time.Time    // forwarders that do not answer, asked last, and when to check them again
	deadMu    sync.Mutex
	probing   sync.Map // forwarders being checked right now
	stats     counters
	rec       *recursor
	aud       *auditor // the DNSSEC audit, see dnssec_chain.go
	sampled   sampler  // which lookups it checks
}

func New(opts Options) *Resolver {
	opts.Upstreams = append([]string(nil), opts.Upstreams...)
	opts.Fallback = append([]string(nil), opts.Fallback...)
	opts.Roots = append([]netip.AddrPort(nil), opts.Roots...)
	if opts.Dial == nil {
		opts.Dial = (&net.Dialer{}).DialContext
	}
	r := &Resolver{opts: opts, buckets: make(map[[32]byte]bucket), busy: make(map[[32]byte]*share), flights: make(map[[32]byte]*flight), slots: make(chan struct{}, 512), dead: make(map[string]time.Time)}
	r.rec = newRecursor(&r.opts)
	r.aud = newAuditor(&r.opts)
	if opts.CacheBytes < 0 {
		opts.CacheBytes = 0
	}
	r.dohs = make(map[string]*http.Client)
	for _, up := range append(append([]string(nil), opts.Upstreams...), opts.Fallback...) {
		if u, err := url.Parse(up); err == nil && u.Scheme == "https" {
			r.dohs[u.String()] = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Transport: &http.Transport{Proxy: nil, DialContext: opts.Dial, ForceAttemptHTTP2: true, MaxIdleConnsPerHost: 4, IdleConnTimeout: 90 * time.Second,
				// A connection that went silent is noticed by a ping; without one it is used for minutes more.
				HTTP2:           &http.HTTP2Config{SendPingTimeout: 10 * time.Second, PingTimeout: 3 * time.Second},
				TLSClientConfig: &tls.Config{ServerName: u.Hostname(), RootCAs: opts.RootCAs, MinVersion: tls.VersionTLS12}}}
		}
	}
	for i := range r.shards {
		r.shards[i].items = make(map[[32]byte]*list.Element)
		r.shards[i].limit = opts.CacheBytes / len(r.shards)
		if i < opts.CacheBytes%len(r.shards) {
			r.shards[i].limit++
		}
	}
	return r
}
func (r *Resolver) Stats() Counters {
	s := &r.stats
	return Counters{
		Queries: s.queries.Load(), Hits: s.hits.Load(), StaleServed: s.stale.Load(), NXDOMAIN: s.nxdomain.Load(),
		SERVFAIL: s.servfail.Load(), Refused: s.refused.Load(), UpstreamErrors: s.upstreamErrors.Load(), Panics: s.panics.Load(),
		Recursions: s.recursions.Load(), Fallbacks: s.fallbacks.Load(), BreakerTrips: r.rec.breaker.count(),
		Busy: s.busy.Load(), Blocked: s.blocked.Load(), Forged: s.forged.Load(),
		DNSSECSecure: s.secure.Load(), DNSSECInsecure: s.insecure.Load(), DNSSECNoSignature: s.noSignature.Load(),
		DNSSECBadSignature: s.badSignature.Load(), DNSSECExpired: s.expired.Load(), DNSSECNoProof: s.noProof.Load(),
		DNSSECUnchecked: s.unchecked.Load(), DNSSECRootKey: s.rootKey.Load(), DNSSECClock: s.clock.Load(),
	}
}

// allow applies the per-client token bucket. The agent's own lookups (client "") are not limited.
func (r *Resolver) allow(client string) bool {
	if client == "" {
		return true
	}
	key := sha256.Sum256([]byte(client))
	now := time.Now()
	r.bucketMu.Lock()
	defer r.bucketMu.Unlock()
	b, ok := r.buckets[key]
	if !ok {
		if len(r.buckets) >= maxBuckets {
			if now.Sub(r.lastSweep) >= time.Second {
				r.lastSweep = now
				for k, v := range r.buckets {
					if now.Sub(v.at) > 4*time.Second {
						delete(r.buckets, k)
					}
				}
			}
			if len(r.buckets) >= maxBuckets {
				return true // fail open: tunnel clients are authenticated; refusing every new one is worse
			}
		}
		b = bucket{200, now}
	}
	b.tokens += now.Sub(b.at).Seconds() * 50
	if b.tokens > 200 {
		b.tokens = 200
	}
	b.at = now
	allowed := b.tokens >= 1
	if allowed {
		b.tokens--
	}
	r.buckets[key] = b
	return allowed
}

const maxBuckets = 16384

// maxClientBusy is how many queries of one client may wait for an upstream at once: the slots are shared by everyone, and
// a client asking for dead names would hold them all.
const maxClientBusy = 64

// clientWait is how long a query over that number waits for one of the client's others to finish. A page with a hundred new
// names needs it: a refused name is not asked again.
var clientWait = time.Second

// share is the part of the slots one client may use.
type share struct {
	slots chan struct{}
	users int // queries that hold a slot or wait for one, under bucketMu; the last one removes the share
}

// enter takes one of the client's slots for a query that is about to wait for an upstream, waiting for one up to wait;
// leave gives it back.
func (r *Resolver) enter(ctx context.Context, client string, wait time.Duration) bool {
	if client == "" {
		return true
	}
	key := sha256.Sum256([]byte(client))
	r.bucketMu.Lock()
	s := r.busy[key]
	if s == nil {
		s = &share{slots: make(chan struct{}, maxClientBusy)}
		r.busy[key] = s
	}
	s.users++
	r.bucketMu.Unlock()
	select {
	case s.slots <- struct{}{}:
		return true
	default:
	}
	if wait > 0 {
		t := time.NewTimer(wait)
		defer t.Stop()
		select {
		case s.slots <- struct{}{}:
			return true
		case <-t.C:
		case <-ctx.Done():
		}
	}
	r.dropShare(key, s)
	return false
}

func (r *Resolver) leave(client string) {
	if client == "" {
		return
	}
	key := sha256.Sum256([]byte(client))
	r.bucketMu.Lock()
	s := r.busy[key]
	r.bucketMu.Unlock()
	<-s.slots
	r.dropShare(key, s)
}

func (r *Resolver) dropShare(key [32]byte, s *share) {
	r.bucketMu.Lock()
	defer r.bucketMu.Unlock()
	if s.users--; s.users == 0 {
		delete(r.busy, key)
	}
}

// Compressed names make a small message huge once it is unpacked: two bytes that point to a long name become a string of
// up to a kilobyte. So its size, its record counts and the types of its records are looked at first.
const (
	maxQuery        = 4096
	maxReply        = 16384
	maxReplyRecords = 400
	maxAuthority    = 64 // a referral names 13 servers, a signed one has a few records more
)

// plausibleQuery says whether a client's message can be a query: one question, no answers, at most OPT and a signature.
func plausibleQuery(b []byte) bool {
	return len(b) >= 12 && len(b) <= maxQuery &&
		binary.BigEndian.Uint16(b[4:]) == 1 && binary.BigEndian.Uint16(b[6:]) == 0 &&
		binary.BigEndian.Uint16(b[8:]) == 0 && binary.BigEndian.Uint16(b[10:]) <= 2 &&
		eachRecord(b, func(rrtype uint16) bool {
			return rrtype == dns.TypeOPT || rrtype == dns.TypeTSIG || rrtype == dns.TypeSIG
		})
}

// plausibleReply says whether an upstream's message may be unpacked. HIP is the one type miekg/dns reads a whole list of
// compressed names from: a single record of 64 KiB takes 34 MiB. Nobody asks for it here.
func plausibleReply(b []byte) bool {
	return len(b) >= 12 && len(b) <= maxReply && binary.BigEndian.Uint16(b[4:]) <= 1 && binary.BigEndian.Uint16(b[8:]) <= maxAuthority &&
		int(binary.BigEndian.Uint16(b[6:]))+int(binary.BigEndian.Uint16(b[8:]))+int(binary.BigEndian.Uint16(b[10:])) <= maxReplyRecords &&
		eachRecord(b, func(rrtype uint16) bool { return rrtype != dns.TypeHIP })
}

// eachRecord walks the records of a message without unpacking them and says whether ok holds for the type of each. A
// message cut short passes: Unpack stops at the same place.
func eachRecord(b []byte, ok func(rrtype uint16) bool) bool {
	off := 12
	name := func() bool { // moves off past a name; false = the message ends in it
		for off < len(b) {
			switch n := int(b[off]); {
			case n == 0:
				off++
				return true
			case n >= 0xc0:
				off += 2
				return true
			default:
				off += 1 + n
			}
		}
		return false
	}
	for range binary.BigEndian.Uint16(b[4:]) {
		if !name() {
			return true
		}
		off += 4
	}
	for range int(binary.BigEndian.Uint16(b[6:])) + int(binary.BigEndian.Uint16(b[8:])) + int(binary.BigEndian.Uint16(b[10:])) {
		if !name() || off+10 > len(b) {
			return true
		}
		if !ok(binary.BigEndian.Uint16(b[off:])) {
			return false
		}
		off += 10 + int(binary.BigEndian.Uint16(b[off+8:]))
	}
	return true
}

func unpackReply(b []byte) (*dns.Msg, error) {
	if !plausibleReply(b) {
		return nil, errors.New("not an honest DNS answer")
	}
	m := new(dns.Msg)
	return m, m.Unpack(b)
}

func readReply(c *dns.Conn) (*dns.Msg, error) {
	b, err := c.ReadMsgHeader(nil)
	if err != nil {
		return nil, err
	}
	return unpackReply(b)
}

var errClientBusy = errors.New("too many queries of this client wait for an upstream")

// staleAfter is how long a client waits for a fresh answer before a stale one is served (RFC 8767 suggests 1.8 s).
var staleAfter = 1800 * time.Millisecond

func response(q *dns.Msg, code int) *dns.Msg {
	m := new(dns.Msg)
	if q != nil {
		m.SetRcode(q, code)
	} else {
		m.Response = true
		m.Rcode = code
	}
	m.RecursionAvailable = true
	return m
}
func pack(m *dns.Msg) []byte {
	b, err := m.Pack()
	if err != nil {
		b, _ = response(nil, dns.RcodeServerFailure).Pack()
	}
	return b
}
func (r *Resolver) Exchange(ctx context.Context, query []byte, client string) []byte {
	return r.exchange(ctx, query, client, false, nil)
}
func (r *Resolver) ExchangeTCP(ctx context.Context, query []byte, client string) []byte {
	return r.exchange(ctx, query, client, true, nil)
}

// ExchangeBlocking answers like Exchange, or ExchangeTCP, except for the names on the list. The list comes with every query:
// it may change at any time, and clients with and without one share the cache. nil blocks nothing.
func (r *Resolver) ExchangeBlocking(ctx context.Context, query []byte, client string, tcp bool, list *Blocklist) []byte {
	return r.exchange(ctx, query, client, tcp, list)
}
func (r *Resolver) exchange(ctx context.Context, wire []byte, client string, tcp bool, list *Blocklist) (out []byte) {
	r.stats.queries.Add(1)
	var q dns.Msg
	edns, do := false, false
	defer func() {
		if recover() != nil {
			r.stats.panics.Add(1)
			r.stats.servfail.Add(1)
			m := response(&q, dns.RcodeServerFailure)
			if edns {
				m.SetEdns0(1232, do)
			}
			out = pack(m)
		}
	}()
	allowed := r.allow(client)
	if !plausibleQuery(wire) {
		m := response(nil, dns.RcodeFormatError)
		if len(wire) >= 2 {
			m.Id = binary.BigEndian.Uint16(wire)
		}
		return pack(m)
	}
	if err := q.Unpack(wire); err != nil || q.Response || len(q.Question) != 1 {
		return pack(response(&q, dns.RcodeFormatError))
	}
	size := 512
	if o := q.IsEdns0(); o != nil {
		edns, do = true, o.Do()
		size = int(o.UDPSize())
		if size < 512 {
			size = 512
		}
		if size > 1232 {
			size = 1232
		}
		opts := o.Option[:0]
		for _, v := range o.Option {
			if v.Option() != dns.EDNS0SUBNET {
				opts = append(opts, v)
			}
		}
		o.Option = opts
	}
	var ans *dns.Msg
	recursed := false // recursion's own answer is what this client gets: the one lookup that may be checked for DNSSEC
	if !allowed {
		r.stats.refused.Add(1)
		ans = response(&q, dns.RcodeRefused)
	} else if q.Opcode != dns.OpcodeQuery {
		ans = response(&q, dns.RcodeNotImplemented)
	} else if q.Question[0].Qtype == dns.TypeANY {
		ans = response(&q, dns.RcodeSuccess)
		ans.Answer = []dns.RR{&dns.HINFO{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeHINFO, Class: q.Question[0].Qclass, Ttl: 0}, Cpu: "RFC8482"}}
	} else if local := r.localAnswer(&q); local != nil {
		ans = local
	} else if blocked, allowed := list.find(q.Question[0].Name); blocked {
		r.stats.blocked.Add(1)
		ans = blockedAnswer(&q)
	} else {
		key := cacheKey(&q)
		cached, state := r.get(key)
		if state == 1 {
			r.stats.hits.Add(1)
			ans = cached
			if r.prefetchDue(key) && r.enter(ctx, client, 0) {
				fresh := q.Copy()
				go func() {
					defer r.leave(client)
					r.prefetch(key, fresh)
				}()
			}
		} else {
			b, byRecursion, err := r.resolveWait(ctx, key, q.Copy(), state == 2, client)
			recursed = byRecursion
			if errors.Is(err, errClientBusy) {
				r.stats.busy.Add(1)
			}
			if err != nil {
				if state == 2 {
					ans = cached
					setTTL(ans, 30)
					r.stats.stale.Add(1)
				} else {
					ans = response(&q, dns.RcodeServerFailure)
				}
			} else {
				ans = new(dns.Msg)
				if ans.Unpack(b) != nil {
					ans = response(&q, dns.RcodeServerFailure)
				}
			}
		}
		// The cache keeps the real answer: others may ask without a list.
		if list != nil && !allowed && list.leadsToBlocked(ans) {
			r.stats.blocked.Add(1)
			ans = blockedAnswer(&q)
			recursed = false
		}
	}
	ans.Id = q.Id
	ans.Question = append([]dns.Question(nil), q.Question...)
	ownersAsAsked(ans, q.Question[0].Name)
	ans.Authoritative = false
	ans.RecursionAvailable = true
	ans.AuthenticatedData = ans.AuthenticatedData && (do || q.AuthenticatedData)
	ans.RecursionDesired = q.RecursionDesired
	ans.CheckingDisabled = q.CheckingDisabled
	// The client gets our own OPT, never the upstream's (its size, cookies, NSID).
	extra := ans.Extra[:0]
	for _, rr := range ans.Extra {
		if rr.Header().Rrtype != dns.TypeOPT {
			extra = append(extra, rr)
		}
	}
	ans.Extra = extra
	if edns {
		ans.SetEdns0(1232, do)
	}
	if ans.Rcode == dns.RcodeNameError {
		r.stats.nxdomain.Add(1)
	}
	if ans.Rcode == dns.RcodeServerFailure {
		r.stats.servfail.Add(1)
	}
	if !tcp {
		ans.Truncate(size)
	}
	out = pack(ans)
	// The lookups of the program itself are not those of people.
	if recursed && client != "" {
		r.sample(q.Question[0])
	}
	return out
}
func cacheKey(q *dns.Msg) [32]byte {
	d := q.Question[0]
	do := false
	if o := q.IsEdns0(); o != nil {
		do = o.Do()
	}
	return sha256.Sum256([]byte(fmt.Sprintf("%s|%d|%d|%t|%t", strings.ToLower(d.Name), d.Qtype, d.Qclass, do, q.CheckingDisabled)))
}
func (r *Resolver) get(k [32]byte) (*dns.Msg, int) {
	s := &r.shards[int(k[0])%len(r.shards)]
	s.Lock()
	defer s.Unlock()
	e := s.items[k]
	if e == nil {
		return nil, 0
	}
	v := e.Value.(*entry)
	now := time.Now()
	if now.After(v.expires.Add(24*time.Hour)) || (v.servfail && !now.Before(v.expires)) {
		s.lru.Remove(e)
		delete(s.items, k)
		s.size -= v.cost()
		return nil, 0
	}
	m := new(dns.Msg)
	if m.Unpack(v.wire) != nil {
		return nil, 0
	}
	s.lru.MoveToFront(e)
	if !now.Before(v.expires) {
		return m, 2
	}
	age := uint32(now.Sub(v.stored) / time.Second)
	for _, section := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range section {
			if rr.Header().Rrtype != dns.TypeOPT {
				if rr.Header().Ttl > age {
					rr.Header().Ttl -= age
				} else {
					rr.Header().Ttl = 0
				}
			}
		}
	}
	return m, 1
}
func (r *Resolver) prefetchDue(k [32]byte) bool {
	s := &r.shards[int(k[0])%len(r.shards)]
	s.Lock()
	defer s.Unlock()
	e := s.items[k]
	if e == nil {
		return false
	}
	v := e.Value.(*entry)
	window := max(v.ttl/10, time.Second)
	if v.servfail || v.prefetching || time.Until(v.expires) > window {
		return false
	}
	v.prefetching = true
	return true
}
func (r *Resolver) prefetch(k [32]byte, q *dns.Msg) {
	defer func() {
		if recover() != nil {
			r.stats.panics.Add(1)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	r.resolve(ctx, k, q, true)
}
func setTTL(m *dns.Msg, ttl uint32) {
	for _, section := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range section {
			if rr.Header().Rrtype != dns.TypeOPT {
				rr.Header().Ttl = ttl
			}
		}
	}
}

// maxNegativeTTL is how long "no such name" is believed: many zones allow a day, and a name may be created meanwhile.
const maxNegativeTTL = 900

func (r *Resolver) put(k [32]byte, m *dns.Msg) {
	if m.Truncated || (m.Rcode != dns.RcodeSuccess && m.Rcode != dns.RcodeNameError && m.Rcode != dns.RcodeServerFailure) {
		return
	}
	ttl := uint32(86400)
	found := false
	for _, rr := range m.Answer {
		if rr.Header().Ttl < ttl {
			ttl = rr.Header().Ttl
		}
		found = true
	}
	{
		for _, rr := range m.Ns {
			if soa, ok := rr.(*dns.SOA); ok {
				t := soa.Minttl
				if soa.Hdr.Ttl < t {
					t = soa.Hdr.Ttl
				}
				if t < ttl {
					ttl = t
				}
				found = true
			}
		}
	}
	hasAnswer := false
	if len(m.Question) == 1 {
		for _, rr := range m.Answer {
			if rr.Header().Rrtype == m.Question[0].Qtype {
				hasAnswer = true
				break
			}
		}
	}
	if m.Rcode != dns.RcodeServerFailure && (m.Rcode == dns.RcodeNameError || !hasAnswer) {
		if !hasSOA(m) {
			return
		}
		ttl = min(ttl, maxNegativeTTL)
	}
	if m.Rcode == dns.RcodeServerFailure {
		ttl, found = 5, true
	}
	if !found || ttl == 0 {
		return
	}
	m = m.Copy()
	m.Extra = nil
	for _, section := range [][]dns.RR{m.Answer, m.Ns} {
		for _, rr := range section {
			if rr.Header().Ttl > ttl {
				rr.Header().Ttl = ttl
			}
		}
	}
	b, err := m.Pack()
	if err != nil {
		return
	}
	s := &r.shards[int(k[0])%len(r.shards)]
	s.Lock()
	defer s.Unlock()
	now := time.Now()
	v := &entry{key: k, wire: b, stored: now, expires: now.Add(time.Duration(ttl) * time.Second), ttl: time.Duration(ttl) * time.Second, servfail: m.Rcode == dns.RcodeServerFailure}
	if v.cost() > s.limit {
		return
	}
	if e := s.items[k]; e != nil {
		s.size -= e.Value.(*entry).cost()
		s.lru.Remove(e)
		delete(s.items, k)
	}
	s.items[k] = s.lru.PushFront(v)
	s.size += v.cost()
	for s.size > s.limit {
		e := s.lru.Back()
		v := e.Value.(*entry)
		delete(s.items, v.key)
		s.size -= v.cost()
		s.lru.Remove(e)
	}
}

// resolveWait waits for resolve; with a stale answer at hand it gives up after staleAfter and lets resolve finish
// in the background, so the next client gets the fresh answer.
func (r *Resolver) resolveWait(
	ctx context.Context, k [32]byte, q *dns.Msg, haveStale bool, client string,
) (wire []byte, recursed bool, err error) {
	wait := clientWait
	if haveStale {
		wait = 0 // the stale answer is better now
	}
	if !r.enter(ctx, client, wait) {
		return nil, false, errClientBusy
	}
	if !haveStale {
		defer r.leave(client)
		return r.resolve(ctx, k, q, false)
	}
	type result struct {
		b        []byte
		recursed bool
		err      error
	}
	ch := make(chan result, 1)
	go func() {
		defer r.leave(client) // it holds its slot after the client got the stale answer
		b, recursed, err := r.resolve(context.WithoutCancel(ctx), k, q, false)
		ch <- result{b, recursed, err}
	}()
	t := time.NewTimer(staleAfter)
	defer t.Stop()
	select {
	case res := <-ch:
		return res.b, res.recursed, res.err
	case <-t.C:
		return nil, false, errors.New("upstream slow")
	case <-ctx.Done():
		return nil, false, ctx.Err()
	}
}

// resolve looks q up, one lookup for all who ask at once, and keeps the answer. recursed: this call did the lookup, and
// the answer is recursion's own.
func (r *Resolver) resolve(
	ctx context.Context, k [32]byte, q *dns.Msg, prefetch bool,
) (out []byte, recursed bool, resultErr error) {
	r.flightMu.Lock()
	if f := r.flights[k]; f != nil {
		r.flightMu.Unlock()
		select {
		case <-f.done:
			return f.wire, false, f.err
		case <-ctx.Done():
			return nil, false, ctx.Err()
		}
	}
	f := &flight{done: make(chan struct{})}
	r.flights[k] = f
	r.flightMu.Unlock()
	defer func() {
		if p := recover(); p != nil {
			f.err = errors.New("resolver panic")
			resultErr = f.err
			r.stats.panics.Add(1)
		}
		r.flightMu.Lock()
		delete(r.flights, k)
		close(f.done)
		r.flightMu.Unlock()
	}()
	if !prefetch {
		if cached, state := r.get(k); state == 1 {
			f.wire = pack(cached)
			return f.wire, false, nil
		}
	}
	select {
	case r.slots <- struct{}{}:
		defer func() { <-r.slots }()
	default:
		f.err = errors.New("resolver busy")
		return nil, false, f.err
	}
	// The leader works for every waiter, so one client going away must not cancel it.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), queryTimeout)
	defer cancel()
	// The answer is for everyone, so it does not keep the case that one client asked with.
	q.Question[0].Name = strings.ToLower(q.Question[0].Name)
	var m *dns.Msg
	if len(r.opts.Upstreams) > 0 {
		m, f.err = r.forwardAll(ctx, q)
	} else {
		m, recursed, f.err = r.recursive(ctx, q)
	}
	if f.err != nil {
		// Cache the failure briefly only when nothing better is stored: a prefetch or a stale entry keeps its answer.
		if _, state := r.get(k); prefetch || state != 0 {
			return nil, false, f.err
		}
		m = response(q, dns.RcodeServerFailure)
		f.err = nil
	}
	r.put(k, m)
	f.wire = pack(m)
	return f.wire, recursed, nil
}

// queryTimeout is how long a query may look for its answer. Forwarders share what is left of it.
const queryTimeout = 5 * time.Second

// usable says whether a forwarder's answer is about the name rather than about the forwarder.
func usable(m *dns.Msg, err error) bool {
	return err == nil && (m.Rcode == dns.RcodeSuccess || m.Rcode == dns.RcodeNameError)
}

// forwarders returns list with the dead ones last, so that they do not cost every query their timeout.
func (r *Resolver) forwarders(list []string) []string {
	var alive, dead []string
	for _, up := range list {
		if r.isDead(up) {
			dead = append(dead, up)
		} else {
			alive = append(alive, up)
		}
	}
	return append(alive, dead...)
}

// deadFor is how long a dead forwarder is left alone before it is checked again.
const deadFor = 30 * time.Second

// tcpOnly marks the key of a forwarder address whose TCP is checked rather than the forwarder as a whole.
const tcpOnly = "tcp|"

// isDead says whether the last check of a forwarder failed. It stays dead until one succeeds, and queries never wait for
// that: a check that is due runs in the background.
func (r *Resolver) isDead(key string) bool {
	r.deadMu.Lock()
	due, dead := r.dead[key]
	r.deadMu.Unlock()
	if dead && time.Now().After(due) {
		r.check(key)
	}
	return dead
}

// check asks a forwarder that failed a query a question of our own, in the background, and remembers how that went. The
// failed query itself proves nothing: a client with a domain of its own can make any forwarder run out of time.
func (r *Resolver) check(key string) {
	if _, busy := r.probing.LoadOrStore(key, true); busy {
		return
	}
	go func() {
		defer r.probing.Delete(key)
		defer func() {
			if recover() != nil {
				r.stats.panics.Add(1)
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		q := randomQuestion()
		var m *dns.Msg
		var err error
		if addr, ok := strings.CutPrefix(key, tcpOnly); ok {
			m, err = r.attempt(ctx, "tcp", addr, "", q, 1500*time.Millisecond)
		} else {
			m, err = r.forward(ctx, key, q)
		}
		r.deadMu.Lock()
		defer r.deadMu.Unlock()
		if usable(m, err) {
			delete(r.dead, key)
		} else {
			r.dead[key] = time.Now().Add(deadFor)
		}
	}()
}

// forwardAll sends the query to the configured upstreams in order.
func (r *Resolver) forwardAll(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	list := r.forwarders(r.opts.Upstreams)
	for i, up := range list {
		m, err := r.forwardWithin(ctx, len(list)-i, up, q)
		if usable(m, err) {
			return m, nil
		}
		r.check(up)
		r.stats.upstreamErrors.Add(1)
	}
	return nil, errors.New("upstreams unavailable")
}

// recursive answers from the root, and on failure hands the same query to the
// fallback forwarders. While the circuit breaker is open it skips recursion
// entirely and goes straight to the fallback. recursed: the answer is recursion's.
func (r *Resolver) recursive(ctx context.Context, q *dns.Msg) (_ *dns.Msg, recursed bool, _ error) {
	if r.skipRecursion() {
		r.stats.fallbacks.Add(1)
		m, err := r.fallback(ctx, q)
		return m, false, err
	}
	r.stats.recursions.Add(1)
	m, err := r.recurseSoft(ctx, q)
	ok := err == nil && m != nil && m.Rcode != dns.RcodeServerFailure && m.Rcode != dns.RcodeRefused
	if len(r.opts.Fallback) > 0 && r.rec.breaker.record(time.Now(), !ok) {
		go r.checkRecursion()
	}
	if ok {
		if m.Rcode == dns.RcodeNameError && !hasSOA(m) {
			better := r.secondOpinion(ctx, q, m)
			return better, better == m, nil
		}
		return m, true, nil
	}
	if len(r.opts.Fallback) == 0 {
		if err == nil {
			err = errors.New("recursion failed")
		}
		return nil, false, err
	}
	r.stats.fallbacks.Add(1)
	m, err = r.fallback(ctx, q)
	return m, false, err
}

// checkRecursion looks up a name of our own, and trips the breaker when that fails too. It tries twice, so that a few lost
// packets are not enough: the second time the servers that kept silent are asked last.
func (r *Resolver) checkRecursion() {
	works := false
	defer func() {
		if recover() != nil {
			r.stats.panics.Add(1)
		}
		r.rec.breaker.checked(time.Now(), works)
	}()
	for range 2 {
		if m, err := r.recurseSoft(context.Background(), randomQuestion()); usable(m, err) {
			works = true
			return
		}
	}
}

func (r *Resolver) skipRecursion() bool {
	return r.opts.NoRecursion || len(r.opts.Fallback) > 0 && !r.rec.breaker.open(time.Now())
}

// Check is what Resolver.Check found.
type Check struct {
	Fallback bool // recursion does not answer or is skipped after many failures: the fallback forwarders were asked
	Took     time.Duration
}

// Check asks for a random name under com, as a client would get it but past the cache, and says how that went. An error
// means that nobody answered. Of the counters only UpstreamErrors may change.
func (r *Resolver) Check(ctx context.Context) (c Check, err error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout) // no longer than a client gets
	defer cancel()
	start := time.Now()
	defer func() {
		if recover() != nil {
			r.stats.panics.Add(1)
			err = errors.New("resolver panic")
		}
		c.Took = time.Since(start)
	}()
	q := randomQuestion()
	var m *dns.Msg
	switch {
	case len(r.opts.Upstreams) > 0:
		m, err = r.forwardAll(ctx, q)
	case r.skipRecursion():
		c.Fallback = !r.opts.NoRecursion
		m, err = r.fallback(ctx, q)
	default:
		if m, err = r.recurseSoft(ctx, q); !usable(m, err) && len(r.opts.Fallback) > 0 {
			c.Fallback = true
			m, err = r.fallback(ctx, q)
		}
	}
	if err == nil && !usable(m, nil) {
		err = errors.New("no usable answer")
	}
	return c, err
}

// randomQuestion asks for a name that nobody has in a cache: a resolver that lost its network still answers what it has.
func randomQuestion() *dns.Msg {
	q := new(dns.Msg)
	q.SetQuestion(fmt.Sprintf("%04x%04x%04x.com.", randomID(), randomID(), randomID()), dns.TypeNS)
	return q
}

// opinionTimeout bounds all servers asked for a second opinion together: an honest zone may leave out the SOA too, and its
// "no such name" is not cached.
const opinionTimeout = 2500 * time.Millisecond

// secondOpinion checks a "no such name" without SOA, the m of recursion. "No such record" without SOA is not checked: honest
// servers say it often. Only encrypted servers are asked, a plain answer can be forged on the same path as recursion, and
// dead ones are left out. A negative answer without SOA from them proves no more than m does: the next one is asked.
func (r *Resolver) secondOpinion(ctx context.Context, q, m *dns.Msg) *dns.Msg {
	ctx, cancel := context.WithTimeout(ctx, opinionTimeout)
	defer cancel()
	var candidates []string
	for _, up := range r.opts.Fallback {
		if encrypted(up) && !r.isDead(up) {
			candidates = append(candidates, up)
		}
	}
	for i, up := range candidates {
		f, err := r.forwardWithin(ctx, len(candidates)-i, up, q)
		if !usable(f, err) {
			r.check(up)
			continue
		}
		if suspiciousNegative(f) {
			continue
		}
		if f.Rcode == dns.RcodeSuccess {
			r.stats.forged.Add(1)
		}
		return f
	}
	return m
}

// fallback sends the query to the configured forwarders in order. A negative answer without SOA is what a provider's
// resolver says about a blocked name, so it counts only when no other forwarder knows better.
func (r *Resolver) fallback(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	var negative *dns.Msg
	list := r.forwarders(r.opts.Fallback)
	for i, up := range list {
		f, ferr := r.forwardWithin(ctx, len(list)-i, up, q)
		if !usable(f, ferr) {
			r.check(up)
			continue
		}
		if !suspiciousNegative(f) {
			return f, nil
		}
		negative = f
	}
	if negative != nil {
		return negative, nil
	}
	return nil, errors.New("fallback unavailable")
}

// recurseSoft gives recursion a short window when a fallback exists, so a slow
// recursion does not hold the client.
func (r *Resolver) recurseSoft(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	if len(r.opts.Fallback) == 0 {
		return r.recurse(ctx, q)
	}
	type result struct {
		m   *dns.Msg
		err error
	}
	ch := make(chan result, 1)
	go func() {
		defer func() {
			if p := recover(); p != nil {
				r.stats.panics.Add(1)
				ch <- result{err: errors.New("resolver panic")}
			}
		}()
		// Not cancelled when the client moves on to the fallback: finishing warms the delegation cache.
		m, err := r.recurse(context.WithoutCancel(ctx), q.Copy())
		ch <- result{m, err}
	}()
	t := time.NewTimer(recursionSoftTimeout)
	defer t.Stop()
	select {
	case res := <-ch:
		return res.m, res.err
	case <-t.C:
		return nil, errors.New("recursion slow")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// forwardWithin gives a forwarder its part of the time that is left, so that silent ones do not use up the time of the
// last. left counts this one and those after it.
func (r *Resolver) forwardWithin(ctx context.Context, left int, up string, q *dns.Msg) (*dns.Msg, error) {
	if d, ok := ctx.Deadline(); ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Until(d)/time.Duration(left))
		defer cancel()
	}
	m, err := r.forward(ctx, up, q)
	if m != nil && !encrypted(up) {
		m.AuthenticatedData = false // anyone on the way could have set it
	}
	return m, err
}

// encrypted says whether up is asked over HTTPS or TLS.
func encrypted(up string) bool {
	_, port, err := net.SplitHostPort(up)
	return strings.HasPrefix(up, "https://") || err == nil && port == "853"
}
func (r *Resolver) forward(ctx context.Context, up string, q *dns.Msg) (*dns.Msg, error) {
	if strings.HasPrefix(up, "https://") {
		u, err := url.Parse(up)
		if err != nil || net.ParseIP(u.Hostname()) == nil {
			return nil, errors.New("invalid upstream")
		}
		attempt, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		defer cancel()
		return r.doh(attempt, u, q)
	}
	host, port, err := net.SplitHostPort(up)
	if err != nil {
		host = up
		port = "53"
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return nil, errors.New("invalid upstream")
	}
	addr := net.JoinHostPort(host, port)
	if port == "853" {
		return r.attempt(ctx, "tcp-tls", addr, host, q, 2500*time.Millisecond)
	}
	noTCP := r.isDead(tcpOnly + addr)
	if !noTCP {
		wait := 1500 * time.Millisecond
		if d, ok := ctx.Deadline(); ok {
			wait = min(wait, time.Until(d)/2) // UDP needs its half where TCP is cut
		}
		if m, err := r.attempt(ctx, "tcp", addr, host, q, wait); err == nil {
			return m, nil
		}
	}
	m, err := r.attempt(ctx, "udp", addr, host, q, 1500*time.Millisecond)
	if err != nil {
		return nil, err
	}
	if !noTCP {
		r.check(tcpOnly + addr) // UDP works: is it TCP that does not, or was it this name?
	}
	if m.Truncated || ((m.Rcode == dns.RcodeNameError || (m.Rcode == dns.RcodeSuccess && len(m.Answer) == 0)) && !hasSOA(m)) {
		return r.attempt(ctx, "tcp", addr, host, q, 1500*time.Millisecond)
	}
	return m, nil
}
func (r *Resolver) attempt(ctx context.Context, network, addr, host string, q *dns.Msg, timeout time.Duration) (*dns.Msg, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return r.dnsExchange(ctx, network, addr, host, q)
}
func hasSOA(m *dns.Msg) bool {
	for _, rr := range m.Ns {
		if rr.Header().Rrtype == dns.TypeSOA {
			return true
		}
	}
	return false
}

// fresh is the query a forwarder gets: the client's question and flags, and nothing else of its message. A signature or an
// EDNS version of the client would make the forwarder refuse, and the refusal would be cached for everyone.
func fresh(c *dns.Msg) (*dns.Msg, error) {
	q := &dns.Msg{Question: c.Question}
	q.Id = c.Id
	q.RecursionDesired = true
	q.CheckingDisabled = c.CheckingDisabled
	q.AuthenticatedData = c.AuthenticatedData
	o := c.IsEdns0()
	q.SetEdns0(1232, o != nil && o.Do())
	var b [2]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			return nil, err
		}
		id := binary.BigEndian.Uint16(b[:])
		if id != q.Id {
			q.Id = id
			return q, nil
		}
	}
}
func valid(q, m *dns.Msg) bool {
	return m != nil && m.Response && m.Id == q.Id && m.Opcode == q.Opcode && len(m.Question) == 1 && strings.EqualFold(m.Question[0].Name, q.Question[0].Name) && m.Question[0].Qtype == q.Question[0].Qtype && m.Question[0].Qclass == q.Question[0].Qclass
}
func (r *Resolver) dnsExchange(ctx context.Context, network, addr, host string, q *dns.Msg) (*dns.Msg, error) {
	q, err := fresh(q)
	if err != nil {
		return nil, err
	}
	transport := network
	if network == "tcp-tls" {
		transport = "tcp"
	}
	c, err := r.opts.Dial(ctx, transport, addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if deadline, ok := ctx.Deadline(); ok {
		c.SetDeadline(deadline)
	}
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	if network == "tcp-tls" {
		t := tls.Client(c, &tls.Config{ServerName: host, RootCAs: r.opts.RootCAs, MinVersion: tls.VersionTLS12})
		if err = t.HandshakeContext(ctx); err != nil {
			return nil, err
		}
		c = t
	}
	dc := &dns.Conn{Conn: c, UDPSize: 1232}
	if err = dc.WriteMsg(q); err != nil {
		return nil, err
	}
	for {
		m, err := readReply(dc)
		if err != nil {
			return nil, err
		}
		if valid(q, m) {
			return m, nil
		}
		if network != "udp" { // over UDP a stray or forged datagram is skipped; the deadline bounds the wait
			return nil, errors.New("invalid response")
		}
	}
}
func (r *Resolver) doh(ctx context.Context, u *url.URL, q *dns.Msg) (*dns.Msg, error) {
	q, err := fresh(q)
	if err != nil {
		return nil, err
	}
	b, err := q.Pack()
	if err != nil {
		return nil, err
	}
	client := r.dohs[u.String()]
	if client == nil {
		return nil, errors.New("unknown DoH upstream")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("invalid HTTP status")
	}
	b, err = io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil || len(b) > 65535 {
		return nil, errors.New("invalid HTTP response")
	}
	m, err := unpackReply(b)
	if err != nil || !valid(q, m) {
		return nil, errors.New("invalid DNS response")
	}
	return m, nil
}
func (r *Resolver) LookupIP(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip}, nil
	}
	var ips []netip.Addr
	for _, typ := range []uint16{dns.TypeA, dns.TypeAAAA} {
		q := new(dns.Msg)
		q.SetQuestion(dns.Fqdn(host), typ)
		b, err := q.Pack()
		if err != nil {
			return nil, err
		}
		var m dns.Msg
		if m.Unpack(r.ExchangeTCP(ctx, b, "")) != nil || m.Rcode != dns.RcodeSuccess {
			continue
		}
		for _, rr := range m.Answer {
			switch a := rr.(type) {
			case *dns.A:
				if ip, ok := netip.AddrFromSlice(a.A); ok {
					ips = append(ips, ip.Unmap())
				}
			case *dns.AAAA:
				if ip, ok := netip.AddrFromSlice(a.AAAA); ok {
					ips = append(ips, ip)
				}
			}
		}
	}
	if len(ips) == 0 {
		return nil, errors.New("DNS lookup failed")
	}
	return ips, nil
}
