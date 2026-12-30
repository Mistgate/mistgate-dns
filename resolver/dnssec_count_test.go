package resolver

import (
	"bytes"
	"context"
	"crypto/tls"
	"net"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// countingLab is the signed lab with a resolver that checks one lookup in every, without a pause between the checks.
func countingLab(t *testing.T, every int, edit ...func(*Options)) *signedLab {
	t.Helper()
	b := newSignedLab(t)
	old := auditGap
	auditGap = 0
	// The checks read what the lab has set: they end before it is put back.
	t.Cleanup(func() {
		idle(t, b.r)
		auditGap = old
	})
	b.r = b.resolver(func(o *Options) {
		o.AuditDNSSEC = every
		for _, f := range edit {
			f(o)
		}
	})
	return b
}

func running(r *Resolver) int {
	r.sampled.mu.Lock()
	defer r.sampled.mu.Unlock()
	return r.sampled.running
}

// idle waits until no check runs.
func idle(t *testing.T, r *Resolver) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); running(r) > 0; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("a check does not end")
		}
	}
}

// verdicts is how many checks have been counted.
func verdicts(r *Resolver) uint64 {
	c := r.Stats()
	return c.DNSSECSecure + c.DNSSECInsecure + c.DNSSECNoSignature + c.DNSSECBadSignature + c.DNSSECExpired +
		c.DNSSECNoProof + c.DNSSECUnchecked + c.DNSSECRootKey + c.DNSSECClock
}

// held makes every check wait at its start until release is called, and says how many have started.
func held(t *testing.T) (release func(), started *atomic.Int32) {
	gate := make(chan struct{})
	started = new(atomic.Int32)
	auditNow = func() time.Time {
		select {
		case <-gate:
		default:
			started.Add(1)
			<-gate
		}
		return secNow
	}
	release = sync.OnceFunc(func() { close(gate) })
	t.Cleanup(release)
	return release, started
}

func waitStarted(t *testing.T, n *atomic.Int32, want int32) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); n.Load() < want; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d checks started, want %d", n.Load(), want)
		}
	}
}

// name is the i-th of any number of signed names.
func nth(i int) string { return "x" + strings.Repeat("y", i) + ".wild.sec.test" }

// ask asks for name as a person would.
func ask(t *testing.T, r *Resolver, name string) *dns.Msg {
	t.Helper()
	return resolve(t, r, name, dns.TypeA)
}

// The answer is the same to the byte with checks and without, and does not wait for one, even one that hangs.
func TestCountingLeavesTheAnswer(t *testing.T) {
	names := []string{"www.sec.test", "nope.n3.test", "back.plain.test", "tosec.sec.test", "www.plain.co.uk"}
	var queries [][]byte
	for _, name := range names {
		queries = append(queries, query(name, dns.TypeA))
	}
	b := countingLab(t, 1)
	old := exploreOne
	exploreOne = 0
	t.Cleanup(func() { exploreOne = old })
	people := func(r *Resolver) (out [][]byte) {
		for _, q := range queries {
			out = append(out, r.Exchange(context.Background(), q, "client"))
		}
		return out
	}
	release, started := held(t)
	plain := b.resolver(nil)
	want := people(plain)
	done := make(chan [][]byte)
	go func() { done <- people(b.r) }()
	var got [][]byte
	select {
	case got = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("an answer waits for a check")
	}
	waitStarted(t, started, maxAudits)
	for i := range want {
		if !bytes.Equal(want[i], got[i]) {
			t.Errorf("%s: %x, without checks %x", names[i], got[i], want[i])
		}
	}
	if n := verdicts(b.r); n != 0 {
		t.Errorf("%d verdicts while the checks hang", n)
	}
	release()
	idle(t, b.r)
	if n := verdicts(b.r); n != maxAudits {
		t.Errorf("%d verdicts", n)
	}
}

// Servers that never answer for signatures cost the check its verdict and people nothing.
func TestCountingSilentSignatureServers(t *testing.T) {
	b := countingLab(t, 1)
	root := b.l.serve(dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		if o := q.IsEdns0(); o == nil || !o.Do() {
			b.sRoot.ServeDNS(w, q)
		}
	}))
	opts := b.l.options(root)
	opts.AuditDNSSEC = 1
	b.r = New(opts)
	if !hasA(ask(t, b.r, "www.sec.test"), "www.sec.test", "192.0.2.1") {
		t.Fatal("no address")
	}
	if running(b.r) != 1 { // it takes seconds to give up
		t.Error("the answer waited for the check")
	}
	idle(t, b.r)
	if c := b.r.Stats(); c.DNSSECUnchecked != 1 || verdicts(b.r) != 1 || c.SERVFAIL != 0 {
		t.Errorf("%+v", c)
	}
}

func TestCountingEveryNth(t *testing.T) {
	b := countingLab(t, 4) // with the signatures counted, every second lookup would be checked
	for i := 1; i <= 23; i++ {
		resolve(t, b.r, nth(i), dns.TypeRRSIG) // signatures are not checked and take no turn
		ask(t, b.r, nth(i))
		idle(t, b.r)
		if got := verdicts(b.r); got != uint64(i/4) {
			t.Fatalf("%d checks after %d lookups", got, i)
		}
	}
	if c := b.r.Stats(); c.DNSSECSecure != 5 || c.Recursions != 46 {
		t.Errorf("%+v", c)
	}
}

// A check that is due while maxAudits run is made by the next lookup, not by the one N lookups on.
func TestCountingAtMostTwoAtOnce(t *testing.T) {
	b := countingLab(t, 3)
	release, started := held(t)
	for i := 1; i <= 10; i++ {
		ask(t, b.r, nth(i))
	}
	waitStarted(t, started, maxAudits)
	time.Sleep(50 * time.Millisecond)
	if n, run := started.Load(), running(b.r); n != maxAudits || run != maxAudits {
		t.Errorf("%d started, %d running", n, run)
	}
	release()
	idle(t, b.r)
	ask(t, b.r, nth(11)) // the turn came at the ninth and was not used up
	idle(t, b.r)
	if got := verdicts(b.r); got != maxAudits+1 {
		t.Errorf("%d checks", got)
	}
}

func TestCountingParallelLookups(t *testing.T) {
	b := countingLab(t, 1)
	release, started := held(t)
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() { ask(t, b.r, nth(i)) })
	}
	wg.Wait()
	waitStarted(t, started, maxAudits)
	time.Sleep(50 * time.Millisecond)
	if n := started.Load(); n != maxAudits {
		t.Errorf("%d started", n)
	}
	release()
}

func TestCountingRate(t *testing.T) {
	if auditGap != 200*time.Millisecond {
		t.Errorf("the gap is %v", auditGap)
	}
	b := countingLab(t, 1)
	auditGap = time.Hour
	for i := range 5 {
		ask(t, b.r, nth(i))
		idle(t, b.r)
	}
	if got := verdicts(b.r); got != 1 {
		t.Fatalf("%d checks within the gap", got)
	}
	b.r.sampled.mu.Lock()
	next := b.r.sampled.next
	b.r.sampled.next = time.Now()
	b.r.sampled.mu.Unlock()
	if d := time.Until(next); d < 59*time.Minute || d > time.Hour {
		t.Errorf("the next check may start in %v", d)
	}
	ask(t, b.r, nth(5))
	idle(t, b.r)
	if got := verdicts(b.r); got != 2 {
		t.Errorf("%d checks after the gap", got)
	}
}

// A panic in a check is counted and ends it; the next check is made, also of the zone it was asking about.
func TestCountingPanic(t *testing.T) {
	b := countingLab(t, 1)
	anchors := trustAnchors
	trustAnchors = func() []dns.RR { panic("in a check") }
	if !hasA(ask(t, b.r, "www.sec.test"), "www.sec.test", "192.0.2.1") {
		t.Fatal("no address")
	}
	idle(t, b.r)
	if c := b.r.Stats(); c.Panics != 1 || verdicts(b.r) != 0 {
		t.Fatalf("%+v", c)
	}
	trustAnchors = anchors
	ask(t, b.r, nth(1))
	idle(t, b.r)
	if c := b.r.Stats(); c.DNSSECSecure != 1 || c.Panics != 1 {
		t.Errorf("%+v", c)
	}
}

func TestCountingOffByDefault(t *testing.T) {
	for _, every := range []int{0, -1} {
		b := countingLab(t, every)
		for i := range 10 {
			ask(t, b.r, nth(i))
		}
		ask(t, b.r, "nope.n3.test")
		time.Sleep(20 * time.Millisecond)
		for _, q := range b.asked() {
			if strings.HasSuffix(q, "true") {
				t.Errorf("AuditDNSSEC %d: a query with DO: %s", every, q)
			}
		}
		if running(b.r) != 0 || verdicts(b.r) != 0 || b.r.sampled.since != 0 {
			t.Errorf("AuditDNSSEC %d: %+v", every, b.r.Stats())
		}
	}
	if (Options{}).AuditDNSSEC != 0 {
		t.Error("on by default")
	}
}

// Only a lookup that recursion answered for a client counts.
func TestCountingWhichLookups(t *testing.T) {
	b := countingLab(t, 1)
	dead := b.l.reserve() // a zone whose servers are not there
	b.test.add(t, "dead.test. 300 IN NS ns.dead.test.", "ns.dead.test. 300 IN A "+dead)
	b.l.blackhole(dead)
	fallback := b.l.serve(dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) { w.WriteMsg(answer(q, 60)) }))

	check := func(what string, r *Resolver, want uint64, do func()) {
		t.Helper()
		before := verdicts(r)
		do()
		idle(t, r)
		if got := verdicts(r) - before; got != want {
			t.Errorf("%s: %d checks, want %d", what, got, want)
		}
	}
	check("a lookup", b.r, 1, func() { ask(t, b.r, "www.sec.test") })
	check("a hit", b.r, 0, func() { ask(t, b.r, "www.sec.test") })
	check("a local name", b.r, 0, func() { ask(t, b.r, "localhost") })
	check("a name that does not exist", b.r, 1, func() { ask(t, b.r, "nope.sec.test") })
	check("RRSIG", b.r, 0, func() { resolve(t, b.r, "www.sec.test", dns.TypeRRSIG) })
	check("another class", b.r, 0, func() {
		q := new(dns.Msg)
		q.SetQuestion("mx.sec.test.", dns.TypeA)
		q.Question[0].Qclass = dns.ClassCHAOS
		b.r.Exchange(context.Background(), pack(q), "client")
	})
	check("the program's own lookup", b.r, 0, func() {
		if _, err := b.r.LookupIP(context.Background(), "www.n3.test"); err != nil {
			t.Error(err)
		}
	})
	check("a failed recursion", b.r, 0, func() {
		if m := ask(t, b.r, "www.dead.test"); m.Rcode != dns.RcodeServerFailure {
			t.Error(m)
		}
	})
	list, err := ReadBlocklist(strings.NewReader("# mistgate blocklist 1\nwww.plain.test\n"))
	if err != nil {
		t.Fatal(err)
	}
	blocking := func(name string) func() {
		return func() {
			m := unpack(t, b.r.ExchangeBlocking(context.Background(), query(name, dns.TypeA), "client", false, list))
			if !hasA(m, name, "0.0.0.0") {
				t.Error(m)
			}
		}
	}
	check("a blocked name", b.r, 0, blocking("www.plain.test"))
	check("a CNAME to a blocked name", b.r, 0, blocking("alias.sec.test"))
	check("a renewal in the background", b.r, 0, func() {
		key := func() [32]byte {
			q := new(dns.Msg)
			if err := q.Unpack(query("www.sec.test", dns.TypeA)); err != nil {
				t.Fatal(err)
			}
			return cacheKey(q)
		}()
		s := &b.r.shards[int(key[0])%len(b.r.shards)]
		expire := func() time.Time {
			s.Lock()
			defer s.Unlock()
			return s.items[key].Value.(*entry).expires
		}
		s.Lock()
		s.items[key].Value.(*entry).expires = time.Now().Add(500 * time.Millisecond)
		s.Unlock()
		b.asked()
		ask(t, b.r, "www.sec.test")
		for end := time.Now().Add(5 * time.Second); time.Until(expire()) < time.Second; time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal("not renewed")
			}
		}
	})
	check("a stale answer while recursion is slow", b.r, 0, func() {
		old := staleAfter
		staleAfter = 20 * time.Millisecond
		defer func() { staleAfter = old }()
		q := new(dns.Msg)
		q.SetQuestion("www.n3.test.", dns.TypeA)
		q.SetEdns0(1232, false)
		key := cacheKey(q)
		s := &b.r.shards[int(key[0])%len(b.r.shards)]
		s.Lock()
		s.items[key].Value.(*entry).expires = time.Now().Add(-time.Second)
		s.Unlock()
		b.sN3.change(func(_, _ *dns.Msg, _ string) { time.Sleep(80 * time.Millisecond) })
		defer b.sN3.change(nil)
		ask(t, b.r, "www.n3.test")
		if c := b.r.Stats(); c.StaleServed != 1 {
			t.Errorf("%+v", c)
		}
		// The lookup ends on its own, and gives its slot back when it has.
		for end := time.Now().Add(5 * time.Second); len(b.r.slots) > 0; time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal("the lookup does not end")
			}
		}
	})
	ask(t, b.r, "www.co.uk")
	idle(t, b.r)
	q := new(dns.Msg)
	q.SetQuestion("www.co.uk.", dns.TypeA)
	q.SetEdns0(1232, false)
	key := cacheKey(q)
	shard := &b.r.shards[int(key[0])%len(b.r.shards)]
	shard.Lock()
	shard.items[key].Value.(*entry).expires = time.Now().Add(-time.Second)
	shard.Unlock()
	// Recursion is quick: the client gets its fresh answer, not the old one.
	check("an expired answer looked up again in time", b.r, 1, func() { ask(t, b.r, "www.co.uk") })

	with := func(edit func(*Options)) *Resolver {
		opts := b.l.options(b.sRoot.addr)
		opts.AuditDNSSEC = 1
		edit(&opts)
		return New(opts)
	}
	r := with(func(o *Options) { o.Fallback = []string{fallback} })
	check("an answer of the fallback", r, 0, func() {
		ask(t, r, "www.dead.test")
		if c := r.Stats(); c.Fallbacks != 1 {
			t.Errorf("%+v", c)
		}
	})
	check("recursion that has a fallback", r, 1, func() { ask(t, r, "www.sec.test") })
	r.rec.breaker.until = time.Now().Add(time.Hour)
	check("the breaker open", r, 0, func() { ask(t, r, "www.n3.test") })
	// The breaker may open between the lookup and the check.
	check("the breaker open by the time of the check", r, 0, func() {
		r.sample(dns.Question{Name: "www.sec.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET})
	})
	n := with(func(o *Options) { o.NoRecursion, o.Fallback = true, []string{fallback} })
	check("no recursion", n, 0, func() { ask(t, n, "www.sec.test") })
	up := with(func(o *Options) { o.Upstreams = []string{fallback} })
	check("forwarding", up, 0, func() { ask(t, up, "www.sec.test") })
	for _, r := range []*Resolver{n, up} {
		if r.sampled.since != 0 || !r.sampled.next.IsZero() {
			t.Error("a lookup that is never checked took a turn or started a check")
		}
	}
}

// Of all who ask for one name at once, one looks it up, and one check at most comes of it.
func TestCountingOneLookupManyWaiters(t *testing.T) {
	b := countingLab(t, 1)
	b.sSec.change(func(_, _ *dns.Msg, _ string) { time.Sleep(50 * time.Millisecond) })
	b.sSec2.change(func(_, _ *dns.Msg, _ string) { time.Sleep(50 * time.Millisecond) })
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() { ask(t, b.r, "www.sec.test") })
	}
	wg.Wait()
	b.sSec.change(nil)
	b.sSec2.change(nil)
	idle(t, b.r)
	if got := verdicts(b.r); got != 1 {
		t.Errorf("%d checks", got)
	}
}

// tlsServer is a forwarder over TLS.
func tlsServer(t *testing.T, c tls.Certificate, h dns.HandlerFunc) string {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	over := tls.NewListener(lis, &tls.Config{Certificates: []tls.Certificate{c}})
	s := &dns.Server{Listener: over, Net: "tcp-tls", Handler: h}
	go s.ActivateAndServe()
	t.Cleanup(func() { s.Shutdown() })
	return lis.Addr().String()
}

// After a "no such name" without SOA the client gets the answer of the second server if that one knows more, whatever it
// says: then nothing of recursion is left to check. With no better answer it gets recursion's.
func TestCountingSecondOpinion(t *testing.T) {
	for _, c := range []struct {
		second string
		checks uint64
	}{{"knows the name", 0}, {"denies it with an SOA", 0}, {"says no more than recursion", 1}} {
		b := countingLab(t, 1)
		crt, pool := cert(t)
		dot := tlsServer(t, crt, func(w dns.ResponseWriter, q *dns.Msg) {
			m := new(dns.Msg).SetRcode(q, dns.RcodeNameError)
			switch c.second {
			case "knows the name":
				m = answer(q, 60)
			case "denies it with an SOA":
				m.Ns = rrs(t, "test. 60 IN SOA ns.test. host.test. 1 3600 600 86400 60")
			}
			w.WriteMsg(m)
		})
		bare := b.l.serve(dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
			m := new(dns.Msg).SetRcode(q, dns.RcodeNameError)
			m.Authoritative = true
			w.WriteMsg(m)
		}))
		opts := b.l.options(bare)
		opts.AuditDNSSEC, opts.RootCAs, opts.Fallback = 1, pool, []string{"127.0.0.1:853"}
		opts.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr == "127.0.0.1:853" { // the port of DNS over TLS
				addr = dot
			}
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}
		b.r = New(opts)
		ask(t, b.r, "blocked")
		idle(t, b.r)
		if got := verdicts(b.r); got != c.checks {
			t.Errorf("the second server %s: %d checks, want %d", c.second, got, c.checks)
		}
	}
}

func TestCountingVerdicts(t *testing.T) {
	r := New(Options{})
	for _, v := range []verdict{
		{status: secSecure},
		{status: secInsecure}, {status: secInsecure},
		bogus(bogusNoSig), bogus(bogusNoSig), bogus(bogusNoSig),
		bogus(bogusNoKey), bogus(bogusSignature), bogus(bogusSignature), bogus(bogusSignature),
		bogus(bogusExpired), bogus(bogusExpired), bogus(bogusExpired), bogus(bogusExpired), bogus(bogusExpired),
		bogus(bogusNoProof), bogus(bogusNoProof), bogus(bogusNoProof), bogus(bogusNoProof), bogus(bogusNoProof),
		bogus(bogusNoProof),
		unchecked(whyLimit), unchecked(whyTime), unchecked(whyNoAnswer), unchecked(whyKey), unchecked(whyLimit),
		unchecked(whyLimit), unchecked(whyLimit),
		unchecked(whyRootKey), unchecked(whyRootKey), unchecked(whyRootKey), unchecked(whyRootKey), unchecked(whyRootKey),
		unchecked(whyRootKey), unchecked(whyRootKey), unchecked(whyRootKey),
		unchecked(whyClock), unchecked(whyClock), unchecked(whyClock), unchecked(whyClock), unchecked(whyClock),
		unchecked(whyClock), unchecked(whyClock), unchecked(whyClock), unchecked(whyClock),
		unchecked(whyNotAsked),
	} {
		r.count(v)
	}
	got := r.Stats()
	want := Counters{DNSSECSecure: 1, DNSSECInsecure: 2, DNSSECNoSignature: 3, DNSSECBadSignature: 4, DNSSECExpired: 5,
		DNSSECNoProof: 6, DNSSECUnchecked: 7, DNSSECRootKey: 8, DNSSECClock: 9}
	if got != want {
		t.Errorf("%+v", got)
	}
	// Counters hold numbers and nothing else: no name and no address.
	fields := reflect.TypeFor[Counters]()
	for i := range fields.NumField() {
		if f := fields.Field(i); f.Type.Kind() != reflect.Uint64 {
			t.Errorf("%s is a %s", f.Name, f.Type)
		}
	}
}

// The verdicts of real checks reach their counters, and no check is left behind.
func TestCountingOutcomes(t *testing.T) {
	b := countingLab(t, 1)
	one := func(name string) {
		t.Helper()
		ask(t, b.r, name)
		idle(t, b.r)
	}
	one("www.sec.test")
	one("www.plain.test")
	forge := func(q, m *dns.Msg, _ string) {
		if o := q.IsEdns0(); o != nil && o.Do() {
			spoil(m, dns.TypeA)
		}
	}
	b.sN3.change(forge)
	one("www.n3.test")
	auditNow = func() time.Time { return time.Unix(releasedAt-1, 0) }
	one("www.co.uk")
	if c := b.r.Stats(); c.DNSSECSecure != 1 || c.DNSSECInsecure != 1 || c.DNSSECBadSignature != 1 || c.DNSSECClock != 1 ||
		verdicts(b.r) != 4 {
		t.Errorf("%+v", c)
	}
	var stacks []byte
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		buf := make([]byte, 1<<20)
		stacks = buf[:runtime.Stack(buf, true)]
		if !bytes.Contains(stacks, []byte("auditAndCount")) {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("a check is left behind:\n%s", stacks)
		}
	}
}
