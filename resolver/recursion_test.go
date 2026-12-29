package resolver

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// lab is a fake DNS hierarchy on distinct 127.0.0.x addresses. Every server
// listens on an ephemeral port; labPort maps the address to that port so the
// recursion code, which only sees A records, finds it.
type lab struct {
	t     *testing.T
	ports map[netip.Addr]uint16
	n     int
}

func newLab(t *testing.T) *lab {
	t.Helper()
	return &lab{t: t, ports: make(map[netip.Addr]uint16)}
}

func (l *lab) reserve() string {
	l.n++
	return fmt.Sprintf("127.0.0.%d", l.n+1)
}

func (l *lab) serve(handler dns.Handler) string {
	l.t.Helper()
	return l.serveAt(l.reserve(), handler)
}

func (l *lab) serveAt(ip string, handler dns.Handler) string {
	l.t.Helper()
	var lis net.Listener
	var pc net.PacketConn
	var err error
	for i := 0; i < 2000; i++ {
		lis, err = net.Listen("tcp", net.JoinHostPort(ip, "0"))
		if err != nil {
			continue
		}
		pc, err = net.ListenPacket("udp", lis.Addr().String())
		if err == nil {
			break
		}
		lis.Close()
	}
	if err != nil {
		l.t.Fatal(err)
	}
	a := &dns.Server{Listener: lis, Handler: handler}
	b := &dns.Server{PacketConn: pc, Handler: handler}
	go a.ActivateAndServe()
	go b.ActivateAndServe()
	l.t.Cleanup(func() { a.Shutdown(); b.Shutdown() })
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		l.t.Fatal(err)
	}
	l.ports[addr] = uint16(lis.Addr().(*net.TCPAddr).Port)
	return lis.Addr().String()
}

// options builds resolver options that use roots as the root servers.
func (l *lab) options(roots ...string) Options {
	opts := Options{CacheBytes: 1 << 20}
	for _, r := range roots {
		opts.Roots = append(opts.Roots, netip.MustParseAddrPort(r))
	}
	opts.labPort = func(a netip.Addr) uint16 { return l.ports[a] }
	return opts
}

// blackhole accepts queries and never answers. It counts the UDP queries it saw.
func (l *lab) blackhole(ip string) (string, *atomic.Int32) {
	l.t.Helper()
	var n atomic.Int32
	// TCP first, then UDP on the same port, retrying: Windows reserves TCP port ranges.
	var pc net.PacketConn
	var lis net.Listener
	var err error
	for i := 0; i < 2000; i++ {
		if lis, err = net.Listen("tcp", net.JoinHostPort(ip, "0")); err != nil {
			continue
		}
		if pc, err = net.ListenPacket("udp", lis.Addr().String()); err == nil {
			break
		}
		lis.Close()
	}
	if err != nil {
		l.t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 2048)
		for {
			if _, _, err := pc.ReadFrom(buf); err != nil {
				return
			}
			n.Add(1)
		}
	}()
	go func() {
		for {
			c, err := lis.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(io.Discard, c); c.Close() }()
		}
	}()
	l.t.Cleanup(func() { pc.Close(); lis.Close() })
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		l.t.Fatal(err)
	}
	l.ports[addr] = uint16(lis.Addr().(*net.TCPAddr).Port)
	return lis.Addr().String(), &n
}

type nsGlue struct {
	name string
	ip   string
}

// fakeZone is a small authoritative server: exact records, delegations with
// glue, and optional injected (poison) records.
type fakeZone struct {
	mu       sync.Mutex // a test may change the zone while a late query from the resolver is still served
	origin   string
	records  map[string][]dns.RR
	children map[string][]dns.RR
	glue     map[string][]dns.RR
	inject   []dns.RR
	extra    []dns.RR
	noSOA    bool
}

func newZone(origin string) *fakeZone {
	return &fakeZone{
		origin:   dns.Fqdn(origin),
		records:  make(map[string][]dns.RR),
		children: make(map[string][]dns.RR),
		glue:     make(map[string][]dns.RR),
	}
}

func (z *fakeZone) add(rr dns.RR) *fakeZone {
	k := strings.ToLower(rr.Header().Name)
	z.records[k] = append(z.records[k], rr)
	return z
}

func (z *fakeZone) a(name, ip string, ttl uint32) *fakeZone {
	return z.add(&dns.A{
		Hdr: dns.RR_Header{Name: dns.Fqdn(name), Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
		A:   net.ParseIP(ip),
	})
}

func (z *fakeZone) cname(name, target string, ttl uint32) *fakeZone {
	return z.add(&dns.CNAME{
		Hdr:    dns.RR_Header{Name: dns.Fqdn(name), Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: ttl},
		Target: dns.Fqdn(target),
	})
}

func (z *fakeZone) delegate(child string, ttl uint32, refs ...nsGlue) *fakeZone {
	child = dns.Fqdn(child)
	for _, ref := range refs {
		z.children[child] = append(z.children[child], &dns.NS{
			Hdr: dns.RR_Header{Name: child, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: ttl},
			Ns:  dns.Fqdn(ref.name),
		})
		if ref.ip != "" {
			z.glue[child] = append(z.glue[child], &dns.A{
				Hdr: dns.RR_Header{Name: dns.Fqdn(ref.name), Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
				A:   net.ParseIP(ref.ip),
			})
		}
	}
	return z
}

func (z *fakeZone) soa(ttl uint32) dns.RR {
	ns := "ns." + z.origin
	mbox := "host." + z.origin
	if z.origin == "." {
		ns, mbox = "a.root-servers.net.", "host."
	}
	return &dns.SOA{
		Hdr:     dns.RR_Header{Name: z.origin, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: ttl},
		Ns:      dns.Fqdn(ns),
		Mbox:    dns.Fqdn(mbox),
		Serial:  1,
		Refresh: 3600,
		Retry:   600,
		Expire:  86400,
		Minttl:  ttl,
	}
}

func (z *fakeZone) match(name string) string {
	best := ""
	for c := range z.children {
		if dns.IsSubDomain(c, name) && len(c) > len(best) {
			best = c
		}
	}
	return best
}

func (z *fakeZone) ServeDNS(w dns.ResponseWriter, q *dns.Msg) {
	z.mu.Lock()
	defer z.mu.Unlock()
	m := new(dns.Msg)
	m.SetReply(q)
	m.Authoritative = true
	if len(q.Question) != 1 {
		w.WriteMsg(m)
		return
	}
	name := strings.ToLower(q.Question[0].Name)
	qtype := q.Question[0].Qtype
	if rrs := z.records[name]; len(rrs) > 0 {
		for _, rr := range rrs {
			if rr.Header().Rrtype == qtype || rr.Header().Rrtype == dns.TypeCNAME {
				m.Answer = append(m.Answer, dns.Copy(rr))
			}
		}
		if len(m.Answer) == 0 && !z.noSOA {
			m.Ns = append(m.Ns, z.soa(60))
		}
		for _, rr := range z.inject {
			m.Answer = append(m.Answer, dns.Copy(rr))
		}
		w.WriteMsg(m)
		return
	}
	if child := z.match(name); child != "" {
		m.Authoritative = false
		for _, rr := range z.children[child] {
			m.Ns = append(m.Ns, dns.Copy(rr))
		}
		for _, rr := range z.glue[child] {
			m.Extra = append(m.Extra, dns.Copy(rr))
		}
		for _, rr := range z.extra {
			m.Extra = append(m.Extra, dns.Copy(rr))
		}
		w.WriteMsg(m)
		return
	}
	if !z.noSOA {
		m.Ns = append(m.Ns, z.soa(60))
	}
	m.Rcode = dns.RcodeNameError
	w.WriteMsg(m)
}

// query builds a client query for name.
func query(name string, qtype uint16) []byte {
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), qtype)
	q.RecursionDesired = true
	q.SetEdns0(1232, false)
	b, _ := q.Pack()
	return b
}

func resolve(t *testing.T, r *Resolver, name string, qtype uint16) *dns.Msg {
	t.Helper()
	m := unpack(t, r.Exchange(context.Background(), query(name, qtype), "client"))
	return m
}

func hasA(m *dns.Msg, name, ip string) bool {
	for _, rr := range m.Answer {
		if a, ok := rr.(*dns.A); ok && strings.EqualFold(a.Hdr.Name, dns.Fqdn(name)) && a.A.Equal(net.ParseIP(ip)) {
			return true
		}
	}
	return false
}

func countType(m *dns.Msg, t uint16) int {
	n := 0
	for _, rr := range m.Answer {
		if rr.Header().Rrtype == t {
			n++
		}
	}
	return n
}

// setSRTT pins a server's smoothed RTT so a test does not depend on the random
// starting value of a server that has never answered.
func setSRTT(r *Resolver, ip string, d time.Duration) {
	a := netip.MustParseAddr(ip)
	key := netip.AddrPortFrom(a, r.opts.labPort(a)).String()
	r.rec.rtt.mu.Lock()
	r.rec.rtt.m[key] = &rttState{srtt: d}
	r.rec.rtt.mu.Unlock()
}

func setFastTimeouts(t *testing.T) {
	t.Helper()
	oldTimeout, oldSoft, oldDown := recursionTimeout, recursionSoftTimeout, serverDownFor
	recursionTimeout = 150 * time.Millisecond
	recursionSoftTimeout = 2 * time.Second
	serverDownFor = 30 * time.Second
	t.Cleanup(func() { recursionTimeout, recursionSoftTimeout, serverDownFor = oldTimeout, oldSoft, oldDown })
}

// Test 1: delegation with in-bailiwick glue, and a glueless NS name that must
// be resolved through recursion.
func TestRecursionDelegationAndGluelessNS(t *testing.T) {
	setFastTimeouts(t)
	l := newLab(t)
	rootIP, testIP, authIP, exampleIP, gluelessIP := l.reserve(), l.reserve(), l.reserve(), l.reserve(), l.reserve()

	testZone := newZone("test.")
	testZone.delegate("example.test.", 300, nsGlue{"ns.example.test.", authIP})
	testZone.delegate("glueless.test.", 300, nsGlue{"ns.example.", ""})

	auth := newZone("example.test.")
	auth.a("www.example.test.", "192.0.2.1", 300)

	exampleZone := newZone("example.")
	exampleZone.a("ns.example.", gluelessIP, 300)

	glueless := newZone("glueless.test.")
	glueless.a("www.glueless.test.", "192.0.2.9", 300)

	root := newZone(".")
	root.delegate("test.", 300, nsGlue{"ns.test.", testIP})
	root.delegate("example.", 300, nsGlue{"ns.example.", exampleIP})

	l.serveAt(gluelessIP, glueless)
	l.serveAt(exampleIP, exampleZone)
	l.serveAt(authIP, auth)
	l.serveAt(testIP, testZone)
	rootAddr := l.serveAt(rootIP, root)

	r := New(l.options(rootAddr))
	if m := resolve(t, r, "www.example.test.", dns.TypeA); !hasA(m, "www.example.test.", "192.0.2.1") {
		t.Fatalf("glue delegation: %v", m)
	}
	if m := resolve(t, r, "www.glueless.test.", dns.TypeA); !hasA(m, "www.glueless.test.", "192.0.2.9") {
		t.Fatalf("glueless NS: %v", m)
	}
}

// Test 2: a CNAME across zones is followed; more than 8 CNAMEs is SERVFAIL.
func TestRecursionCNAME(t *testing.T) {
	setFastTimeouts(t)
	l := newLab(t)
	rootIP, testIP, exampleIP := l.reserve(), l.reserve(), l.reserve()

	testZone := newZone("test.")
	testZone.cname("alias.test.", "www.example.", 300)
	for i := 0; i < 9; i++ {
		testZone.cname(fmt.Sprintf("c%d.test.", i), fmt.Sprintf("c%d.test.", i+1), 300)
	}
	for i := 0; i < 8; i++ {
		testZone.cname(fmt.Sprintf("d%d.test.", i), fmt.Sprintf("d%d.test.", i+1), 300)
	}
	testZone.a("d8.test.", "192.0.2.8", 300)

	exampleZone := newZone("example.")
	exampleZone.a("www.example.", "192.0.2.2", 300)

	root := newZone(".")
	root.delegate("test.", 300, nsGlue{"ns.test.", testIP})
	root.delegate("example.", 300, nsGlue{"ns.example.", exampleIP})

	l.serveAt(exampleIP, exampleZone)
	l.serveAt(testIP, testZone)
	rootAddr := l.serveAt(rootIP, root)
	r := New(l.options(rootAddr))

	m := resolve(t, r, "alias.test.", dns.TypeA)
	if !hasA(m, "www.example.", "192.0.2.2") || countType(m, dns.TypeCNAME) != 1 {
		t.Fatalf("cross-zone CNAME: %v", m)
	}
	if m := resolve(t, r, "d0.test.", dns.TypeA); !hasA(m, "d8.test.", "192.0.2.8") {
		t.Fatalf("8-hop CNAME: %v", m)
	}
	if m := resolve(t, r, "c0.test.", dns.TypeA); m.Rcode != dns.RcodeServerFailure {
		t.Fatalf("9-hop CNAME should fail: %v", m)
	}
}

// Test 3: a dead first NS is skipped, the second answers, and the dead server
// is not queried again.
func TestRecursionDeadServerSkipped(t *testing.T) {
	setFastTimeouts(t)
	l := newLab(t)
	rootIP, testIP, deadIP, liveIP := l.reserve(), l.reserve(), l.reserve(), l.reserve()
	_, deadCount := l.blackhole(deadIP)

	testZone := newZone("test.")
	testZone.delegate("dead.test.", 300,
		nsGlue{"ns1.dead.test.", deadIP},
		nsGlue{"ns2.dead.test.", liveIP})

	live := newZone("dead.test.")
	live.a("www.dead.test.", "192.0.2.3", 300)

	root := newZone(".")
	root.delegate("test.", 300, nsGlue{"ns.test.", testIP})

	l.serveAt(liveIP, live)
	l.serveAt(testIP, testZone)
	rootAddr := l.serveAt(rootIP, root)
	r := New(l.options(rootAddr))
	setSRTT(r, deadIP, 0)
	setSRTT(r, liveIP, 10*time.Millisecond)
	old := exploreOne
	exploreOne = 0 // the order must be exactly by srtt here
	t.Cleanup(func() { exploreOne = old })

	if m := resolve(t, r, "www.dead.test.", dns.TypeA); !hasA(m, "www.dead.test.", "192.0.2.3") {
		t.Fatalf("dead NS: %v", m)
	}
	if got := deadCount.Load(); got != 1 {
		t.Fatalf("dead server queried %d times, want 1", got)
	}
	if m := resolve(t, r, "other.dead.test.", dns.TypeA); m.Rcode != dns.RcodeNameError {
		t.Fatalf("second query: %v", m)
	}
	if got := deadCount.Load(); got != 1 {
		t.Fatalf("dead server was queried again: %d", got)
	}
}

// Test 4: a REFUSED server and a server that refers back up are both skipped.
func TestRecursionLameServerSkipped(t *testing.T) {
	setFastTimeouts(t)
	l := newLab(t)
	rootIP, testIP := l.reserve(), l.reserve()
	refusedIP, backIP := l.reserve(), l.reserve()
	live1IP, live2IP := l.reserve(), l.reserve()

	refused := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		w.WriteMsg(response(q, dns.RcodeRefused))
	})
	back := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		m.Ns = []dns.RR{&dns.NS{
			Hdr: dns.RR_Header{Name: "back.test.", Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 300},
			Ns:  "ns.back.test.",
		}}
		w.WriteMsg(m)
	})

	testZone := newZone("test.")
	testZone.delegate("refused.test.", 300,
		nsGlue{"ns1.refused.test.", refusedIP},
		nsGlue{"ns2.refused.test.", live1IP})
	testZone.delegate("back.test.", 300,
		nsGlue{"ns1.back.test.", backIP},
		nsGlue{"ns2.back.test.", live2IP})

	live1 := newZone("refused.test.")
	live1.a("www.refused.test.", "192.0.2.4", 300)
	live2 := newZone("back.test.")
	live2.a("www.back.test.", "192.0.2.5", 300)

	root := newZone(".")
	root.delegate("test.", 300, nsGlue{"ns.test.", testIP})

	l.serveAt(refusedIP, refused)
	l.serveAt(backIP, back)
	l.serveAt(live1IP, live1)
	l.serveAt(live2IP, live2)
	l.serveAt(testIP, testZone)
	rootAddr := l.serveAt(rootIP, root)
	r := New(l.options(rootAddr))

	if m := resolve(t, r, "www.refused.test.", dns.TypeA); !hasA(m, "www.refused.test.", "192.0.2.4") {
		t.Fatalf("REFUSED NS: %v", m)
	}
	if m := resolve(t, r, "www.back.test.", dns.TypeA); !hasA(m, "www.back.test.", "192.0.2.5") {
		t.Fatalf("referral back up: %v", m)
	}
}

// Test 7: records outside the zone being asked are neither returned nor cached.
func TestRecursionBailiwick(t *testing.T) {
	setFastTimeouts(t)
	l := newLab(t)
	rootIP, testIP, authIP, exampleIP := l.reserve(), l.reserve(), l.reserve(), l.reserve()

	poison := &dns.A{
		Hdr: dns.RR_Header{Name: "victim.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
		A:   net.ParseIP("10.0.0.66"),
	}
	testZone := newZone("test.")
	testZone.a("www.example.test.", "192.0.2.1", 300)
	testZone.inject = []dns.RR{poison}
	testZone.delegate("example.test.", 300, nsGlue{"ns.example.test.", authIP})
	testZone.extra = []dns.RR{poison}

	auth := newZone("example.test.")
	// QNAME minimisation asks test. only for example.test., gets the referral
	// and asks auth for www.example.test., so auth holds that name as it would
	// in a real delegation.
	auth.a("www.example.test.", "192.0.2.1", 300)
	auth.a("foo.example.test.", "192.0.2.2", 300)
	// alias points out of zone and carries a forged in-packet A record for its
	// target; the forged record must be dropped and the target re-resolved.
	auth.cname("alias.example.test.", "victim.example.", 300)
	auth.inject = []dns.RR{poison}
	// out.test. is delegated to a name in example. with forged out-of-bailiwick
	// glue; the glue must be ignored and the NS address resolved through example.
	testZone.delegate("out.test.", 300, nsGlue{"ns.victim.example.", "10.0.0.66"})

	exampleZone := newZone("example.")
	exampleZone.a("victim.example.", "10.0.0.1", 300)
	exampleZone.a("ns.victim.example.", authIP, 300)

	root := newZone(".")
	root.delegate("test.", 300, nsGlue{"ns.test.", testIP})
	root.delegate("example.", 300, nsGlue{"ns.example.", exampleIP})

	l.serveAt(exampleIP, exampleZone)
	l.serveAt(authIP, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		if len(q.Question) == 1 && dns.IsSubDomain("out.test.", q.Question[0].Name) {
			m := new(dns.Msg)
			m.SetReply(q)
			m.Authoritative = true
			m.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("192.0.2.20"),
			}}
			w.WriteMsg(m)
			return
		}
		auth.ServeDNS(w, q)
	}))
	l.serveAt(testIP, testZone)
	rootAddr := l.serveAt(rootIP, root)
	r := New(l.options(rootAddr))

	m := resolve(t, r, "www.example.test.", dns.TypeA)
	if !hasA(m, "www.example.test.", "192.0.2.1") || hasA(m, "victim.example.", "10.0.0.66") {
		t.Fatalf("answer poison was returned: %v", m)
	}
	if m := resolve(t, r, "foo.example.test.", dns.TypeA); !hasA(m, "foo.example.test.", "192.0.2.2") {
		t.Fatalf("referral: %v", m)
	}
	if m := resolve(t, r, "alias.example.test.", dns.TypeA); !hasA(m, "victim.example.", "10.0.0.1") || hasA(m, "victim.example.", "10.0.0.66") {
		t.Fatalf("out-of-zone CNAME poison: %v", m)
	}
	if m := resolve(t, r, "www.out.test.", dns.TypeA); !hasA(m, "www.out.test.", "192.0.2.20") {
		t.Fatalf("out-of-bailiwick glue was used: %v", m)
	}
	d := r.rec.closest("example.test.")
	if d == nil {
		t.Fatal("no delegation cached")
	}
	for _, a := range d.addrs {
		if a == netip.MustParseAddr("10.0.0.66") {
			t.Fatalf("poisoned glue cached: %v", d.addrs)
		}
	}
	if m := resolve(t, r, "victim.example.", dns.TypeA); !hasA(m, "victim.example.", "10.0.0.1") {
		t.Fatalf("victim answered from poison: %v", m)
	}
}

// Test 8: a delegation loop runs into the 32-query budget, and the fallback
// answers the client.
func TestRecursionBudgetAndFallback(t *testing.T) {
	setFastTimeouts(t)
	l := newLab(t)
	loopIP, fallbackIP := l.reserve(), l.reserve()

	var n atomic.Int32
	loopAddr := l.serveAt(loopIP, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		k := int(n.Add(1)) - 1
		labels := dns.SplitDomainName(q.Question[0].Name)
		if k+1 >= len(labels) {
			w.WriteMsg(response(q, dns.RcodeNameError))
			return
		}
		zone := dns.Fqdn(strings.Join(labels[len(labels)-(k+1):], "."))
		m := new(dns.Msg)
		m.SetReply(q)
		m.Ns = []dns.RR{&dns.NS{
			Hdr: dns.RR_Header{Name: zone, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 300},
			Ns:  dns.Fqdn("ns." + zone),
		}}
		m.Extra = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: dns.Fqdn("ns." + zone), Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
			A:   net.ParseIP(loopIP),
		}}
		w.WriteMsg(m)
	}))
	fallbackAddr := l.serveAt(fallbackIP, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		m.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("192.0.2.99"),
		}}
		w.WriteMsg(m)
	}))

	labels := make([]string, 50)
	for i := range labels {
		labels[i] = fmt.Sprintf("l%d", i)
	}
	name := strings.Join(labels, ".") + "."

	opts := l.options(loopAddr)
	opts.Fallback = []string{fallbackAddr}
	r := New(opts)

	m := resolve(t, r, name, dns.TypeA)
	if !hasA(m, name, "192.0.2.99") {
		t.Fatalf("fallback answer: %v", m)
	}
	if got := n.Load(); got < 20 || got > 32 {
		t.Fatalf("loop queries = %d, want <= 32", got)
	}
	if r.Stats().Fallbacks == 0 || r.Stats().Recursions == 0 {
		t.Fatalf("counters: %+v", r.Stats())
	}
}

// Test 9: a negative UDP answer without SOA is re-asked over TCP.
func TestRecursionNegativeWithoutSOA(t *testing.T) {
	setFastTimeouts(t)
	l := newLab(t)
	rootIP, testIP, authIP := l.reserve(), l.reserve(), l.reserve()

	var tcp atomic.Int32
	l.serveAt(authIP, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		if _, ok := w.RemoteAddr().(*net.UDPAddr); ok {
			m.Rcode = dns.RcodeNameError
			w.WriteMsg(m)
			return
		}
		tcp.Add(1)
		m.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("192.0.2.7"),
		}}
		w.WriteMsg(m)
	}))

	testZone := newZone("test.")
	testZone.delegate("nosoa.test.", 300, nsGlue{"ns.nosoa.test.", authIP})
	root := newZone(".")
	root.delegate("test.", 300, nsGlue{"ns.test.", testIP})

	l.serveAt(testIP, testZone)
	rootAddr := l.serveAt(rootIP, root)
	r := New(l.options(rootAddr))

	m := resolve(t, r, "www.nosoa.test.", dns.TypeA)
	if !hasA(m, "www.nosoa.test.", "192.0.2.7") || tcp.Load() == 0 {
		t.Fatalf("no-SOA re-ask: %v tcp=%d", m, tcp.Load())
	}
}

// Test 10: a truncated UDP answer is retried over TCP.
func TestRecursionTruncatedUsesTCP(t *testing.T) {
	setFastTimeouts(t)
	l := newLab(t)
	rootIP, testIP, authIP := l.reserve(), l.reserve(), l.reserve()

	var tcp atomic.Int32
	l.serveAt(authIP, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		if _, ok := w.RemoteAddr().(*net.UDPAddr); ok {
			m.Truncated = true
			m.Ns = []dns.RR{&dns.SOA{
				Hdr:     dns.RR_Header{Name: "big.test.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60},
				Ns:      "ns.big.test.",
				Mbox:    "host.big.test.",
				Serial:  1,
				Refresh: 3600,
				Retry:   600,
				Expire:  86400,
				Minttl:  60,
			}}
			w.WriteMsg(m)
			return
		}
		tcp.Add(1)
		m.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("192.0.2.6"),
		}}
		w.WriteMsg(m)
	}))

	testZone := newZone("test.")
	testZone.delegate("big.test.", 300, nsGlue{"ns.big.test.", authIP})
	root := newZone(".")
	root.delegate("test.", 300, nsGlue{"ns.test.", testIP})

	l.serveAt(testIP, testZone)
	rootAddr := l.serveAt(rootIP, root)
	r := New(l.options(rootAddr))

	m := resolve(t, r, "www.big.test.", dns.TypeA)
	if !hasA(m, "www.big.test.", "192.0.2.6") || tcp.Load() == 0 {
		t.Fatalf("TC to TCP: %v tcp=%d", m, tcp.Load())
	}
}

// Test 12: a second name in a cached zone does not hit the root or the TLD.
func TestRecursionCachedDelegation(t *testing.T) {
	setFastTimeouts(t)
	l := newLab(t)
	rootIP, testIP, authIP := l.reserve(), l.reserve(), l.reserve()

	var rootCount, testCount atomic.Int32
	root := newZone(".")
	root.delegate("test.", 300, nsGlue{"ns.test.", testIP})
	testZone := newZone("test.")
	testZone.delegate("example.test.", 300, nsGlue{"ns.example.test.", authIP})
	auth := newZone("example.test.")
	auth.a("a.example.test.", "192.0.2.11", 300)
	auth.a("b.example.test.", "192.0.2.12", 300)

	l.serveAt(authIP, auth)
	l.serveAt(testIP, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		testCount.Add(1)
		testZone.ServeDNS(w, q)
	}))
	rootAddr := l.serveAt(rootIP, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		rootCount.Add(1)
		root.ServeDNS(w, q)
	}))
	r := New(l.options(rootAddr))

	if m := resolve(t, r, "a.example.test.", dns.TypeA); !hasA(m, "a.example.test.", "192.0.2.11") {
		t.Fatalf("first query: %v", m)
	}
	if m := resolve(t, r, "b.example.test.", dns.TypeA); !hasA(m, "b.example.test.", "192.0.2.12") {
		t.Fatalf("second query: %v", m)
	}
	if got := rootCount.Load(); got != 1 {
		t.Fatalf("root queried %d times, want 1", got)
	}
	if got := testCount.Load(); got != 1 {
		t.Fatalf("TLD queried %d times, want 1", got)
	}
}

// A server that rejects EDNS with FORMERR is asked again without EDNS.
func TestRecursionFORMERRWithoutEDNS(t *testing.T) {
	setFastTimeouts(t)
	l := newLab(t)
	rootIP, testIP, authIP := l.reserve(), l.reserve(), l.reserve()

	var sawNoEDNS atomic.Int32
	l.serveAt(authIP, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		if len(q.Extra) > 0 {
			w.WriteMsg(response(q, dns.RcodeFormatError))
			return
		}
		sawNoEDNS.Add(1)
		m := new(dns.Msg)
		m.SetReply(q)
		m.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("192.0.2.44"),
		}}
		w.WriteMsg(m)
	}))

	testZone := newZone("test.")
	testZone.delegate("formerr.test.", 300, nsGlue{"ns.formerr.test.", authIP})
	root := newZone(".")
	root.delegate("test.", 300, nsGlue{"ns.test.", testIP})

	l.serveAt(testIP, testZone)
	rootAddr := l.serveAt(rootIP, root)
	r := New(l.options(rootAddr))

	m := resolve(t, r, "www.formerr.test.", dns.TypeA)
	if !hasA(m, "www.formerr.test.", "192.0.2.44") || sawNoEDNS.Load() == 0 {
		t.Fatalf("FORMERR retry: %v noEDNS=%d", m, sawNoEDNS.Load())
	}
}

// Every upstream query uses a fresh random ID and a fresh connected socket.
func TestRecursionFreshIDAndSocket(t *testing.T) {
	setFastTimeouts(t)
	l := newLab(t)
	rootIP, testIP, authIP := l.reserve(), l.reserve(), l.reserve()

	var mu sync.Mutex
	ids := make(map[uint16]bool)
	ports := make(map[string]bool)
	l.serveAt(authIP, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		mu.Lock()
		ids[q.Id] = true
		ports[w.RemoteAddr().String()] = true
		mu.Unlock()
		m := new(dns.Msg)
		m.SetReply(q)
		m.Authoritative = true
		m.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("192.0.2.55"),
		}}
		w.WriteMsg(m)
	}))

	testZone := newZone("test.")
	testZone.delegate("fresh.test.", 300, nsGlue{"ns.fresh.test.", authIP})
	root := newZone(".")
	root.delegate("test.", 300, nsGlue{"ns.test.", testIP})

	l.serveAt(testIP, testZone)
	rootAddr := l.serveAt(rootIP, root)
	r := New(l.options(rootAddr))

	const n = 4
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("h%d.fresh.test.", i)
		if m := resolve(t, r, name, dns.TypeA); !hasA(m, name, "192.0.2.55") {
			t.Fatalf("query %d: %v", i, m)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(ports) != n {
		t.Fatalf("distinct client ports = %d, want %d", len(ports), n)
	}
	if len(ids) < 2 {
		t.Fatalf("upstream IDs reused: %v", ids)
	}
}

// QNAME minimisation: the TLD server is asked for one more label than its
// zone, not the full name; and an intermediate name that wrongly gets
// NXDOMAIN makes the resolver ask the full name instead.
func TestRecursionQNameMinimisation(t *testing.T) {
	setFastTimeouts(t)
	l := newLab(t)
	rootIP, testIP, authIP := l.reserve(), l.reserve(), l.reserve()

	var mu sync.Mutex
	var seen []string
	testZone := newZone("test.")
	testZone.delegate("example.test.", 300, nsGlue{"ns.example.test.", authIP})
	auth := newZone("example.test.")
	auth.a("www.example.test.", "192.0.2.31", 300)
	root := newZone(".")
	root.delegate("test.", 300, nsGlue{"ns.test.", testIP})

	l.serveAt(authIP, auth)
	l.serveAt(testIP, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		mu.Lock()
		seen = append(seen, q.Question[0].Name)
		mu.Unlock()
		testZone.ServeDNS(w, q)
	}))
	rootAddr := l.serveAt(rootIP, root)
	r := New(l.options(rootAddr))

	if m := resolve(t, r, "www.example.test.", dns.TypeA); !hasA(m, "www.example.test.", "192.0.2.31") {
		t.Fatalf("minimised resolution: %v", m)
	}
	mu.Lock()
	got := append([]string(nil), seen...)
	mu.Unlock()
	if len(got) == 0 {
		t.Fatal("TLD was never asked")
	}
	for _, n := range got {
		if !strings.EqualFold(n, "example.test.") {
			t.Fatalf("TLD was asked for %q, want only example.test. (one label more than its zone)", n)
		}
	}

	// A broken auth server answers the intermediate name sub.example.test.
	// with NXDOMAIN: minimisation stops for that zone and the full name is
	// asked instead.
	l2 := newLab(t)
	root2IP, test2IP, auth2IP := l2.reserve(), l2.reserve(), l2.reserve()
	test2 := newZone("test.")
	test2.delegate("example.test.", 300, nsGlue{"ns.example.test.", auth2IP})
	auth2 := newZone("example.test.")
	auth2.a("www.sub.example.test.", "192.0.2.32", 300)
	root2 := newZone(".")
	root2.delegate("test.", 300, nsGlue{"ns.test.", test2IP})
	l2.serveAt(auth2IP, auth2)
	l2.serveAt(test2IP, test2)
	root2Addr := l2.serveAt(root2IP, root2)
	r2 := New(l2.options(root2Addr))

	if m := resolve(t, r2, "www.sub.example.test.", dns.TypeA); !hasA(m, "www.sub.example.test.", "192.0.2.32") {
		t.Fatalf("NXDOMAIN fallback to the full name: %v", m)
	}
}

// 0x20: a server that echoes the question lower-cased is retried over TCP once
// and the answer is cached.
func TestRecursion0x20CaseEcho(t *testing.T) {
	setFastTimeouts(t)
	l := newLab(t)
	rootIP, testIP, authIP := l.reserve(), l.reserve(), l.reserve()

	var udp, tcp atomic.Int32
	l.serveAt(authIP, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		name := strings.ToLower(q.Question[0].Name)
		if _, ok := w.RemoteAddr().(*net.UDPAddr); ok {
			udp.Add(1)
			m.Question[0].Name = name // does not echo the case it was asked with
		} else {
			tcp.Add(1)
		}
		m.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("192.0.2.77"),
		}}
		w.WriteMsg(m)
	}))
	testZone := newZone("test.")
	testZone.delegate("case.test.", 300, nsGlue{"ns.case.test.", authIP})
	root := newZone(".")
	root.delegate("test.", 300, nsGlue{"ns.test.", testIP})
	l.serveAt(testIP, testZone)
	rootAddr := l.serveAt(rootIP, root)
	r := New(l.options(rootAddr))

	if m := resolve(t, r, "www.case.test.", dns.TypeA); !hasA(m, "www.case.test.", "192.0.2.77") {
		t.Fatalf("0x20 answer: %v", m)
	}
	if udp.Load() != 1 || tcp.Load() != 1 {
		t.Fatalf("udp=%d tcp=%d, want one UDP query then one TCP retry", udp.Load(), tcp.Load())
	}
	if m := resolve(t, r, "www.case.test.", dns.TypeA); !hasA(m, "www.case.test.", "192.0.2.77") {
		t.Fatalf("second answer: %v", m)
	}
	if udp.Load() != 1 || tcp.Load() != 1 {
		t.Fatalf("answer not cached: udp=%d tcp=%d", udp.Load(), tcp.Load())
	}
}

// The circuit breaker: after 20 failed recursions and a failed lookup of its own
// a query goes straight to the Fallback, and after the hold recursion is tried
// again.
func TestRecursionBreaker(t *testing.T) {
	setFastTimeouts(t)
	recursionTimeout = 30 * time.Millisecond
	oldWindow, oldHold := breakerWindow, breakerHold
	breakerWindow, breakerHold = 30*time.Second, 300*time.Millisecond
	t.Cleanup(func() { breakerWindow, breakerHold = oldWindow, oldHold })

	l := newLab(t)
	rootIP, fbIP := l.reserve(), l.reserve()
	var deadCount, own atomic.Int32
	rootAddr := l.serveAt(rootIP, dns.HandlerFunc(func(_ dns.ResponseWriter, q *dns.Msg) { // never answers
		deadCount.Add(1)
		if strings.EqualFold(q.Question[0].Name, "com.") {
			own.Add(1)
		}
	}))
	fbAddr := l.serveAt(fbIP, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		m.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("192.0.2.99"),
		}}
		w.WriteMsg(m)
	}))
	opts := l.options(rootAddr)
	opts.Fallback = []string{fbAddr}
	r := New(opts)

	for i := 0; i < breakerMin; i++ {
		name := fmt.Sprintf("b%d.example.", i)
		if m := resolve(t, r, name, dns.TypeA); !hasA(m, name, "192.0.2.99") {
			t.Fatalf("query %d: %v", i, m)
		}
	}
	for end := time.Now().Add(5 * time.Second); (r.Stats().BreakerTrips == 0 || own.Load() == 0) && time.Now().Before(end); {
		time.Sleep(time.Millisecond)
	}
	if trips, own := r.Stats().BreakerTrips, own.Load(); trips != 1 || own == 0 {
		t.Fatalf("BreakerTrips = %d after %d failed recursions, want 1; the root was asked for com %d times", trips, breakerMin, own)
	}
	before := deadCount.Load()
	if m := resolve(t, r, "after.example.", dns.TypeA); !hasA(m, "after.example.", "192.0.2.99") {
		t.Fatalf("breaker fallback: %v", m)
	}
	if got := deadCount.Load(); got != before {
		t.Fatalf("breaker open, but recursion was tried: dead server queries %d -> %d", before, got)
	}
	time.Sleep(breakerHold + 100*time.Millisecond)
	if m := resolve(t, r, "later.example.", dns.TypeA); !hasA(m, "later.example.", "192.0.2.99") {
		t.Fatalf("after hold: %v", m)
	}
	if got := deadCount.Load(); got <= before {
		t.Fatalf("recursion not tried again after the hold: dead server queries %d", got)
	}
}

// One client that asks for the names of a broken zone does not take recursion
// from everyone, however many of them fail. One lookup of our own is enough to
// see that recursion works.
func TestBrokenZoneDoesNotTripTheBreaker(t *testing.T) {
	old := breakerCheck
	breakerCheck = time.Hour
	t.Cleanup(func() { breakerCheck = old })

	l := newLab(t)
	comIP, testIP, brokenIP := l.reserve(), l.reserve(), l.reserve()
	var own atomic.Int32
	com := newZone("com.")
	l.serveAt(comIP, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		own.Add(1)
		com.ServeDNS(w, q)
	}))
	l.serveAt(testIP, newZone("test.").a("www.test.", "192.0.2.1", 60).delegate("broken.test.", 300, nsGlue{"ns.broken.test.", brokenIP}))
	l.serveAt(brokenIP, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetRcode(q, dns.RcodeServerFailure)
		w.WriteMsg(m)
	}))
	root := l.serve(newZone(".").delegate("com.", 300, nsGlue{"ns.com.", comIP}).delegate("test.", 300, nsGlue{"ns.test.", testIP}))
	opts := l.options(root)
	opts.Fallback = []string{server(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := answer(q, 60)
		m.Answer[0].(*dns.A).A = net.ParseIP("192.0.2.99")
		w.WriteMsg(m)
	}))}
	r := New(opts)
	for i := range breakerMin + 5 {
		name := fmt.Sprintf("b%d.broken.test.", i)
		if m := resolve(t, r, name, dns.TypeA); !hasA(m, name, "192.0.2.99") {
			t.Fatalf("query %d: %v", i, m)
		}
	}
	checked := func() bool {
		b := r.rec.breaker
		b.mu.Lock()
		defer b.mu.Unlock()
		return !b.next.IsZero()
	}
	for end := time.Now().Add(5 * time.Second); !checked() && time.Now().Before(end); {
		time.Sleep(time.Millisecond)
	}
	for i := range 5 { // the failures go on, but recursion was checked just now
		resolve(t, r, fmt.Sprintf("c%d.broken.test.", i), dns.TypeA)
	}
	if m := resolve(t, r, "www.test.", dns.TypeA); !hasA(m, "www.test.", "192.0.2.1") {
		t.Errorf("the answer is not from recursion: %v", m)
	}
	if trips, own := r.Stats().BreakerTrips, own.Load(); trips != 0 || own != 1 {
		t.Errorf("the breaker tripped %d times after %d lookups of our own, want 0 and 1", trips, own)
	}
}

// Server selection by smoothed RTT: with a slow and a fast server in the same
// zone, after a few queries the fast one gets most queries.
func TestRecursionSRTTSelection(t *testing.T) {
	setFastTimeouts(t)
	recursionTimeout = 500 * time.Millisecond

	l := newLab(t)
	rootIP, testIP, fastIP, slowIP := l.reserve(), l.reserve(), l.reserve(), l.reserve()
	var fast, slow atomic.Int32
	answerFrom := func(c *atomic.Int32, delay time.Duration) dns.Handler {
		return dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
			c.Add(1)
			if delay > 0 {
				time.Sleep(delay)
			}
			m := new(dns.Msg)
			m.SetReply(q)
			m.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("192.0.2.5"),
			}}
			w.WriteMsg(m)
		})
	}
	l.serveAt(fastIP, answerFrom(&fast, 0))
	l.serveAt(slowIP, answerFrom(&slow, 200*time.Millisecond))
	testZone := newZone("test.")
	testZone.delegate("example.test.", 300,
		nsGlue{"ns1.example.test.", slowIP},
		nsGlue{"ns2.example.test.", fastIP})
	root := newZone(".")
	root.delegate("test.", 300, nsGlue{"ns.test.", testIP})
	l.serveAt(testIP, testZone)
	rootAddr := l.serveAt(rootIP, root)
	r := New(l.options(rootAddr))

	const warmup, window = 10, 60
	for i := 0; i < warmup+window; i++ {
		name := fmt.Sprintf("h%d.example.test.", i)
		if m := resolve(t, r, name, dns.TypeA); !hasA(m, name, "192.0.2.5") {
			t.Fatalf("query %d: %v", i, m)
		}
		if i+1 == warmup {
			fast.Store(0)
			slow.Store(0)
		}
	}
	if got := fast.Load(); got < window*4/5 {
		t.Fatalf("fast server got %d of %d queries (slow got %d), want most", got, window, slow.Load())
	}
}

// Fix 1: a server cannot give an address for a CNAME target that lives behind
// a delegation cut; the target is resolved again from its own delegation and
// the forged address is neither returned nor cached.
func TestRecursionNoPoisonAcrossDelegationCut(t *testing.T) {
	setFastTimeouts(t)
	l := newLab(t)
	rootIP, exampleIP, childIP := l.reserve(), l.reserve(), l.reserve()

	forged := &dns.A{
		Hdr: dns.RR_Header{Name: "www.child.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
		A:   net.ParseIP("10.66.0.1"),
	}
	exampleZone := newZone("example.")
	exampleZone.cname("a.example.", "www.child.example.", 300)
	exampleZone.inject = []dns.RR{forged}
	exampleZone.delegate("child.example.", 300, nsGlue{"ns.child.example.", childIP})

	childZone := newZone("child.example.")
	childZone.a("www.child.example.", "192.0.2.41", 300)

	root := newZone(".")
	root.delegate("example.", 300, nsGlue{"ns.example.", exampleIP})

	l.serveAt(childIP, childZone)
	l.serveAt(exampleIP, exampleZone)
	rootAddr := l.serveAt(rootIP, root)
	r := New(l.options(rootAddr))

	m := resolve(t, r, "a.example.", dns.TypeA)
	if !hasA(m, "www.child.example.", "192.0.2.41") || hasA(m, "www.child.example.", "10.66.0.1") {
		t.Fatalf("poison across delegation cut: %v", m)
	}
	if m := resolve(t, r, "www.child.example.", dns.TypeA); !hasA(m, "www.child.example.", "192.0.2.41") || hasA(m, "www.child.example.", "10.66.0.1") {
		t.Fatalf("forged address was cached: %v", m)
	}
	if m := resolve(t, r, "a.example.", dns.TypeA); !hasA(m, "www.child.example.", "192.0.2.41") || hasA(m, "www.child.example.", "10.66.0.1") {
		t.Fatalf("poison in cached answer: %v", m)
	}
}

// Fix 2: a validated CNAME chain stays in the client's NXDOMAIN/NODATA answer,
// with the target zone's SOA and rcode.
func TestRecursionNegativeKeepsCNAME(t *testing.T) {
	setFastTimeouts(t)
	l := newLab(t)
	rootIP, testIP := l.reserve(), l.reserve()

	testZone := newZone("test.")
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		if len(q.Question) == 1 && strings.EqualFold(q.Question[0].Name, "alias.test.") && q.Question[0].Qtype == dns.TypeA {
			m := new(dns.Msg)
			m.SetReply(q)
			m.Authoritative = true
			m.Rcode = dns.RcodeNameError
			m.Answer = []dns.RR{&dns.CNAME{
				Hdr:    dns.RR_Header{Name: "alias.test.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 300},
				Target: "missing.test.",
			}}
			m.Ns = []dns.RR{testZone.soa(60)}
			w.WriteMsg(m)
			return
		}
		testZone.ServeDNS(w, q)
	})
	root := newZone(".")
	root.delegate("test.", 300, nsGlue{"ns.test.", testIP})

	l.serveAt(testIP, handler)
	rootAddr := l.serveAt(rootIP, root)
	r := New(l.options(rootAddr))

	m := resolve(t, r, "alias.test.", dns.TypeA)
	if m.Rcode != dns.RcodeNameError {
		t.Fatalf("rcode = %d, want NXDOMAIN: %v", m.Rcode, m)
	}
	if target := findCNAME(m.Answer, "alias.test."); !strings.EqualFold(target, "missing.test.") {
		t.Fatalf("CNAME chain lost in negative answer: target %q, answer %v", target, m.Answer)
	}
	if !hasSOA(m) || len(m.Ns) == 0 || !strings.EqualFold(m.Ns[0].Header().Name, "test.") {
		t.Fatalf("target zone SOA missing: %v", m.Ns)
	}
}

// Fix 3: a DNAME at an ancestor of the asked name is applied for the
// descendant, keeping the DNAME and the synthesised CNAME in the answer.
func TestRecursionDNAMEForDescendant(t *testing.T) {
	setFastTimeouts(t)
	l := newLab(t)
	rootIP, testIP, oldIP, newIP := l.reserve(), l.reserve(), l.reserve(), l.reserve()

	old := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		m.Authoritative = true
		name := strings.ToLower(q.Question[0].Name)
		if name == "www.old.test." && q.Question[0].Qtype == dns.TypeA {
			m.Answer = []dns.RR{&dns.DNAME{
				Hdr:    dns.RR_Header{Name: "old.test.", Rrtype: dns.TypeDNAME, Class: dns.ClassINET, Ttl: 300},
				Target: "new.test.",
			}}
			w.WriteMsg(m)
			return
		}
		m.Ns = []dns.RR{&dns.SOA{
			Hdr:     dns.RR_Header{Name: "old.test.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60},
			Ns:      "ns.old.test.",
			Mbox:    "host.old.test.",
			Serial:  1,
			Refresh: 3600,
			Retry:   600,
			Expire:  86400,
			Minttl:  60,
		}}
		w.WriteMsg(m)
	})
	target := newZone("new.test.")
	target.a("www.new.test.", "192.0.2.13", 300)
	testZone := newZone("test.")
	testZone.delegate("old.test.", 300, nsGlue{"ns.old.test.", oldIP})
	testZone.delegate("new.test.", 300, nsGlue{"ns.new.test.", newIP})

	root := newZone(".")
	root.delegate("test.", 300, nsGlue{"ns.test.", testIP})

	l.serveAt(oldIP, old)
	l.serveAt(newIP, target)
	l.serveAt(testIP, testZone)
	rootAddr := l.serveAt(rootIP, root)
	r := New(l.options(rootAddr))

	m := resolve(t, r, "www.old.test.", dns.TypeA)
	if countType(m, dns.TypeDNAME) != 1 || countType(m, dns.TypeCNAME) != 1 {
		t.Fatalf("DNAME/CNAME missing from answer: %v", m)
	}
	if got := findCNAME(m.Answer, "www.old.test."); !strings.EqualFold(got, "www.new.test.") {
		t.Fatalf("synthesised CNAME target = %q, want www.new.test.: %v", got, m.Answer)
	}
	if !hasA(m, "www.new.test.", "192.0.2.13") {
		t.Fatalf("DNAME target not resolved: %v", m)
	}
}

// Fix 4: asking for type CNAME stops at the CNAME record and does not chase
// its target.
func TestRecursionCNAMEQueryStopsAtCNAME(t *testing.T) {
	setFastTimeouts(t)
	l := newLab(t)
	rootIP, testIP := l.reserve(), l.reserve()

	testZone := newZone("test.")
	testZone.cname("alias.test.", "missing.test.", 300)
	root := newZone(".")
	root.delegate("test.", 300, nsGlue{"ns.test.", testIP})

	l.serveAt(testIP, testZone)
	rootAddr := l.serveAt(rootIP, root)
	r := New(l.options(rootAddr))

	m := resolve(t, r, "alias.test.", dns.TypeCNAME)
	if m.Rcode != dns.RcodeSuccess {
		t.Fatalf("CNAME query rcode = %d, want NOERROR: %v", m.Rcode, m)
	}
	if got := findCNAME(m.Answer, "alias.test."); !strings.EqualFold(got, "missing.test.") {
		t.Fatalf("CNAME answer = %q: %v", got, m.Answer)
	}
	if countType(m, dns.TypeCNAME) != 1 || len(m.Answer) != 1 {
		t.Fatalf("CNAME query chased its target: %v", m.Answer)
	}
}

// Fix 5: a server that SERVFAILs the minimised intermediate name but answers
// the full name makes minimisation fall back to the full name on the same zone.
func TestRecursionQNameMinimisationSERVFAILFallback(t *testing.T) {
	setFastTimeouts(t)
	l := newLab(t)
	rootIP, testIP, authIP := l.reserve(), l.reserve(), l.reserve()

	var minimised, full atomic.Int32
	auth := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		name := strings.ToLower(q.Question[0].Name)
		if name == "sub.example.test." && q.Question[0].Qtype == dns.TypeA {
			minimised.Add(1)
			w.WriteMsg(response(q, dns.RcodeServerFailure))
			return
		}
		if name == "www.sub.example.test." && q.Question[0].Qtype == dns.TypeA {
			full.Add(1)
			m := new(dns.Msg)
			m.SetReply(q)
			m.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("192.0.2.56"),
			}}
			w.WriteMsg(m)
			return
		}
		w.WriteMsg(response(q, dns.RcodeNameError))
	})
	testZone := newZone("test.")
	testZone.delegate("example.test.", 300, nsGlue{"ns.example.test.", authIP})
	root := newZone(".")
	root.delegate("test.", 300, nsGlue{"ns.test.", testIP})

	l.serveAt(authIP, auth)
	l.serveAt(testIP, testZone)
	rootAddr := l.serveAt(rootIP, root)
	r := New(l.options(rootAddr))

	m := resolve(t, r, "www.sub.example.test.", dns.TypeA)
	if !hasA(m, "www.sub.example.test.", "192.0.2.56") {
		t.Fatalf("SERVFAIL on minimised name did not fall back to full name: %v", m)
	}
	if minimised.Load() == 0 || full.Load() == 0 {
		t.Fatalf("queries: minimised=%d full=%d, want both", minimised.Load(), full.Load())
	}
}

// Fix 6: a delegation lives no longer than the glue it was reached by, so a
// glue TTL of 5 s expires the cached address before 6 s.
func TestRecursionDelegationExpiryBoundedByGlue(t *testing.T) {
	setFastTimeouts(t)
	oldNow := delegationNow
	base := time.Unix(1_700_000_000, 0)
	now := base
	delegationNow = func() time.Time { return now }
	t.Cleanup(func() { delegationNow = oldNow })

	l := newLab(t)
	rootIP, testIP, oldIP, newIP := l.reserve(), l.reserve(), l.reserve(), l.reserve()

	testZone := newZone("test.")
	testZone.children["child.test."] = []dns.RR{&dns.NS{
		Hdr: dns.RR_Header{Name: "child.test.", Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 300},
		Ns:  "ns.child.test.",
	}}
	testZone.setGlue("child.test.", &dns.A{
		Hdr: dns.RR_Header{Name: "ns.child.test.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 5},
		A:   net.ParseIP(oldIP),
	})

	oldZone := newZone("child.test.")
	oldZone.a("a.child.test.", "192.0.2.10", 300)
	oldZone.a("b.child.test.", "192.0.2.10", 300)
	movedZone := newZone("child.test.")
	movedZone.a("a.child.test.", "192.0.2.20", 300)
	movedZone.a("b.child.test.", "192.0.2.20", 300)

	root := newZone(".")
	root.delegate("test.", 300, nsGlue{"ns.test.", testIP})

	l.serveAt(oldIP, oldZone)
	l.serveAt(newIP, movedZone)
	l.serveAt(testIP, testZone)
	rootAddr := l.serveAt(rootIP, root)
	r := New(l.options(rootAddr))

	if m := resolve(t, r, "a.child.test.", dns.TypeA); !hasA(m, "a.child.test.", "192.0.2.10") {
		t.Fatalf("first query: %v", m)
	}
	testZone.setGlue("child.test.", &dns.A{
		Hdr: dns.RR_Header{Name: "ns.child.test.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 5},
		A:   net.ParseIP(newIP),
	})
	now = base.Add(6 * time.Second)
	if m := resolve(t, r, "b.child.test.", dns.TypeA); !hasA(m, "b.child.test.", "192.0.2.20") || hasA(m, "b.child.test.", "192.0.2.10") {
		t.Fatalf("stale glue used after its TTL: %v", m)
	}
}

// Fix 7: a forged UDP reply with the wrong question case followed by a failed
// TCP retry does not put the server in the no-0x20 set.
func TestRecursion0x20RememberedOnlyAfterTCPConfirm(t *testing.T) {
	setFastTimeouts(t)
	l := newLab(t)
	rootIP, testIP, authIP := l.reserve(), l.reserve(), l.reserve()

	auth := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		if _, ok := w.RemoteAddr().(*net.UDPAddr); ok {
			m := new(dns.Msg)
			m.SetReply(q)
			name := q.Question[0].Name
			if lower := strings.ToLower(name); lower != name {
				m.Question[0].Name = lower
			} else {
				m.Question[0].Name = strings.ToUpper(name)
			}
			m.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("192.0.2.88"),
			}}
			w.WriteMsg(m)
			return
		}
		w.Close() // the TCP retry fails
	})
	testZone := newZone("test.")
	testZone.delegate("case.test.", 300, nsGlue{"ns.case.test.", authIP})
	root := newZone(".")
	root.delegate("test.", 300, nsGlue{"ns.test.", testIP})

	l.serveAt(authIP, auth)
	l.serveAt(testIP, testZone)
	rootAddr := l.serveAt(rootIP, root)
	r := New(l.options(rootAddr))

	_ = resolve(t, r, "www.case.test.", dns.TypeA)
	if !r.rec.caseOK(netip.MustParseAddr(authIP)) {
		t.Fatal("server was put in noCase after a failed TCP retry")
	}
}

// Every server of a zone timed out once; ask() probes them anyway when all are
// down, so the next query within 30 s succeeds once a server is back.
func TestRecursionAllDownProbe(t *testing.T) {
	setFastTimeouts(t)
	l := newLab(t)
	rootIP, testIP, ns1IP, ns2IP := l.reserve(), l.reserve(), l.reserve(), l.reserve()

	var alive atomic.Bool
	auth := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		if !alive.Load() {
			return // drop: the server times out
		}
		m := new(dns.Msg)
		m.SetReply(q)
		m.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("192.0.2.61"),
		}}
		w.WriteMsg(m)
	})
	l.serveAt(ns1IP, auth)
	l.serveAt(ns2IP, auth)
	testZone := newZone("test.")
	testZone.delegate("down.test.", 300,
		nsGlue{"ns1.down.test.", ns1IP},
		nsGlue{"ns2.down.test.", ns2IP})
	root := newZone(".")
	root.delegate("test.", 300, nsGlue{"ns.test.", testIP})
	l.serveAt(testIP, testZone)
	rootAddr := l.serveAt(rootIP, root)
	r := New(l.options(rootAddr))

	if m := resolve(t, r, "www.down.test.", dns.TypeA); m.Rcode != dns.RcodeServerFailure {
		t.Fatalf("all servers dead: %v", m)
	}
	alive.Store(true)
	if m := resolve(t, r, "other.down.test.", dns.TypeA); !hasA(m, "other.down.test.", "192.0.2.61") {
		t.Fatalf("probe of an all-down zone: %v", m)
	}
}

// setGlue replaces the glue of a delegation while the zone is being served.
func (z *fakeZone) setGlue(child string, rrs ...dns.RR) {
	z.mu.Lock()
	defer z.mu.Unlock()
	z.glue[child] = rrs
}

func TestBlockedNSAddresses(t *testing.T) {
	l := newLab(t)
	root := newZone(".").delegate("example.", 60, nsGlue{"ns.example.", "10.0.0.1"}, nsGlue{"ns2.example.", "192.0.2.53"})
	opts := l.options(l.serve(root))
	opts.labPort = nil
	var forbidden atomic.Int32
	dial := (&net.Dialer{}).DialContext
	opts.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(addr)
		if host == "10.0.0.1" || host == "192.0.2.53" {
			forbidden.Add(1)
			return nil, fmt.Errorf("blocked target")
		}
		return dial(ctx, network, addr)
	}
	r := New(opts)
	if m := resolve(t, r, "www.example.", dns.TypeA); m.Rcode != dns.RcodeServerFailure {
		t.Fatalf("rcode = %d", m.Rcode)
	}
	if forbidden.Load() != 0 {
		t.Fatal("queried blocked address")
	}
	for _, s := range []string{"127.0.0.1", "::1", "::ffff:10.0.0.1", "100.64.0.1", "169.254.169.254", "198.18.0.1", "203.0.113.1", "240.0.0.1", "fc00::1", "fe80::1", "2001:db8::1", "0.0.0.1", "192.0.0.1", "192.88.99.1", "198.51.100.1", "::ffff:100.64.0.1", "::ffff:192.0.2.1"} {
		if r.allowedNS(netip.MustParseAddr(s)) {
			t.Errorf("allowed %s", s)
		}
	}
}

func TestRefusedServerAvoidedForZone(t *testing.T) {
	oldExplore := exploreOne
	exploreOne = 0
	t.Cleanup(func() { exploreOne = oldExplore })
	l := newLab(t)
	var refused, good atomic.Int32
	bad := l.serve(dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		refused.Add(1)
		m := new(dns.Msg)
		m.SetRcode(q, dns.RcodeRefused)
		w.WriteMsg(m)
	}))
	ok := l.serve(dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		good.Add(1)
		m := new(dns.Msg)
		m.SetReply(q)
		m.Authoritative = true
		m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("8.8.8.8")}}
		w.WriteMsg(m)
	}))
	r := New(l.options(bad, ok))
	a, b := netip.MustParseAddrPort(bad), netip.MustParseAddrPort(ok)
	r.rec.rtt.m[a.String()] = &rttState{srtt: time.Millisecond}
	r.rec.rtt.m[b.String()] = &rttState{srtt: time.Second}
	w := &walker{r: r, rc: r.rec, ctx: context.Background(), left: 32}
	if _, err := w.ask("example.", []netip.AddrPort{a, b}, "one.example.", dns.TypeA, dns.ClassINET); err != nil {
		t.Fatal(err)
	}
	if _, err := w.ask("example.", []netip.AddrPort{a, b}, "two.example.", dns.TypeA, dns.ClassINET); err != nil {
		t.Fatal(err)
	}
	if refused.Load() != 1 || good.Load() != 2 {
		t.Fatalf("refused %d good %d", refused.Load(), good.Load())
	}
}

func TestBadServerStillTriedLast(t *testing.T) {
	l := newLab(t)
	var first atomic.Bool
	flaky := l.serve(dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		if first.CompareAndSwap(false, true) {
			m.SetRcode(q, dns.RcodeRefused)
		} else {
			m.SetReply(q)
			m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("8.8.8.8")}}
		}
		w.WriteMsg(m)
	}))
	broken := l.serve(dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetRcode(q, dns.RcodeServerFailure)
		w.WriteMsg(m)
	}))
	r := New(l.options(flaky, broken))
	a, b := netip.MustParseAddrPort(flaky), netip.MustParseAddrPort(broken)
	r.rec.badZone.set("example.|"+a.String(), time.Now().Add(5*time.Minute))
	w := &walker{r: r, rc: r.rec, ctx: context.Background(), left: 32}
	first.Store(true) // the flaky server answers from now on
	if _, err := w.ask("example.", []netip.AddrPort{a, b}, "one.example.", dns.TypeA, dns.ClassINET); err != nil {
		t.Fatalf("a server marked bad must stay the last resort: %v", err)
	}
}

func TestAllowedNSv6(t *testing.T) {
	r := New(Options{})
	for _, s := range []string{"fec0::1", "64:ff9b::a00:1", "2002:a00:1::1", "2001:0:a00:1::1", "::a00:1", "2001:db8::1", "fd00::1", "fe80::1", "::1"} {
		if r.allowedNS(netip.MustParseAddr(s)) {
			t.Errorf("%s allowed", s)
		}
	}
	if !r.allowedNS(netip.MustParseAddr("2001:500:2::c")) {
		t.Error("a root server address refused")
	}
}

func TestSERVFAILCacheExpires(t *testing.T) {
	l := newLab(t)
	var calls atomic.Int32
	root := l.serve(dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		calls.Add(1)
		m := new(dns.Msg)
		m.SetRcode(q, dns.RcodeRefused)
		w.WriteMsg(m)
	}))
	r := New(l.options(root))
	for i := 0; i < 2; i++ {
		if m := resolve(t, r, "failure.", dns.TypeA); m.Rcode != dns.RcodeServerFailure {
			t.Fatalf("rcode %d", m.Rcode)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("calls %d", calls.Load())
	}
	var q dns.Msg
	if err := q.Unpack(query("failure.", dns.TypeA)); err != nil {
		t.Fatal(err)
	}
	k := cacheKey(&q)
	s := &r.shards[int(k[0])%len(r.shards)]
	s.Lock()
	e := s.items[k].Value.(*entry)
	if e.ttl != 5*time.Second {
		t.Fatalf("TTL %v", e.ttl)
	}
	e.expires = time.Now().Add(-time.Second)
	s.Unlock()
	if m := resolve(t, r, "failure.", dns.TypeA); m.Rcode != dns.RcodeServerFailure {
		t.Fatalf("rcode %d", m.Rcode)
	}
	if calls.Load() != 2 {
		t.Fatalf("calls after expiry %d", calls.Load())
	}
}

func TestSiblingSOANotCached(t *testing.T) {
	l := newLab(t)
	var calls atomic.Int32
	root := l.serve(dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		calls.Add(1)
		m := new(dns.Msg)
		m.SetRcode(q, dns.RcodeNameError)
		m.Authoritative = true
		m.Ns = []dns.RR{newZone("sibling.example.").soa(60)}
		w.WriteMsg(m)
	}))
	r := New(l.options(root))
	for i := 0; i < 2; i++ {
		m := resolve(t, r, "missing.example.", dns.TypeA)
		if m.Rcode != dns.RcodeNameError || len(m.Ns) != 0 {
			t.Fatalf("response %v", m)
		}
	}
	if calls.Load() != 4 {
		t.Fatalf("calls %d", calls.Load())
	}
}

func TestNSResolutionLoopGuard(t *testing.T) {
	l := newLab(t)
	var calls atomic.Int32
	z := newZone(".").delegate("a.", 60, nsGlue{"ns.b.", ""}).delegate("b.", 60, nsGlue{"ns.a.", ""})
	root := l.serve(dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) { calls.Add(1); z.ServeDNS(w, q) }))
	r := New(l.options(root))
	if m := resolve(t, r, "www.a.", dns.TypeA); m.Rcode != dns.RcodeServerFailure {
		t.Fatalf("rcode %d", m.Rcode)
	}
	if calls.Load() > 3 {
		t.Fatalf("queries %d", calls.Load())
	}
}

func TestBlockedNSAddressesFromAAAAAndResolvedNames(t *testing.T) {
	l := newLab(t)
	root := newZone(".")
	root.delegate("glue6.", 60, nsGlue{"ns.glue6.", ""})
	root.setGlue("glue6.", &dns.AAAA{Hdr: dns.RR_Header{Name: "ns.glue6.", Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60}, AAAA: net.ParseIP("fc00::1")})
	root.delegate("res4.", 60, nsGlue{"h4.", ""})
	root.a("h4.", "10.0.0.1", 60)
	root.delegate("res6.", 60, nsGlue{"h6.", ""})
	root.add(&dns.AAAA{Hdr: dns.RR_Header{Name: "h6.", Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60}, AAAA: net.ParseIP("fc00::2")})
	opts := l.options(l.serve(root))
	opts.labPort = nil
	opts.IPv6 = true
	var forbidden atomic.Int32
	dial := (&net.Dialer{}).DialContext
	opts.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(addr)
		if host == "10.0.0.1" || host == "fc00::1" || host == "fc00::2" {
			forbidden.Add(1)
			return nil, fmt.Errorf("blocked target")
		}
		return dial(ctx, network, addr)
	}
	r := New(opts)
	for _, name := range []string{"www.glue6.", "www.res4.", "www.res6."} {
		if m := resolve(t, r, name, dns.TypeA); m.Rcode != dns.RcodeServerFailure {
			t.Fatalf("%s rcode = %d", name, m.Rcode)
		}
	}
	if forbidden.Load() != 0 {
		t.Fatalf("queried %d blocked addresses", forbidden.Load())
	}
}

func TestBadZonePenalty(t *testing.T) {
	for _, kind := range []string{"refused", "lame"} {
		t.Run(kind, func(t *testing.T) {
			oldExplore := exploreOne
			exploreOne = 0
			t.Cleanup(func() { exploreOne = oldExplore })
			l := newLab(t)
			var bad atomic.Int32
			badAddr := l.serve(dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
				bad.Add(1)
				m := new(dns.Msg)
				if kind == "refused" {
					m.SetRcode(q, dns.RcodeRefused)
				} else {
					m.SetReply(q) // NOERROR with no answer, no SOA and no referral
				}
				w.WriteMsg(m)
			}))
			okAddr := l.serve(dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
				m := new(dns.Msg)
				m.SetReply(q)
				m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("8.8.8.8")}}
				w.WriteMsg(m)
			}))
			r := New(l.options(badAddr, okAddr))
			a, b := netip.MustParseAddrPort(badAddr), netip.MustParseAddrPort(okAddr)
			r.rec.rtt.m[a.String()] = &rttState{srtt: time.Millisecond}
			r.rec.rtt.m[b.String()] = &rttState{srtt: time.Second}
			w := &walker{r: r, rc: r.rec, ctx: context.Background(), left: 32}
			if _, err := w.ask("example.", []netip.AddrPort{a, b}, "one.example.", dns.TypeA, dns.ClassINET); err != nil {
				t.Fatal(err)
			}
			seen := bad.Load()
			if seen == 0 {
				t.Fatal("the bad server was never asked")
			}
			if got := r.rec.rtt.m[b.String()].srtt; got >= time.Second {
				t.Fatalf("srtt after a good answer = %v", got)
			}
			key := "example.|" + a.String()
			if !r.rec.badZone.live(key, time.Now().Add(4*time.Minute)) || r.rec.badZone.live(key, time.Now().Add(6*time.Minute)) {
				t.Fatal("the penalty is not about five minutes")
			}
			if got := r.rec.rtt.m[a.String()].srtt; got < 50*time.Millisecond {
				t.Fatalf("srtt after a bad answer = %v", got)
			}
			if _, err := w.ask("example.", []netip.AddrPort{a, b}, "two.example.", dns.TypeA, dns.ClassINET); err != nil {
				t.Fatal(err)
			}
			if bad.Load() != seen {
				t.Fatalf("the penalised server was asked again: %d -> %d", seen, bad.Load())
			}
		})
	}
}

func TestExpiredSERVFAILIsNotServedStale(t *testing.T) {
	l := newLab(t)
	var calls atomic.Int32
	root := l.serve(dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		calls.Add(1)
		m := new(dns.Msg)
		m.SetRcode(q, dns.RcodeRefused)
		w.WriteMsg(m)
	}))
	r := New(l.options(root))
	if m := resolve(t, r, "failure.", dns.TypeA); m.Rcode != dns.RcodeServerFailure {
		t.Fatalf("rcode %d", m.Rcode)
	}
	var q dns.Msg
	if err := q.Unpack(query("failure.", dns.TypeA)); err != nil {
		t.Fatal(err)
	}
	k := cacheKey(&q)
	s := &r.shards[int(k[0])%len(r.shards)]
	s.Lock()
	s.items[k].Value.(*entry).expires = time.Now().Add(-time.Second)
	s.Unlock()
	for i := 0; i < 2; i++ {
		if m := resolve(t, r, "failure.", dns.TypeA); m.Rcode != dns.RcodeServerFailure {
			t.Fatalf("rcode %d", m.Rcode)
		}
	}
	// The expired failure is a miss: it is asked again once and the new failure is cached, not served as stale.
	if calls.Load() != 2 || r.stats.stale.Load() != 0 {
		t.Fatalf("calls %d stale %d", calls.Load(), r.stats.stale.Load())
	}
}

func TestParentSOANotKept(t *testing.T) {
	setFastTimeouts(t)
	l := newLab(t)
	rootSOA := &dns.SOA{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60}, Ns: "a.root-servers.net.", Mbox: "host.root-servers.net.", Serial: 1, Refresh: 3600, Retry: 600, Expire: 86400, Minttl: 60}
	child := l.serve(dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		if !strings.EqualFold(q.Question[0].Name, "missing.example.") {
			m.SetReply(q) // minimised ancestor queries: NODATA from the real zone
			m.Ns = []dns.RR{newZone("example.").soa(60)}
		} else {
			m.SetRcode(q, dns.RcodeNameError)
			m.Ns = []dns.RR{rootSOA}
		}
		w.WriteMsg(m)
	}))
	childIP := netip.MustParseAddrPort(child).Addr().String()
	root := newZone(".").delegate("example.", 60, nsGlue{"ns.example.", childIP})
	r := New(l.options(l.serve(root)))
	if m := resolve(t, r, "missing.example.", dns.TypeA); m.Rcode != dns.RcodeNameError || len(m.Ns) != 0 {
		t.Fatalf("response %v", m)
	}
}

func TestNSNameResolvedAgainLater(t *testing.T) {
	setFastTimeouts(t)
	l := newLab(t)
	rootIP, xIP, abIP := l.reserve(), l.reserve(), l.reserve()
	x := newZone("x.").a("ns.x.", abIP, 60)
	ab := newZone("ab.").cname("www.a.", "www.b.", 60).a("www.b.", "192.0.2.7", 60)
	root := newZone(".").delegate("x.", 60, nsGlue{"ns.x.", xIP}).delegate("a.", 60, nsGlue{"ns.x.", ""}).delegate("b.", 60, nsGlue{"ns.x.", ""})
	l.serveAt(xIP, x)
	l.serveAt(abIP, ab)
	r := New(l.options(l.serveAt(rootIP, root)))
	if m := resolve(t, r, "www.a.", dns.TypeA); !hasA(m, "www.b.", "192.0.2.7") {
		t.Fatalf("second delegation through the same NS name: %v", m)
	}
}

func TestInnerZoneSOAKept(t *testing.T) {
	l := newLab(t)
	inner := newZone("b.example.").soa(60)
	child := l.serve(dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		switch name := strings.ToLower(q.Question[0].Name); {
		case name == "gone.b.example.":
			m.SetRcode(q, dns.RcodeNameError)
			m.Ns = []dns.RR{inner}
		case name == "here.b.example.":
			m.SetReply(q)
			m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("8.8.8.8")}}
			m.Ns = []dns.RR{inner}
		default:
			m.SetReply(q)
			m.Ns = []dns.RR{newZone("example.").soa(60)}
		}
		w.WriteMsg(m)
	}))
	root := newZone(".").delegate("example.", 60, nsGlue{"ns.example.", netip.MustParseAddrPort(child).Addr().String()})
	r := New(l.options(l.serve(root)))
	if m := resolve(t, r, "gone.b.example.", dns.TypeA); m.Rcode != dns.RcodeNameError || len(m.Ns) != 1 {
		t.Fatalf("negative answer lost the SOA of the zone between the cut and the name: %v", m)
	}
	if m := resolve(t, r, "here.b.example.", dns.TypeA); !hasA(m, "here.b.example.", "8.8.8.8") || len(m.Ns) != 1 {
		t.Fatalf("positive answer lost the SOA: %v", m)
	}
}

// evilReferral is a referral of evil. to n servers with a long name each and one address each.
func evilReferral(n int, glue bool) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion("x.evil.", dns.TypeA)
	m.Response = true
	long := strings.Repeat(strings.Repeat("\\001", 60)+".", 3)
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("n%d.%sevil.", i, long)
		m.Ns = append(m.Ns, &dns.NS{Hdr: dns.RR_Header{Name: "evil.", Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 3600}, Ns: name})
		if glue {
			m.Extra = append(m.Extra, &dns.A{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 3600}, A: net.IPv4(9, 1, byte(i>>8), byte(i))})
		}
	}
	return m
}

// The DS of a zone is at its parent, also when the servers of the zone are known already; that of a name inside the zone is
// not there.
func TestDSIsAskedAtTheParent(t *testing.T) {
	setFastTimeouts(t)
	l := newLab(t)
	ds := func(name string, tag uint16) dns.RR {
		return &dns.DS{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeDS, Class: dns.ClassINET, Ttl: 60}, KeyTag: tag, Algorithm: 13, DigestType: 2, Digest: strings.Repeat("ab", 32)}
	}
	child, tld, root := l.reserve(), l.reserve(), l.reserve()
	l.serveAt(child, newZone("example.zz.").a("www.example.zz.", "192.0.2.1", 60).add(ds("sub.example.zz.", 3)))
	l.serveAt(tld, newZone("zz.").add(ds("example.zz.", 2)).delegate("example.zz.", 60, nsGlue{"ns.example.zz.", child}))
	r := New(l.options(l.serveAt(root, newZone(".").a(".", "192.0.2.9", 60).add(ds("zz.", 1)).delegate("zz.", 60, nsGlue{"ns.zz.", tld}))))
	for _, warm := range []bool{false, true} {
		if warm && !hasA(resolve(t, r, "www.example.zz", dns.TypeA), "www.example.zz", "192.0.2.1") {
			t.Fatal("no address")
		}
		for i, name := range []string{"zz.", "Example.zz.", "sub.example.zz."} {
			q := new(dns.Msg)
			q.SetQuestion(name, dns.TypeDS)
			m, err := r.recurse(context.Background(), q)
			if err != nil {
				t.Fatal(warm, name, err)
			}
			if len(m.Answer) != 1 || m.Answer[0].(*dns.DS).KeyTag != uint16(i+1) {
				t.Errorf("warm %v: DS of %s: %v", warm, name, m)
			}
		}
	}
	q := new(dns.Msg)
	q.SetQuestion(".", dns.TypeDS) // the root has no parent
	if m, err := r.recurse(context.Background(), q); err != nil || m.Rcode != dns.RcodeSuccess || len(m.Answer) != 0 || len(m.Ns) != 1 || m.Ns[0].Header().Name != "." {
		t.Error(m, err)
	}
}

// A parent that knows nothing of DS answers with a referral to the zone. The zone is not asked: the DS in the referral is
// the answer, and without one there is no answer. That is not "no such record", which would say that the zone is unsigned.
func TestDSFromAReferral(t *testing.T) {
	setFastTimeouts(t)
	for _, signed := range []bool{true, false} {
		l := newLab(t)
		child, n := l.blackhole(l.reserve())
		ip, _, _ := net.SplitHostPort(child)
		tld := newZone("zz.").delegate("example.zz.", 60, nsGlue{"ns.example.zz.", ip})
		if signed {
			tld.children["example.zz."] = append(tld.children["example.zz."], &dns.DS{Hdr: dns.RR_Header{Name: "example.zz.", Rrtype: dns.TypeDS, Class: dns.ClassINET, Ttl: 60}, KeyTag: 2, Algorithm: 13, DigestType: 2, Digest: strings.Repeat("ab", 32)})
		}
		at := l.reserve()
		l.serveAt(at, tld)
		r := New(l.options(l.serve(newZone(".").delegate("zz.", 60, nsGlue{"ns.zz.", at}))))
		want, rcode := 0, dns.RcodeServerFailure
		if signed {
			want, rcode = 1, dns.RcodeSuccess
		}
		m := resolve(t, r, "example.zz", dns.TypeDS)
		if m.Rcode != rcode || len(m.Answer) != want || countType(m, dns.TypeDS) != want || n.Load() != 0 {
			t.Errorf("signed %v, zone asked %d times: %v", signed, n.Load(), m)
		}
	}
}

// An unsigned zone: its parent says itself that there is no DS, some with the NS of the zone next to the SOA. Next to the
// NS only the SOA of the parent counts: neither that of the zone itself nor a foreign one.
func TestNoDS(t *testing.T) {
	setFastTimeouts(t)
	for _, tc := range []struct {
		withNS bool
		soa    string
	}{{false, "zz."}, {true, "zz."}, {true, "example.zz."}, {true, "other."}} {
		l := newLab(t)
		child, n := l.blackhole(l.reserve())
		ip, _, _ := net.SplitHostPort(child)
		tld := newZone("zz.").delegate("example.zz.", 60, nsGlue{"ns.example.zz.", ip})
		at := l.reserve()
		l.serveAt(at, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(q)
			m.Authoritative = true
			m.Ns = []dns.RR{newZone(tc.soa).soa(60)}
			if tc.withNS {
				m.Ns = append(m.Ns, tld.children["example.zz."]...)
			}
			w.WriteMsg(m)
		}))
		r := New(l.options(l.serve(newZone(".").delegate("zz.", 60, nsGlue{"ns.zz.", at}))))
		m := resolve(t, r, "example.zz", dns.TypeDS)
		none := m.Rcode == dns.RcodeSuccess && len(m.Answer) == 0 && len(m.Ns) == 1 && m.Ns[0].Header().Name == "zz."
		if none != (tc.soa == "zz.") || !none && m.Rcode != dns.RcodeServerFailure || n.Load() != 0 {
			t.Errorf("%+v, zone asked %d times: %v", tc, n.Load(), m)
		}
	}
}

func TestDelegationKeepsFewServers(t *testing.T) {
	r := New(Options{})
	w := &walker{r: r, rc: r.rec, ctx: context.Background(), left: maxUpstreamQueries}
	many := evilReferral(399, true)
	servers, err := w.delegate(".", "evil.", many.Ns, many, 0)
	if err != nil || len(servers) != maxDelegationServers || len(r.rec.delegations["evil."].addrs) != maxDelegationServers {
		t.Fatalf("%d servers, %v", len(servers), err)
	}
	// A name after the first ones is not looked at, even when it alone has an address.
	late := evilReferral(399, true)
	late.Extra = late.Extra[maxDelegationServers:]
	w.left = 0
	if servers, err := w.delegate(".", "evil.", late.Ns, late, 0); err == nil {
		t.Errorf("%d servers of names past the limit", len(servers))
	}
	// One server with many addresses.
	one := evilReferral(399, true)
	one.Ns = one.Ns[:1]
	for _, rr := range one.Extra {
		rr.Header().Name = one.Ns[0].(*dns.NS).Ns
	}
	servers, err = w.delegate(".", "evil.", one.Ns, one, 0)
	if d := r.rec.delegations["evil."]; err != nil || len(servers) != maxDelegationServers || cap(d.addrs) > 2*maxDelegationServers {
		t.Fatalf("%d servers, room for %d, %v", len(servers), cap(d.addrs), err)
	}
}

// The delegation cache is bounded by its entries, so an entry has to be small whatever the referral was.
func TestDelegationCacheMemory(t *testing.T) {
	r := New(Options{})
	w := &walker{r: r, rc: r.rec, ctx: context.Background(), left: maxUpstreamQueries}
	var a, b runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&a)
	const zones = 200
	for i := 0; i < zones; i++ {
		m := evilReferral(399, true)
		if _, err := w.delegate(".", fmt.Sprintf("r%d.evil.", i), m.Ns, m, 0); err != nil {
			t.Fatal(err)
		}
	}
	runtime.GC()
	runtime.ReadMemStats(&b)
	if held := int64(b.HeapAlloc) - int64(a.HeapAlloc); held > zones*4096 {
		t.Errorf("%d delegations hold %d bytes", zones, held)
	}
	runtime.KeepAlive(r)
}

// Names without glue are looked up one after another at the cost of someone else's servers.
func TestFewGluelessNamesAreLookedUp(t *testing.T) {
	l := newLab(t)
	var calls atomic.Int32
	z := newZone(".")
	r := New(l.options(l.serve(dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) { calls.Add(1); z.ServeDNS(w, q) }))))
	w := &walker{r: r, rc: r.rec, ctx: context.Background(), left: 1000}
	m := evilReferral(13, false)
	for i, rr := range m.Ns {
		rr.(*dns.NS).Ns = fmt.Sprintf("n%d.", i)
	}
	if _, err := w.delegate(".", "evil.", m.Ns, m, 0); err == nil {
		t.Fatal("names that do not exist gave servers")
	}
	if n := calls.Load(); n != maxGluelessNames {
		t.Errorf("%d lookups for 13 names", n)
	}
}

func TestRTTTableIsBounded(t *testing.T) {
	tab := newRTTTable(8)
	for i := 0; i < 100; i++ {
		tab.srtt(fmt.Sprint("a", i))
		tab.observe(fmt.Sprint("b", i), time.Millisecond)
		if len(tab.m) > 8 {
			t.Fatalf("%d entries", len(tab.m))
		}
		if tab.m[fmt.Sprint("b", i)] == nil {
			t.Fatal("the server just measured was dropped")
		}
	}
}

// A full table makes a new server no dearer: the whole node waits on its lock.
func BenchmarkOrderWithFullTable(b *testing.B) {
	r := New(Options{})
	for i := 0; i < stateMax; i++ {
		r.rec.rtt.srtt(fmt.Sprint(i))
	}
	for i := 0; i < b.N; i++ {
		s := make([]netip.AddrPort, maxDelegationServers)
		for j := range s {
			s[j] = netip.AddrPortFrom(netip.AddrFrom4([4]byte{byte(i >> 16), byte(i >> 8), byte(i), byte(j)}), 53)
		}
		r.rec.order(s)
	}
}

// onPath is a root server behind someone who answers UDP in its place: forge makes the UDP answer. Over TCP the server
// itself answers with 192.0.2.7, or the connection is cut.
func onPath(l *lab, cutTCP bool, forge func(q *dns.Msg) *dns.Msg) string {
	return l.serve(dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		if _, udp := w.RemoteAddr().(*net.UDPAddr); udp {
			w.WriteMsg(forge(q))
			return
		}
		if cutTCP {
			w.Close()
			return
		}
		m := new(dns.Msg)
		m.SetReply(q)
		m.Authoritative = true
		m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("192.0.2.7")}}
		w.WriteMsg(m)
	}))
}

func TestForgedUDPAnswers(t *testing.T) {
	setFastTimeouts(t)
	for name, forge := range map[string]func(q *dns.Msg) *dns.Msg{
		"NXDOMAIN without SOA": func(q *dns.Msg) *dns.Msg {
			m := new(dns.Msg)
			m.SetRcode(q, dns.RcodeNameError)
			m.Authoritative = true
			return m
		},
		"an address without AA": func(q *dns.Msg) *dns.Msg { return answer(q, 60) }, // 192.0.2.1
		"NODATA without AA": func(q *dns.Msg) *dns.Msg {
			m := new(dns.Msg)
			m.SetReply(q)
			m.Ns = []dns.RR{newZone("blocked.").soa(60)}
			return m
		},
	} {
		l := newLab(t)
		if m := resolve(t, New(l.options(onPath(l, false, forge))), "blocked.", dns.TypeA); !hasA(m, "blocked.", "192.0.2.7") {
			t.Errorf("%s: %v", name, m)
		}
		// TCP is cut as well: the forged answer must not be the last word.
		opts := l.options(onPath(l, true, forge))
		opts.Fallback = []string{l.serve(newZone(".").a("blocked.", "192.0.2.8", 60))}
		if m := resolve(t, New(opts), "blocked.", dns.TypeA); !hasA(m, "blocked.", "192.0.2.8") {
			t.Errorf("%s, TCP cut: %v", name, m)
		}
		opts.Fallback = nil
		if m := resolve(t, New(opts), "blocked.", dns.TypeA); m.Rcode != dns.RcodeServerFailure {
			t.Errorf("%s, TCP cut and no fallback: %v", name, m)
		}
	}
}

func TestSecondOpinion(t *testing.T) {
	setFastTimeouts(t)
	for _, tc := range []struct {
		name                            string
		rootCode, dohCode               int
		qtype                           uint16
		rootSOA, dohSOA, address, plain bool
		wantCode, wantAsked             int
		wantForged                      uint64
	}{
		{"address", dns.RcodeNameError, dns.RcodeSuccess, dns.TypeA, false, false, true, false, dns.RcodeSuccess, 1, 1},
		{"nodata", dns.RcodeNameError, dns.RcodeSuccess, dns.TypeAAAA, false, true, false, false, dns.RcodeSuccess, 1, 1},
		{"nodata without soa", dns.RcodeNameError, dns.RcodeSuccess, dns.TypeAAAA, false, false, false, false, dns.RcodeNameError, 1, 0},
		{"cached nxdomain", dns.RcodeNameError, dns.RcodeNameError, dns.TypeA, false, true, false, false, dns.RcodeNameError, 1, 0},
		{"plain", dns.RcodeNameError, dns.RcodeSuccess, dns.TypeA, false, false, true, true, dns.RcodeNameError, 0, 0},
		{"root soa", dns.RcodeNameError, dns.RcodeSuccess, dns.TypeA, true, false, true, false, dns.RcodeNameError, 0, 0},
		{"root nodata", dns.RcodeSuccess, dns.RcodeSuccess, dns.TypeAAAA, false, false, true, false, dns.RcodeSuccess, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newLab(t)
			root := l.serve(dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
				m := new(dns.Msg)
				m.SetRcode(q, tc.rootCode)
				m.Authoritative = true
				if tc.rootSOA {
					m.Ns = []dns.RR{newZone(".").soa(60)}
				}
				w.WriteMsg(m)
			}))
			var asked atomic.Int32
			reply := func(q *dns.Msg) *dns.Msg {
				asked.Add(1)
				m := new(dns.Msg)
				m.SetRcode(q, tc.dohCode)
				if tc.dohSOA {
					m.Ns = []dns.RR{newZone(".").soa(60)}
				}
				if tc.address {
					m.Answer = answer(q, 60).Answer
				}
				return m
			}
			opts := l.options(root)
			if tc.plain {
				opts.Fallback = []string{l.serve(dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) { w.WriteMsg(reply(q)) }))}
			} else {
				c, pool := cert(t)
				web := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
					b, _ := io.ReadAll(req.Body)
					q := new(dns.Msg)
					if q.Unpack(b) == nil {
						w.Write(pack(reply(q)))
					}
				}))
				web.TLS = &tls.Config{Certificates: []tls.Certificate{c}}
				web.StartTLS()
				defer web.Close()
				opts.Fallback, opts.RootCAs = []string{web.URL + "/dns-query"}, pool
			}
			r := New(opts)
			m := resolve(t, r, "blocked.", tc.qtype)
			if m.Rcode != tc.wantCode || hasA(m, "blocked.", "192.0.2.1") != (tc.address && tc.wantForged == 1) {
				t.Errorf("answer: %v", m)
			}
			if tc.name == "cached nxdomain" {
				resolve(t, r, "blocked.", tc.qtype)
			}
			if s := r.Stats(); s.Forged != tc.wantForged || s.Fallbacks != 0 {
				t.Errorf("counters: %+v", s)
			}
			if n := asked.Load(); n != int32(tc.wantAsked) {
				t.Errorf("asked %d times", n)
			}
		})
	}
}

// The second server is asked when the first fails or says no more than recursion did. It is reached over TLS, on port 853.
func TestSecondOpinionOfTheSecondServer(t *testing.T) {
	setFastTimeouts(t)
	c, pool := cert(t)
	for name, first := range map[string]int{"NXDOMAIN without SOA": dns.RcodeNameError, "SERVFAIL": dns.RcodeServerFailure} {
		l := newLab(t)
		serve := func(h dns.HandlerFunc) string {
			lis, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			s := &dns.Server{Listener: tls.NewListener(lis, &tls.Config{Certificates: []tls.Certificate{c}}), Net: "tcp-tls", Handler: h}
			go s.ActivateAndServe()
			t.Cleanup(func() { s.Shutdown() })
			return lis.Addr().String()
		}
		dot := serve(func(w dns.ResponseWriter, q *dns.Msg) { w.WriteMsg(answer(q, 60)) })
		web := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			b, _ := io.ReadAll(req.Body)
			q, m := new(dns.Msg), new(dns.Msg)
			if q.Unpack(b) == nil {
				w.Write(pack(m.SetRcode(q, first)))
			}
		}))
		web.TLS = &tls.Config{Certificates: []tls.Certificate{c}}
		web.StartTLS()
		t.Cleanup(web.Close)
		opts := l.options(l.serve(dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
			m := new(dns.Msg)
			m.SetRcode(q, dns.RcodeNameError)
			m.Authoritative = true
			w.WriteMsg(m)
		})))
		opts.Fallback, opts.RootCAs = []string{web.URL + "/dns-query", "127.0.0.1:853"}, pool
		opts.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr == "127.0.0.1:853" {
				addr = dot
			}
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}
		r := New(opts)
		if m := resolve(t, r, "blocked.", dns.TypeA); !hasA(m, "blocked.", "192.0.2.1") || r.Stats().Forged != 1 {
			t.Errorf("%s from the first server: %v, %+v", name, m, r.Stats())
		}
	}
}

func TestSecondOpinionDead(t *testing.T) {
	setFastTimeouts(t)
	l := newLab(t)
	root := l.serve(dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetRcode(q, dns.RcodeNameError)
		m.Authoritative = true
		w.WriteMsg(m)
	}))
	var asked atomic.Int32
	c, pool := cert(t)
	web := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		asked.Add(1)
		http.Error(w, "unavailable", http.StatusInternalServerError)
	}))
	web.TLS = &tls.Config{Certificates: []tls.Certificate{c}}
	web.StartTLS()
	defer web.Close()
	opts := l.options(root)
	opts.Fallback, opts.RootCAs = []string{web.URL + "/dns-query"}, pool
	r := New(opts)
	if m := resolve(t, r, "blocked.", dns.TypeA); m.Rcode != dns.RcodeNameError {
		t.Fatal(m)
	}
	deadline := time.Now().Add(20 * time.Second)
	for !r.isDead(opts.Fallback[0]) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !r.isDead(opts.Fallback[0]) {
		t.Fatal("server was not marked dead")
	}
	n := asked.Load()
	if m := resolve(t, r, "another.", dns.TypeA); m.Rcode != dns.RcodeNameError {
		t.Fatal(m)
	}
	if asked.Load() != n {
		t.Error("dead server was asked again")
	}
}

func TestDoubtful(t *testing.T) {
	soa, ns := newZone("x.").soa(60), &dns.NS{Hdr: dns.RR_Header{Name: "x.", Rrtype: dns.TypeNS, Class: dns.ClassINET}, Ns: "ns.x."}
	a := &dns.A{Hdr: dns.RR_Header{Name: "x.", Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.ParseIP("192.0.2.1")}
	for i, tc := range []struct {
		aa     bool
		rcode  int
		answer []dns.RR
		ns     []dns.RR
		want   bool
	}{
		{true, dns.RcodeSuccess, []dns.RR{a}, nil, false},
		{false, dns.RcodeSuccess, []dns.RR{a}, nil, true},
		{false, dns.RcodeSuccess, []dns.RR{a}, []dns.RR{ns}, true},
		{false, dns.RcodeSuccess, nil, []dns.RR{ns}, false}, // a referral
		{false, dns.RcodeSuccess, nil, []dns.RR{ns, soa}, true},
		{true, dns.RcodeSuccess, nil, []dns.RR{soa}, false},
		{false, dns.RcodeSuccess, nil, []dns.RR{soa}, true},
		{true, dns.RcodeSuccess, nil, nil, true},
		{true, dns.RcodeNameError, nil, []dns.RR{soa}, false},
		{false, dns.RcodeNameError, nil, []dns.RR{soa}, true},
		{true, dns.RcodeNameError, nil, []dns.RR{ns}, true},
		{false, dns.RcodeRefused, nil, nil, false}, // no answer about the name: another server is asked
	} {
		m := &dns.Msg{MsgHdr: dns.MsgHdr{Authoritative: tc.aa, Rcode: tc.rcode}, Answer: tc.answer, Ns: tc.ns}
		if doubtful(m) != tc.want {
			t.Errorf("case %d: want %v", i, tc.want)
		}
	}
}

// The provider's resolver is the first fallback and says a blocked name does not exist.
func TestFallbackDoesNotStopAtNegativeWithoutSOA(t *testing.T) {
	setFastTimeouts(t)
	l := newLab(t)
	blocking := newZone(".")
	blocking.noSOA = true
	opts := l.options(onPath(l, true, func(q *dns.Msg) *dns.Msg { return response(q, dns.RcodeNameError) }))
	opts.Fallback = []string{l.serve(blocking), l.serve(newZone(".").a("blocked.", "192.0.2.8", 60))}
	if m := resolve(t, New(opts), "blocked.", dns.TypeA); !hasA(m, "blocked.", "192.0.2.8") {
		t.Errorf("the second fallback was not asked: %v", m)
	}
	opts.Fallback = opts.Fallback[:1]
	if m := resolve(t, New(opts), "blocked.", dns.TypeA); m.Rcode != dns.RcodeNameError {
		t.Errorf("nobody knows better: %v", m)
	}
}

func TestNegativeAnswerIsNotKeptForADay(t *testing.T) {
	r := New(Options{CacheBytes: 1 << 20})
	left := func(m *dns.Msg) time.Duration {
		k := cacheKey(m)
		r.put(k, m)
		s := &r.shards[int(k[0])%len(r.shards)]
		s.Lock()
		defer s.Unlock()
		return time.Until(s.items[k].Value.(*entry).expires).Round(time.Second)
	}
	soa := newZone("example.").soa(86400)
	soa.(*dns.SOA).Minttl = 86400
	for i, rcode := range []int{dns.RcodeNameError, dns.RcodeSuccess} {
		q := new(dns.Msg)
		q.SetQuestion(fmt.Sprintf("n%d.example.", i), dns.TypeA)
		m := new(dns.Msg)
		m.SetRcode(q, rcode)
		m.Ns = []dns.RR{soa}
		if got := left(m); got != maxNegativeTTL*time.Second {
			t.Errorf("%s kept for %v", dns.RcodeToString[rcode], got)
		}
	}
	q := new(dns.Msg)
	q.SetQuestion("a.example.", dns.TypeA)
	if got := left(answer(q, 7200)); got != 2*time.Hour {
		t.Errorf("an address kept for %v", got)
	}
}

// A truncated answer may hold some of the records and the AA bit: it is still only a part.
func TestTruncatedPartIsNotTheAnswer(t *testing.T) {
	l := newLab(t)
	root := l.serve(dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := answer(q, 60)
		m.Authoritative = true
		if _, udp := w.RemoteAddr().(*net.UDPAddr); udp {
			m.Truncated = true
		} else {
			m.Answer = append(m.Answer, &dns.A{Hdr: *m.Answer[0].Header(), A: net.ParseIP("192.0.2.2")})
		}
		w.WriteMsg(m)
	}))
	if m := resolve(t, New(l.options(root)), "many.", dns.TypeA); countType(m, dns.TypeA) != 2 {
		t.Errorf("only a part: %v", m)
	}
}

// The random case of our own queries stays between us and the servers, and the case one client asked with does not reach
// another: the name asked for is written as the client wrote it, all other names as the zone has them.
func TestAnswersHaveNoRandomCase(t *testing.T) {
	const name, target = "alongnamesothatitscasechanges.case.test.", "anotherlongname.case.test."
	for _, tc := range []struct {
		how      string
		compress bool // names point at the question, as with most servers, or repeat it
		forward  bool
	}{{"compressed", true, false}, {"repeated", false, false}, {"forwarded", true, true}} {
		l := newLab(t)
		var mixed atomic.Bool
		addr := l.serve(dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
			asked := q.Question[0].Name
			if asked != strings.ToLower(asked) {
				mixed.Store(true)
			}
			m := answer(q, 60)
			m.Authoritative, m.Compress = true, tc.compress
			switch {
			case strings.EqualFold(asked, name):
				to := target
				if tc.compress {
					to = "anotherlongname" + asked[strings.Index(asked, "."):]
				}
				m.Answer = []dns.RR{&dns.CNAME{Hdr: dns.RR_Header{Name: asked, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: to}}
				if tc.forward {
					m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: to, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("192.0.2.1")})
				}
			case !strings.EqualFold(asked, target):
				m.Answer, m.Ns = nil, []dns.RR{newZone(".").soa(60)}
			}
			w.WriteMsg(m)
		}))
		opts := l.options(addr)
		if tc.forward {
			opts.Upstreams = []string{addr}
		}
		r := New(opts)
		for _, asked := range []string{"ALongNameSoThatItsCaseChanges.CASE.test.", name} { // the second comes from the cache
			m := resolve(t, r, asked, dns.TypeA)
			if len(m.Answer) != 2 {
				t.Fatalf("%s: %v", tc.how, m)
			}
			c, ok := m.Answer[0].(*dns.CNAME)
			if !ok || c.Hdr.Name != asked || c.Target != target || m.Answer[1].Header().Name != target {
				t.Errorf("%s, asked for %s: %v", tc.how, asked, m)
			}
		}
		if s := r.Stats(); s.Hits != 1 {
			t.Errorf("%s: %d answers from the cache", tc.how, s.Hits)
		}
		if mixed.Load() == tc.forward {
			t.Errorf("%s: the server saw a mixed case: %v", tc.how, mixed.Load())
		}
	}
}

// A server that rewrites the case of the question over TCP too is believed and left alone with 0x20.
func TestServerThatNeverEchoesTheCase(t *testing.T) {
	l := newLab(t)
	var udp, tcp atomic.Int32
	root := l.serve(dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		if _, ok := w.RemoteAddr().(*net.UDPAddr); ok {
			udp.Add(1)
		} else {
			tcp.Add(1)
		}
		q.Question[0].Name = strings.ToLower(q.Question[0].Name)
		m := answer(q, 60)
		m.Authoritative = true
		w.WriteMsg(m)
	}))
	r := New(l.options(root))
	for i := 0; i < 3; i++ {
		name := fmt.Sprintf("averylongnamesothatitscasechanges%d.", i)
		if m := resolve(t, r, name, dns.TypeA); !hasA(m, name, "192.0.2.1") {
			t.Fatalf("query %d: %v", i, m)
		}
	}
	if udp.Load() != 3 || tcp.Load() != 1 {
		t.Errorf("%d queries over UDP and %d over TCP, want 3 and 1", udp.Load(), tcp.Load())
	}
}

// Every server of a zone marked down is still better than an answer nobody gives.
func TestDownServerIsTheLastResort(t *testing.T) {
	setFastTimeouts(t)
	l := newLab(t)
	rootIP, goodIP, badIP := l.reserve(), l.reserve(), l.reserve()
	l.serveAt(goodIP, newZone("z.").a("www.z.", "192.0.2.4", 60))
	l.serveAt(badIP, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) { w.WriteMsg(response(q, dns.RcodeRefused)) }))
	root := newZone(".")
	root.delegate("z.", 300, nsGlue{"a.z.", goodIP}, nsGlue{"b.z.", badIP})
	r := New(l.options(l.serveAt(rootIP, root)))
	a := netip.MustParseAddr(goodIP)
	r.rec.markDown(netip.AddrPortFrom(a, l.ports[a]))
	if m := resolve(t, r, "www.z.", dns.TypeA); !hasA(m, "www.z.", "192.0.2.4") {
		t.Errorf("the server marked down was not asked: %v", m)
	}
}

// An empty answer of the zone's own server without SOA, confirmed over TCP, means the name has no such record.
func TestAuthoritativeNODATAWithoutSOA(t *testing.T) {
	l := newLab(t)
	root := l.serve(dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		m.Authoritative = true
		w.WriteMsg(m)
	}))
	if m := resolve(t, New(l.options(root)), "empty.", dns.TypeAAAA); m.Rcode != dns.RcodeSuccess || len(m.Answer) != 0 {
		t.Errorf("%v", m)
	}
}

// Someone forges UDP and cuts TCP to every server of a zone: two of them are tried, none is marked down.
func TestCutPathIsGivenUpEarly(t *testing.T) {
	setFastTimeouts(t)
	const name = "averylongnamesothatitscasechanges."
	for kind, forge := range map[string]func(q *dns.Msg) *dns.Msg{
		"no such name": func(q *dns.Msg) *dns.Msg { return response(q, dns.RcodeNameError) },
		"the question in lower case": func(q *dns.Msg) *dns.Msg {
			q.Question[0].Name = strings.ToLower(q.Question[0].Name)
			return answer(q, 60)
		},
	} {
		l := newLab(t)
		var asked atomic.Int32
		var roots []string
		for i := 0; i < 5; i++ {
			roots = append(roots, onPath(l, true, func(q *dns.Msg) *dns.Msg {
				asked.Add(1)
				return forge(q)
			}))
		}
		r := New(l.options(roots...))
		if m := resolve(t, r, name, dns.TypeA); m.Rcode != dns.RcodeServerFailure {
			t.Errorf("%s: %v", kind, m)
		}
		if n := asked.Load(); n != 2 {
			t.Errorf("%s: %d servers asked, want 2", kind, n)
		}
		for _, a := range roots {
			if r.rec.isDown(netip.MustParseAddrPort(a)) {
				t.Errorf("%s: %s answered and is marked down", kind, a)
			}
		}
	}
}

// AA on an answer that only names the zone's own servers says nothing about the name.
func TestLameWithAA(t *testing.T) {
	ns := &dns.NS{Hdr: dns.RR_Header{Name: "z.", Rrtype: dns.TypeNS, Class: dns.ClassINET}, Ns: "ns.z."}
	m := &dns.Msg{MsgHdr: dns.MsgHdr{Authoritative: true}, Ns: []dns.RR{ns}}
	if !lame(m, "z.", "www.z.") {
		t.Error("taken for an answer")
	}
	m.Ns = nil
	if lame(m, "z.", "www.z.") {
		t.Error("an empty authoritative answer is called lame")
	}
}

// An old server: no EDNS, no AA, and it echoes the question in lower case over TCP only. Its TCP answer counts.
func TestOldServerOverTCP(t *testing.T) {
	l := newLab(t)
	root := l.serve(dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		if _, udp := w.RemoteAddr().(*net.UDPAddr); !udp {
			q.Question[0].Name = strings.ToLower(q.Question[0].Name)
		}
		if q.IsEdns0() != nil {
			w.WriteMsg(response(q, dns.RcodeFormatError))
			return
		}
		w.WriteMsg(answer(q, 60))
	}))
	const name = "averylongnamesothatitscasechanges."
	if m := resolve(t, New(l.options(root)), name, dns.TypeA); !hasA(m, name, "192.0.2.1") {
		t.Errorf("%v", m)
	}
}
