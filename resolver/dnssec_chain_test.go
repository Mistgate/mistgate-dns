package resolver

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// The signed lab: zones that sign what they say, on the loopback addresses of lab. The server does what an
// authoritative one does: referrals, CNAME, DNAME, wildcards, NSEC and NSEC3.

// zonesMu guards all zones: tests change them while the servers run.
var zonesMu sync.Mutex

type szone struct {
	name                  string
	key                   secKey
	signed, nsec3, optOut bool
	data                  map[string][]dns.RR // by owner; a delegation has its NS and DS here
}

func newSZone(t testing.TB, name, kind string) *szone {
	z := &szone{name: name, signed: kind != "unsigned", nsec3: kind == "nsec3" || kind == "optout",
		optOut: kind == "optout", data: map[string][]dns.RR{}}
	apex := strings.TrimPrefix(name, ".")
	z.add(t, name+" 300 IN SOA ns."+apex+" host."+apex+" 1 3600 600 86400 300")
	if z.signed {
		z.setKey(newSecKey(t, name, dns.ED25519, dns.ZONE|dns.SEP))
	}
	return z
}

func (z *szone) setKey(k secKey) {
	zonesMu.Lock()
	defer zonesMu.Unlock()
	z.key = k
	z.data[z.name] = slices.DeleteFunc(z.data[z.name], func(rr dns.RR) bool { return rr.Header().Rrtype == dns.TypeDNSKEY })
	z.data[z.name] = append(z.data[z.name], dns.Copy(k.rr))
}

func (z *szone) add(t testing.TB, records ...string) {
	zonesMu.Lock()
	defer zonesMu.Unlock()
	for _, rr := range rrs(t, records...) {
		name := rr.Header().Name
		z.data[name] = append(z.data[name], rr)
	}
}

// delegate gives child to the servers at ips, with a DS set if the child is signed.
func (z *szone) delegate(t testing.TB, child *szone, ips ...string) {
	for i, ip := range ips {
		ns := fmt.Sprintf("ns%d.%s", i, child.name)
		z.add(t, child.name+" 300 IN NS "+ns, ns+" 300 IN A "+ip)
		child.add(t, child.name+" 300 IN NS "+ns, ns+" 300 IN A "+ip)
	}
	if child.signed {
		z.setDS(child.name, child.key.ds(dns.SHA256))
	}
}

func (z *szone) setDS(child string, ds ...*dns.DS) {
	zonesMu.Lock()
	defer zonesMu.Unlock()
	z.data[child] = slices.DeleteFunc(z.data[child], func(rr dns.RR) bool { return rr.Header().Rrtype == dns.TypeDS })
	for _, d := range ds {
		c := dns.Copy(d).(*dns.DS)
		c.Hdr.Ttl = 300
		z.data[child] = append(z.data[child], c)
	}
}

func (z *szone) records(owner string, rrtype uint16) []dns.RR {
	return recordsOf(z.data[owner], owner, rrtype)
}

// put appends a set to a section, with its signature if signatures are asked for.
func (z *szone) put(t testing.TB, section *[]dns.RR, set []dns.RR, do bool) {
	var copies []dns.RR
	for _, rr := range set {
		copies = append(copies, dns.Copy(rr))
	}
	*section = append(*section, copies...)
	if do && z.signed && len(copies) > 0 {
		*section = append(*section, z.key.sign(t, copies))
	}
}

func parentName(name string) string { return lastLabels(name, dns.CountLabel(name)-1) }

func (z *szone) exists(name string) bool {
	for owner := range z.data {
		if dns.IsSubDomain(name, owner) {
			return true
		}
	}
	return name == z.name
}

func (z *szone) isCut(name string) bool {
	return name != z.name && len(z.records(name, dns.TypeNS)) > 0
}

// chain is the NSEC or NSEC3 chain of the zone.
func (z *szone) chain() []dns.RR {
	types := map[string][]uint16{}
next:
	for owner, set := range z.data {
		for at := owner; at != z.name; {
			at = parentName(at)
			if z.isCut(at) {
				continue next // glue
			}
		}
		cut := z.isCut(owner)
		signed := !cut || len(z.records(owner, dns.TypeDS)) > 0
		if z.optOut && !signed {
			continue
		}
		for _, rr := range set {
			types[owner] = append(types[owner], rr.Header().Rrtype)
		}
		if signed {
			types[owner] = append(types[owner], dns.TypeRRSIG)
		}
		if !z.nsec3 {
			types[owner] = append(types[owner], dns.TypeNSEC)
			continue
		}
		for at := owner; at != z.name; { // NSEC3 lists empty non-terminals
			at = parentName(at)
			types[at] = append(types[at], []uint16{}...)
		}
	}
	for name := range types {
		slices.Sort(types[name])
		types[name] = slices.Compact(types[name])
	}
	var out []dns.RR
	if !z.nsec3 {
		names := slices.SortedFunc(maps.Keys(types), compareNames)
		for i, n := range names {
			out = append(out, &dns.NSEC{Hdr: dns.RR_Header{Name: n, Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: 300},
				NextDomain: names[(i+1)%len(names)], TypeBitMap: types[n]})
		}
		return out
	}
	byHash := map[string][]uint16{}
	for n, list := range types {
		byHash[dns.HashName(n, dns.SHA1, 1, "ab")] = list
	}
	hashes := slices.Sorted(maps.Keys(byHash))
	var flags uint8
	if z.optOut {
		flags = 1
	}
	for i, h := range hashes {
		out = append(out, &dns.NSEC3{Hdr: dns.RR_Header{Name: h + "." + strings.TrimPrefix(z.name, "."), Rrtype: dns.TypeNSEC3,
			Class: dns.ClassINET, Ttl: 300}, Hash: dns.SHA1, Flags: flags, Iterations: 1, Salt: "ab", SaltLength: 1,
			HashLength: 20, NextDomain: hashes[(i+1)%len(hashes)], TypeBitMap: byHash[h]})
	}
	return out
}

// deny appends the records of the chain that prove what a server has to about name: the one that matches or covers it
// and, if none matches it, those of its closest encloser, the next closer name and the wildcard.
func (z *szone) deny(t testing.TB, section *[]dns.RR, name string) {
	chain := z.chain()
	says := func(rr dns.RR, n string, covering bool) bool {
		if r, ok := rr.(*dns.NSEC3); ok {
			return r.Match(n) || covering && r.Cover(n)
		}
		r := rr.(*dns.NSEC)
		return r.Hdr.Name == n || covering && compareNames(r.Hdr.Name, n) < 0 &&
			(compareNames(n, r.NextDomain) < 0 || r.NextDomain == z.name)
	}
	encloser, next := name, name
	matched := func() bool {
		return slices.ContainsFunc(chain, func(rr dns.RR) bool { return says(rr, encloser, false) })
	}
	for encloser != z.name && !(z.nsec3 && matched() || !z.nsec3 && z.exists(encloser)) {
		next, encloser = encloser, parentName(encloser)
	}
	about := []string{name}
	if encloser != name {
		about = append(about, encloser, next, wildcardOf(encloser))
	}
	for _, rr := range chain {
		if slices.ContainsFunc(about, func(n string) bool { return says(rr, n, true) }) {
			z.put(t, section, []dns.RR{rr}, true)
		}
	}
}

func (z *szone) answer(t testing.TB, m *dns.Msg, name string, qtype uint16, do bool) {
	sec := do && z.signed
	labels := dns.CountLabel(name)
	for n := dns.CountLabel(z.name); n <= labels; n++ {
		at := lastLabels(name, n)
		if z.isCut(at) && !(at == name && qtype == dns.TypeDS) { // a referral
			m.Authoritative = false
			z.put(t, &m.Ns, z.records(at, dns.TypeNS), false)
			if ds := z.records(at, dns.TypeDS); len(ds) > 0 {
				z.put(t, &m.Ns, ds, sec)
			} else if sec {
				z.deny(t, &m.Ns, at)
			}
			for _, rr := range z.records(at, dns.TypeNS) {
				z.put(t, &m.Extra, z.records(rr.(*dns.NS).Ns, dns.TypeA), false)
			}
			return
		}
		if d := z.records(at, dns.TypeDNAME); at != name && len(d) > 0 {
			z.put(t, &m.Answer, d, sec)
			if to := synthDNAME(d[0].(*dns.DNAME), name); to != nil {
				m.Answer = append(m.Answer, to)
			}
			return
		}
	}
	owner := name
	if !z.exists(name) {
		closest := name
		for !z.exists(closest) {
			closest = parentName(closest)
		}
		if owner = wildcardOf(closest); len(z.data[owner]) == 0 {
			m.Rcode = dns.RcodeNameError
			z.put(t, &m.Ns, z.records(z.name, dns.TypeSOA), sec)
			if sec {
				z.deny(t, &m.Ns, name)
			}
			return
		}
	}
	set := z.records(owner, qtype)
	if len(set) == 0 {
		set = z.records(owner, dns.TypeCNAME)
	}
	if len(set) == 0 {
		z.put(t, &m.Ns, z.records(z.name, dns.TypeSOA), sec)
		if sec {
			z.deny(t, &m.Ns, name)
		}
		return
	}
	first := len(m.Answer)
	z.put(t, &m.Answer, set, sec)
	if owner != name { // made from a wildcard
		for _, rr := range m.Answer[first:] {
			rr.Header().Name = name
		}
		if sec {
			z.deny(t, &m.Ns, name)
		}
	}
}

type sserver struct {
	t     testing.TB
	ip    string
	addr  string
	mu    sync.Mutex
	zones []*szone
	edit  func(q, m *dns.Msg, network string) // forges answers
	log   []string                            // "name TYPE network do"
	sizes []uint16                            // EDNS sizes and flags as received
}

func (s *sserver) ServeDNS(w dns.ResponseWriter, q *dns.Msg) {
	s.mu.Lock()
	defer s.mu.Unlock()
	name, qtype := strings.ToLower(q.Question[0].Name), q.Question[0].Qtype
	o := q.IsEdns0()
	do := o != nil && o.Do()
	network := w.LocalAddr().Network()
	s.log = append(s.log, fmt.Sprintf("%s %s %s %t", name, dns.TypeToString[qtype], network, do))
	m := new(dns.Msg)
	m.SetReply(q)
	m.Authoritative, m.Compress = true, true
	var zone, child *szone
	for _, z := range s.zones {
		switch {
		case !dns.IsSubDomain(z.name, name):
		case qtype == dns.TypeDS && z.name == name: // the parent answers, if it is here
			child = z
		case zone == nil || len(z.name) > len(zone.name):
			zone = z
		}
	}
	if zone == nil {
		zone = child
	}
	if zone == nil {
		m.Rcode = dns.RcodeRefused
	} else {
		zonesMu.Lock()
		zone.answer(s.t, m, name, qtype, do)
		zonesMu.Unlock()
	}
	if s.edit != nil {
		s.edit(q, m, network)
	}
	if o != nil {
		m.SetEdns0(1232, do)
	}
	if network == "udp" {
		size := 512
		if o != nil {
			size = int(o.UDPSize())
		}
		cut := m.Truncated
		m.Truncate(size)
		m.Truncated = m.Truncated || cut
	}
	w.WriteMsg(m)
}

func (s *sserver) change(edit func(q, m *dns.Msg, network string)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.edit = edit
}

// asked returns what the server was asked since the last call.
func (s *sserver) asked() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.log
	s.log = nil
	return out
}

type signedLab struct {
	t                                            *testing.T
	l                                            *lab
	r                                            *Resolver
	now                                          time.Time
	root, test, sec, n3, plain, uk, couk, plainu *szone
	sRoot, sTest, sSec, sSec2, sN3, sPlain, sUK  *sserver
}

// newSignedLab builds ".", test. with sec.test. (two servers), n3.test. and the unsigned plain.test., and uk. with
// co.uk. and the unsigned plain.co.uk. on the same server.
func newSignedLab(t *testing.T) *signedLab {
	t.Helper()
	setFastTimeouts(t)
	b := &signedLab{t: t, l: newLab(t), now: secNow}
	server := func(zones ...*szone) *sserver {
		s := &sserver{t: t, ip: b.l.reserve(), zones: zones}
		s.addr = b.l.serveAt(s.ip, s)
		return s
	}
	b.root, b.test = newSZone(t, ".", "nsec"), newSZone(t, "test.", "nsec3")
	b.sec, b.n3 = newSZone(t, "sec.test.", "nsec"), newSZone(t, "n3.test.", "nsec3")
	b.plain = newSZone(t, "plain.test.", "unsigned")
	b.uk, b.couk = newSZone(t, "uk.", "nsec"), newSZone(t, "co.uk.", "nsec3")
	b.plainu = newSZone(t, "plain.co.uk.", "unsigned")
	b.sRoot, b.sTest = server(b.root), server(b.test)
	b.sSec, b.sSec2 = server(b.sec), server(b.sec)
	b.sN3, b.sPlain = server(b.n3), server(b.plain)
	b.sUK = server(b.uk, b.couk, b.plainu)

	b.sec.add(t, "www.sec.test. 300 IN A 192.0.2.1", "alias.sec.test. 300 IN CNAME www.plain.test.",
		"tosec.sec.test. 300 IN CNAME www.n3.test.", "*.wild.sec.test. 300 IN A 192.0.2.2",
		"a.ent.sec.test. 300 IN A 192.0.2.3", "d.sec.test. 300 IN DNAME n3.test.")
	b.n3.add(t, "www.n3.test. 300 IN A 192.0.2.4", "*.wild.n3.test. 300 IN A 192.0.2.5", "a.ent.n3.test. 300 IN A 192.0.2.6")
	b.plain.add(t, "www.plain.test. 300 IN A 192.0.2.7", "back.plain.test. 300 IN CNAME www.sec.test.")
	b.couk.add(t, "www.co.uk. 300 IN A 192.0.2.8")
	b.plainu.add(t, "www.plain.co.uk. 300 IN A 192.0.2.9")
	b.root.delegate(t, b.test, b.sTest.ip)
	b.root.delegate(t, b.uk, b.sUK.ip)
	b.test.delegate(t, b.sec, b.sSec.ip, b.sSec2.ip)
	b.test.delegate(t, b.n3, b.sN3.ip)
	b.test.delegate(t, b.plain, b.sPlain.ip)
	b.uk.delegate(t, b.couk, b.sUK.ip)
	b.couk.delegate(t, b.plainu, b.sUK.ip)

	b.r = b.resolver(nil)
	oldNow, oldAnchors := auditNow, trustAnchors
	auditNow = func() time.Time { return b.now }
	trustAnchors = func() []dns.RR {
		ds := b.root.key.ds(dns.SHA256)
		ds.Hdr.Ttl = rootAnchors()[0].Header().Ttl // the root is remembered as long as the real anchors allow
		return []dns.RR{ds}
	}
	t.Cleanup(func() { auditNow, trustAnchors = oldNow, oldAnchors })
	return b
}

func (b *signedLab) resolver(edit func(*Options)) *Resolver {
	opts := b.l.options(b.sRoot.addr)
	if edit != nil {
		edit(&opts)
	}
	return New(opts)
}

func (b *signedLab) servers() []*sserver {
	return []*sserver{b.sRoot, b.sTest, b.sSec, b.sSec2, b.sN3, b.sPlain, b.sUK}
}

// asked returns what all servers were asked since the last call.
func (b *signedLab) asked() []string {
	var out []string
	for _, s := range b.servers() {
		out = append(out, s.asked()...)
	}
	return out
}

func (b *signedLab) audit(name string, qtype uint16) verdict {
	return b.r.audit(context.Background(), name, qtype)
}

func (b *signedLab) want(name string, qtype uint16, status secStatus, reason bogusReason, why uncheckedWhy) verdict {
	b.t.Helper()
	got := b.audit(name, qtype)
	if got.status != status || got.reason != reason || got.why != why {
		b.t.Errorf("%s %s: status %d reason %d why %d, want %d %d %d", name, dns.TypeToString[qtype], got.status, got.reason,
			got.why, status, reason, why)
	}
	return got
}

func (b *signedLab) secure(name string, qtype uint16) {
	b.t.Helper()
	b.want(name, qtype, secSecure, bogusNone, 0)
}

func (b *signedLab) insecure(name string, qtype uint16) {
	b.t.Helper()
	b.want(name, qtype, secInsecure, bogusNone, 0)
}

func (b *signedLab) bogus(name string, qtype uint16, reason bogusReason) {
	b.t.Helper()
	b.want(name, qtype, secBogus, reason, 0)
}

func (b *signedLab) unchecked(name string, qtype uint16, why uncheckedWhy) {
	b.t.Helper()
	b.want(name, qtype, secUnchecked, bogusNone, why)
}

// fresh forgets what the audits have learnt.
func (b *signedLab) fresh() {
	b.r.aud = newAuditor(&b.r.opts)
	b.asked()
}

func times(log []string, prefix string) int {
	n := 0
	for _, q := range log {
		if strings.HasPrefix(q, prefix) {
			n++
		}
	}
	return n
}

// drop removes the records of a type, or the signatures of it with covered, from every section.
func drop(m *dns.Msg, rrtype uint16, covered uint16) {
	for _, section := range []*[]dns.RR{&m.Answer, &m.Ns} {
		*section = slices.DeleteFunc(*section, func(rr dns.RR) bool {
			if s, ok := rr.(*dns.RRSIG); ok {
				return s.TypeCovered == covered
			}
			return rr.Header().Rrtype == rrtype
		})
	}
}

// spoil changes the signatures over one type.
func spoil(m *dns.Msg, covered uint16) {
	for _, rr := range m.Answer {
		if s, ok := rr.(*dns.RRSIG); ok && s.TypeCovered == covered {
			sig, _ := base64.StdEncoding.DecodeString(s.Signature)
			sig[0] ^= 1
			s.Signature = base64.StdEncoding.EncodeToString(sig)
		}
	}
}

func TestAuditOutcomes(t *testing.T) {
	b := newSignedLab(t)
	for _, name := range []string{"www.sec.test", "www.n3.test", "WWW.Sec.TEST.", "www.co.uk", "x.wild.sec.test",
		"x.y.wild.sec.test", "x.wild.n3.test"} {
		b.secure(name, dns.TypeA)
	}
	// No record, no name, a wildcard without the type, an empty non-terminal: proven with NSEC and with NSEC3.
	for _, zone := range []string{"sec.test", "n3.test"} {
		b.secure("www."+zone, dns.TypeAAAA)
		b.secure("nope."+zone, dns.TypeA)
		b.secure("a.b.nope."+zone, dns.TypeA)
		b.secure("x.wild."+zone, dns.TypeMX)
		b.secure("ent."+zone, dns.TypeA)
		b.secure(zone, dns.TypeDS)
		b.secure(zone, dns.TypeDNSKEY)
		b.secure(zone, dns.TypeNS)
	}
	b.secure("nope.test", dns.TypeA)
	b.secure("nope.co.uk", dns.TypeA)
	b.secure("nope", dns.TypeA)
	b.secure("nope.sec.test", dns.TypeDS) // the walk stops short of it: the question itself finds no name
	b.secure("nope.n3.test", dns.TypeDS)
	b.secure("plain.test", dns.TypeDS) // that there is none is signed by the parent
	b.secure(".", dns.TypeNS)
	b.insecure("www.plain.test", dns.TypeA)
	b.insecure("nope.plain.test", dns.TypeA)
	b.insecure("plain.test", dns.TypeNS)
	b.insecure("www.plain.co.uk", dns.TypeA)
	b.insecure("localhost", dns.TypeA)
	if got := b.audit("www.sec.test", dns.TypeA); got.ttl != 300 || got.wildcard != "" {
		t.Errorf("%+v", got)
	}
}

// A name that a wildcard answers for is no delegation: the walk goes on below it.
func TestAuditNoCutUnderAWildcard(t *testing.T) {
	b := newSignedLab(t)
	for _, zone := range []string{"sec.test", "n3.test"} {
		b.secure("host.sub.wild."+zone, dns.TypeA)
		b.secure("x.wild."+zone, dns.TypeDS)
		b.secure("host.sub.wild."+zone, dns.TypeMX)
	}
	b.insecure("localhost", dns.TypeDS)
}

// The response code need not fit the proof: an empty non-terminal answered with NXDOMAIN is not forged. The proof is
// read once, however much is asked of it.
func TestAuditResponseCodeAndProof(t *testing.T) {
	b := newSignedLab(t)
	n := countChecks(t)
	names := []string{"ent.sec.test", "ent.n3.test", "a.ent.sec.test", "a.ent.n3.test"}
	want := map[string]int32{}
	for _, name := range names {
		b.fresh()
		before := n.Load()
		b.secure(name, dns.TypeA)
		want[name] = n.Load() - before
	}
	nx := func(q, m *dns.Msg, _ string) {
		if strings.HasPrefix(strings.ToLower(q.Question[0].Name), "ent.") {
			m.Rcode = dns.RcodeNameError
		}
	}
	for _, s := range []*sserver{b.sSec, b.sSec2, b.sN3} {
		s.change(nx)
	}
	for _, name := range names {
		b.fresh()
		before := n.Load()
		b.secure(name, dns.TypeA)
		if got := n.Load() - before; got != want[name] {
			t.Errorf("%s: %d checks, %d with the right code", name, got, want[name])
		}
	}
	// A name that is there is not denied by the code: the proof of no data is no proof of no name, but holds.
	for _, s := range []*sserver{b.sSec, b.sSec2, b.sN3} {
		s.change(func(_, m *dns.Msg, _ string) {
			if len(m.Answer) == 0 {
				m.Rcode = dns.RcodeNameError
			}
		})
	}
	b.fresh()
	b.secure("www.sec.test", dns.TypeAAAA)
	b.secure("www.n3.test", dns.TypeAAAA)
}

// The root has no parent: its DS set is not asked for.
func TestAuditDSOfTheRoot(t *testing.T) {
	b := newSignedLab(t)
	b.unchecked(".", dns.TypeDS, whyNotAsked)
	if log := b.asked(); len(log) != 0 {
		t.Errorf("asked: %v", log)
	}
}

// A zone is sent one label below it at most, and every DS and DNSKEY question asks for signatures.
func TestAuditAsksParentsForOneLabel(t *testing.T) {
	b := newSignedLab(t)
	b.secure("a.ent.sec.test", dns.TypeA)
	for s, names := range map[*sserver]string{b.sRoot: ". test.", b.sTest: "test. sec.test."} {
		for _, q := range s.asked() {
			f := strings.Fields(q)
			if !slices.Contains(strings.Fields(names), f[0]) {
				t.Errorf("%s was asked of %s", q, names)
			}
			if (f[1] == "DS" || f[1] == "DNSKEY") && f[3] != "true" {
				t.Errorf("%s without DO", q)
			}
		}
	}
}

func TestAuditStrippedSignatures(t *testing.T) {
	b := newSignedLab(t)
	strip := func(s *sserver, qtype, covered uint16) {
		s.change(func(q, m *dns.Msg, _ string) {
			if q.Question[0].Qtype == qtype {
				drop(m, 0, covered)
			}
		})
		b.fresh()
	}
	for name, c := range map[string]struct {
		server         *sserver
		qtype, covered uint16
		question       string
	}{
		"the DS set":      {b.sTest, dns.TypeDS, dns.TypeDS, "www.sec.test"},
		"the DNSKEY set":  {b.sSec, dns.TypeDNSKEY, dns.TypeDNSKEY, "www.sec.test"},
		"the answer":      {b.sSec, dns.TypeA, dns.TypeA, "www.sec.test"},
		"the NSEC3 chain": {b.sN3, dns.TypeAAAA, dns.TypeNSEC3, "www.n3.test"},
		"the SOA":         {b.sSec, dns.TypeAAAA, dns.TypeSOA, "www.sec.test"},
		"a CNAME":         {b.sSec, dns.TypeA, dns.TypeCNAME, "tosec.sec.test"},
		"a DNAME":         {b.sSec, dns.TypeDS, dns.TypeDNAME, "www.d.sec.test"},
	} {
		strip(c.server, c.qtype, c.covered)
		b.sSec2.change(c.server.edit)
		qtype := c.qtype
		if qtype == dns.TypeDS || qtype == dns.TypeDNSKEY {
			qtype = dns.TypeA
		}
		if got := b.audit(c.question, qtype); got.status != secBogus || got.reason != bogusNoSig {
			t.Errorf("%s: status %d reason %d why %d", name, got.status, got.reason, got.why)
		}
		c.server.change(nil)
		b.sSec2.change(nil)
	}
	// A wildcard answer without the proof that the name itself does not exist.
	b.sN3.change(func(q, m *dns.Msg, _ string) {
		if q.Question[0].Qtype == dns.TypeA {
			drop(m, dns.TypeNSEC3, dns.TypeNSEC3)
		}
	})
	b.fresh()
	b.bogus("x.wild.n3.test", dns.TypeA, bogusNoProof)
}

func TestAuditForeignDS(t *testing.T) {
	b := newSignedLab(t)
	b.test.setDS("sec.test.", newSecKey(t, "sec.test.", dns.ED25519, dns.ZONE|dns.SEP, 1).ds(dns.SHA256))
	b.bogus("www.sec.test", dns.TypeA, bogusNoKey)
	// A DS set of another name does not count.
	b.fresh()
	ds := b.sec.key.ds(dns.SHA256)
	ds.Hdr.Name = "other.test."
	b.test.setDS("sec.test.")
	zonesMu.Lock()
	b.test.data["sec.test."] = append(b.test.data["sec.test."], ds)
	zonesMu.Unlock()
	if got := b.audit("www.sec.test", dns.TypeA); got.status != secBogus {
		t.Errorf("a DS of another name: %+v", got)
	}
	// Nor one that was signed for a wildcard.
	b.test.setDS("sec.test.", b.sec.key.ds(dns.SHA256))
	b.sTest.change(func(q, m *dns.Msg, _ string) {
		if q.Question[0].Qtype == dns.TypeDS && len(m.Answer) > 0 {
			d := b.sec.key.ds(dns.SHA256)
			d.Hdr.Name = "*.test."
			m.Answer = []dns.RR{d, b.test.key.sign(t, []dns.RR{d})}
			for _, rr := range m.Answer {
				rr.Header().Name = "sec.test."
			}
		}
	})
	b.fresh()
	b.bogus("www.sec.test", dns.TypeA, bogusNoSig)
}

// A signed child is not made unsigned by saying that it has no DS set.
func TestAuditDSDeniedWithoutProof(t *testing.T) {
	b := newSignedLab(t)
	soa := func(m *dns.Msg) {
		drop(m, dns.TypeDS, dns.TypeDS)
		drop(m, dns.TypeNSEC3, dns.TypeNSEC3)
		if !hasSOA(m) {
			b.test.put(t, &m.Ns, b.test.records("test.", dns.TypeSOA), true)
		}
	}
	for name, forge := range map[string]func(*dns.Msg){
		"no data":      soa,
		"no such name": func(m *dns.Msg) { soa(m); m.Rcode = dns.RcodeNameError },
		"the proof of an unsigned neighbour": func(m *dns.Msg) {
			soa(m)
			for _, rr := range b.test.chain() {
				if rr.(*dns.NSEC3).Match("plain.test.") {
					b.test.put(t, &m.Ns, []dns.RR{rr}, true)
				}
			}
		},
		"the child's own record": func(m *dns.Msg) {
			drop(m, dns.TypeDS, dns.TypeDS)
			drop(m, dns.TypeSOA, dns.TypeSOA)
			b.sec.put(t, &m.Ns, b.sec.records("sec.test.", dns.TypeSOA), true)
			b.sec.deny(t, &m.Ns, "sec.test.")
		},
	} {
		b.sTest.change(func(q, m *dns.Msg, _ string) {
			if q.Question[0].Qtype == dns.TypeDS && strings.EqualFold(q.Question[0].Name, "sec.test.") {
				forge(m)
			}
		})
		b.fresh()
		if got := b.audit("www.sec.test", dns.TypeA); got.status != secBogus {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// A parent may bring the DS set the way a referral does, in the authority section.
func TestAuditDSInAReferral(t *testing.T) {
	b := newSignedLab(t)
	b.sTest.change(func(q, m *dns.Msg, _ string) {
		if q.Question[0].Qtype == dns.TypeDS && len(m.Answer) > 0 {
			m.Ns, m.Answer, m.Authoritative = m.Answer, nil, false
			m.Ns = append(m.Ns, b.test.records(strings.ToLower(q.Question[0].Name), dns.TypeNS)...)
		}
	})
	b.secure("www.sec.test", dns.TypeA)
	b.secure("sec.test", dns.TypeDS)
	// A referral without a DS set brings the proof but no SOA. It is remembered all the same.
	b.sTest.change(func(_, m *dns.Msg, _ string) { drop(m, dns.TypeSOA, dns.TypeSOA) })
	b.fresh()
	if got := b.want("www.plain.test", dns.TypeA, secInsecure, bogusNone, 0); got.ttl == 0 || b.r.aud.keys.items["plain.test."] == nil {
		t.Errorf("not remembered: %+v", got)
	}
}

// uk and co.uk on the same servers: the cut is found by its DS set, and a proof is read as that of one zone.
func TestAuditParentAndChildOnOneServer(t *testing.T) {
	b := newSignedLab(t)
	mix := func(z *szone, m *dns.Msg, name string) {
		z.put(t, &m.Ns, z.records(z.name, dns.TypeSOA), true)
		z.deny(t, &m.Ns, name)
	}
	b.sUK.change(func(q, m *dns.Msg, _ string) {
		name := strings.ToLower(q.Question[0].Name)
		if dns.IsSubDomain("plain.co.uk.", name) && len(m.Answer) == 0 { // and the unsigned grandchild's own SOA
			b.plainu.put(t, &m.Ns, b.plainu.records("plain.co.uk.", dns.TypeSOA), true)
		}
		switch {
		case len(m.Answer) > 0:
		case below(name, "co.uk."):
			mix(b.uk, m, "zz.uk.")
		case name == "nope.uk.":
			mix(b.couk, m, "zz.co.uk.")
		}
	})
	b.secure("nope.uk", dns.TypeA)
	b.secure("www.co.uk", dns.TypeA)
	b.secure("nope.co.uk", dns.TypeA)
	b.secure("www.co.uk", dns.TypeAAAA)
	b.secure("co.uk", dns.TypeDS)
	if n := times(b.asked(), "co.uk. NS"); n != 1 {
		t.Errorf("asked %d times whether co.uk is served here", n)
	}
	b.insecure("www.plain.co.uk", dns.TypeA)
	b.insecure("nope.plain.co.uk", dns.TypeA)
	// The answer of a child must be signed by the child, not by its parent.
	b.sUK.change(func(q, m *dns.Msg, _ string) {
		if q.Question[0].Qtype == dns.TypeA && strings.EqualFold(q.Question[0].Name, "www.co.uk.") {
			drop(m, 0, dns.TypeA)
			b.uk.put(t, &m.Answer, b.couk.records("www.co.uk.", dns.TypeA), true)
			m.Answer = m.Answer[1:]
		}
	})
	b.fresh()
	b.bogus("www.co.uk", dns.TypeA, bogusNoSig)
}

// arpa is served by the root servers themselves: that is found out once.
func TestAuditZoneOnTheRootServers(t *testing.T) {
	b := newSignedLab(t)
	arpa := newSZone(t, "arpa.", "nsec")
	arpa.add(t, "www.arpa. 300 IN A 192.0.2.1")
	b.sRoot.mu.Lock()
	b.sRoot.zones = append(b.sRoot.zones, arpa)
	b.sRoot.mu.Unlock()
	b.root.delegate(t, arpa, b.sRoot.ip)
	b.secure("www.arpa", dns.TypeA)
	b.secure("www.arpa", dns.TypeAAAA)
	b.secure("nope.arpa", dns.TypeA)
	if log := b.asked(); times(log, "arpa. NS") != 1 {
		t.Errorf("%v", log)
	}
	// Roots on a port of their own are not asked on port 53 for it.
	b.r = b.resolver(func(o *Options) { o.labPort = nil })
	b.secure("www.arpa", dns.TypeA)
	b.secure("www.arpa", dns.TypeAAAA)
}

// "No such record" about the servers of a zone does not make its parent's servers its own.
func TestAuditServersDenied(t *testing.T) {
	b := newSignedLab(t)
	b.sTest.change(func(q, m *dns.Msg, _ string) {
		if q.Question[0].Qtype == dns.TypeNS && strings.EqualFold(q.Question[0].Name, "sec.test.") {
			m.Authoritative, m.Answer, m.Ns, m.Extra = true, nil, b.test.records("test.", dns.TypeSOA), nil
		}
	})
	if got := b.audit("www.sec.test", dns.TypeA); got.status == secSecure {
		t.Fatal("the servers of sec.test were found without an answer")
	}
	b.sTest.change(nil)
	b.now = b.now.Add(2 * time.Minute) // a bogus zone is remembered for a minute
	b.secure("www.sec.test", dns.TypeA)

	// The same at the root.
	b.fresh()
	b.sRoot.change(func(q, m *dns.Msg, _ string) {
		if q.Question[0].Qtype == dns.TypeNS && strings.EqualFold(q.Question[0].Name, "test.") {
			m.Authoritative, m.Answer, m.Ns, m.Extra = true, nil, b.root.records(".", dns.TypeSOA), nil
		}
	})
	if got := b.audit("www.sec.test", dns.TypeA); got.status == secSecure {
		t.Fatal("the servers of test were found without an answer")
	}
	if d := b.r.aud.rec.closest("test."); d != nil {
		t.Errorf("remembered: %+v", d)
	}
	b.sRoot.change(nil)
	b.now = b.now.Add(2 * time.Minute)
	b.secure("www.sec.test", dns.TypeA)
}

func TestAuditCNAME(t *testing.T) {
	b := newSignedLab(t)
	b.insecure("alias.sec.test", dns.TypeA)  // signed, then unsigned
	b.insecure("back.plain.test", dns.TypeA) // unsigned, then signed
	b.secure("tosec.sec.test", dns.TypeA)    // signed, then signed elsewhere
	b.secure("alias.sec.test", dns.TypeCNAME)
	b.secure("www.d.sec.test", dns.TypeA) // a DNAME, signed; the CNAME made from it is not
	b.secure("nope.d.sec.test", dns.TypeA)
	b.secure("d.sec.test", dns.TypeDNAME)

	// A broken target makes the chain bogus whatever the start is.
	forge := func(q, m *dns.Msg, _ string) {
		if q.Question[0].Qtype == dns.TypeA {
			spoil(m, dns.TypeA)
		}
	}
	b.sSec.change(forge)
	b.sSec2.change(forge)
	b.sN3.change(forge)
	b.fresh()
	b.bogus("back.plain.test", dns.TypeA, bogusSignature)
	b.bogus("tosec.sec.test", dns.TypeA, bogusSignature)
	b.bogus("www.d.sec.test", dns.TypeA, bogusSignature)
	b.insecure("alias.sec.test", dns.TypeA)
	for _, s := range b.servers() {
		s.change(nil)
	}

	// Loops and chains beyond maxCNAMEs cannot be checked.
	b.sec.add(t, "loop.sec.test. 300 IN CNAME pool.sec.test.", "pool.sec.test. 300 IN CNAME loop.sec.test.")
	for i := range maxCNAMEs + 1 {
		b.n3.add(t, fmt.Sprintf("c%d.n3.test. 300 IN CNAME c%d.n3.test.", i, i+1))
	}
	b.n3.add(t, fmt.Sprintf("c%d.n3.test. 300 IN A 192.0.2.1", maxCNAMEs+1))
	b.fresh()
	b.unchecked("loop.sec.test", dns.TypeA, whyLimit)
	b.unchecked("c0.n3.test", dns.TypeA, whyLimit)
	b.fresh()
	b.secure("c1.n3.test", dns.TypeA)
}

// The chain is as strong as its weakest link: bogus, then what could not be checked, then unsigned.
func TestAuditWorstLink(t *testing.T) {
	order := []secStatus{secSecure, secInsecure, secUnchecked, secBogus}
	for i, a := range order {
		for j, b := range order {
			got := worse(verdict{status: a, ttl: 5}, verdict{status: b, ttl: 3})
			if got.status != order[max(i, j)] || got.ttl != 3 {
				t.Errorf("%d then %d: %+v", a, b, got)
			}
		}
	}
}

// One server that lags or lies does not make a zone bogus; a forged datagram does not either.
func TestAuditOneBadServer(t *testing.T) {
	b := newSignedLab(t)
	bad := func(_, m *dns.Msg, _ string) { spoil(m, dns.TypeA) }
	order := func() { // the first server of sec.test is asked first
		b.fresh()
		for i, s := range []*sserver{b.sSec, b.sSec2} {
			a := netip.MustParseAddrPort(s.addr)
			b.r.aud.rec.rtt.m[a.String()] = &rttState{srtt: time.Duration(i+1) * 100 * time.Millisecond}
		}
	}
	old := exploreOne
	exploreOne = 0
	t.Cleanup(func() { exploreOne = old })

	b.sSec.change(bad)
	order()
	b.secure("www.sec.test", dns.TypeA)
	if n := times(b.sSec2.asked(), "www.sec.test. A tcp"); n != 1 {
		t.Errorf("the other server was asked %d times over TCP", n)
	}
	b.sSec2.change(bad)
	order()
	b.bogus("www.sec.test", dns.TypeA, bogusSignature)
	if n := times(b.asked(), "www.sec.test. A"); n != 2 {
		t.Errorf("asked %d times", n)
	}
	// Only the datagram is forged: TCP to the same zone tells the truth.
	udp := func(_, m *dns.Msg, network string) {
		if network == "udp" {
			spoil(m, dns.TypeA)
		}
	}
	b.sSec.change(udp)
	b.sSec2.change(udp)
	order()
	b.secure("www.sec.test", dns.TypeA)
	// A server that fails gives way to the next.
	b.sSec.change(func(_, m *dns.Msg, _ string) { m.Rcode, m.Answer, m.Ns = dns.RcodeServerFailure, nil, nil })
	b.sSec2.change(nil)
	order()
	b.secure("www.sec.test", dns.TypeA)
	// No other server answers: the first is asked again, over TCP.
	b.sSec.change(udp)
	b.sSec2.change(func(_, m *dns.Msg, _ string) { m.Rcode, m.Answer, m.Ns = dns.RcodeServerFailure, nil, nil })
	order()
	b.secure("www.sec.test", dns.TypeA)
	// Nor does one that does not know the zone count as an answer.
	b.sSec2.change(func(_, m *dns.Msg, _ string) { m.Authoritative, m.Answer, m.Ns = false, nil, nil })
	order()
	b.secure("www.sec.test", dns.TypeA)
	b.sSec.change(bad)
	order()
	b.bogus("www.sec.test", dns.TypeA, bogusSignature)
	b.sSec2.change(func(_, m *dns.Msg, _ string) { m.Rcode, m.Answer, m.Ns = dns.RcodeServerFailure, nil, nil })
	// The second question fails everywhere: nothing is proven either way.
	b.sSec.change(func(_, m *dns.Msg, network string) {
		spoil(m, dns.TypeA)
		if network == "tcp" && len(m.Question) > 0 && m.Question[0].Qtype == dns.TypeA {
			m.Rcode, m.Answer, m.Ns = dns.RcodeServerFailure, nil, nil
		}
	})
	order()
	b.unchecked("www.sec.test", dns.TypeA, whyNoAnswer)
	// A third server is asked before the first.
	b.sSec.change(bad)
	third := &sserver{t: t, ip: b.l.reserve(), zones: []*szone{b.sec}}
	third.addr = b.l.serveAt(third.ip, third)
	b.test.add(t, "sec.test. 300 IN NS ns9.sec.test.", "ns9.sec.test. 300 IN A "+third.ip)
	order()
	b.r.aud.rec.rtt.m[netip.MustParseAddrPort(third.addr).String()] = &rttState{srtt: 300 * time.Millisecond}
	b.secure("www.sec.test", dns.TypeA)
}

// Below an unsigned delegation it gets no worse: a server that is silent there leaves the name unsigned.
func TestAuditUnsignedAndSilent(t *testing.T) {
	b := newSignedLab(t)
	fail := func(_, m *dns.Msg, _ string) { m.Rcode, m.Answer, m.Ns = dns.RcodeServerFailure, nil, nil }
	b.sPlain.change(fail)
	b.insecure("www.plain.test", dns.TypeA)
	b.insecure("alias.sec.test", dns.TypeA)
	b.sPlain.change(nil)
	b.plain.add(t, "loop.plain.test. 300 IN CNAME pool.plain.test.", "pool.plain.test. 300 IN CNAME loop.plain.test.")
	b.insecure("loop.plain.test", dns.TypeA)
	b.sSec.change(fail)
	b.sSec2.change(fail)
	b.fresh()
	b.insecure("back.plain.test", dns.TypeA) // into a signed zone that is silent
	b.unchecked("www.sec.test", dns.TypeA, whyNoAnswer)
}

// Names with broken signatures in a zone with good keys do not make every audit read the root again.
func TestAuditBogusNamesKeepTheChain(t *testing.T) {
	b := newSignedLab(t)
	forge := func(_, m *dns.Msg, _ string) { spoil(m, dns.TypeA) }
	b.sSec.change(forge)
	b.sSec2.change(forge)
	for i := range 10 {
		b.bogus(fmt.Sprintf("n%d.wild.sec.test", i), dns.TypeA, bogusSignature)
	}
	if log := b.asked(); times(log, ". DNSKEY") != 1 || times(log, "test. DNSKEY") != 1 || times(log, "sec.test. DNSKEY") != 1 {
		t.Errorf("%v", log)
	}
}

// What people's lookups have learnt about servers saves the audit from asking for them.
func TestAuditBorrowsDelegations(t *testing.T) {
	b := newSignedLab(t)
	for _, name := range []string{"www.sec.test.", "www.plain.test."} {
		q := new(dns.Msg)
		q.SetQuestion(name, dns.TypeA)
		if _, err := b.r.recurse(context.Background(), q); err != nil {
			t.Fatal(err)
		}
	}
	b.asked()
	b.secure("www.sec.test", dns.TypeA)
	b.insecure("www.plain.test", dns.TypeA)
	if log := b.asked(); strings.Contains(strings.Join(log, "|"), " NS ") || times(log, "plain.test. A") != 0 {
		t.Errorf("%v", log)
	}
}

// A CNAME on the way down is no cut, but only its signature says that it is there.
func TestAuditForgedCNAMEOnTheWay(t *testing.T) {
	b := newSignedLab(t)
	b.secure("x.alias.sec.test", dns.TypeA)
	forge := func(_, m *dns.Msg, _ string) { spoil(m, dns.TypeCNAME) }
	b.sSec.change(forge)
	b.sSec2.change(forge)
	b.fresh()
	b.bogus("x.alias.sec.test", dns.TypeA, bogusSignature)
}

// A verdict lives no longer than any part of its chain.
func TestAuditTTL(t *testing.T) {
	b := newSignedLab(t)
	b.sec.add(t, "long.sec.test. 3600 IN A 192.0.2.1")
	b.n3.add(t, "long.n3.test. 3600 IN A 192.0.2.1")
	if got := b.want("long.sec.test", dns.TypeA, secSecure, bogusNone, 0); got.ttl != 300 {
		t.Errorf("above the TTL of the DS set: %d", got.ttl)
	}
	b.now = secNow.Add(200 * time.Second) // 100 are left of "test."
	if got := b.want("long.n3.test", dns.TypeA, secSecure, bogusNone, 0); got.ttl != 100 {
		t.Errorf("with a zone above from memory: %d", got.ttl)
	}
	// An algorithm we do not check, in a DS set whose signature ends soon.
	b.now = secNow
	ds := b.sec.key.ds(dns.SHA256)
	ds.Algorithm = dns.ED448
	b.test.setDS("sec.test.", ds)
	b.sTest.change(func(q, m *dns.Msg, _ string) {
		if len(m.Answer) > 0 && strings.EqualFold(q.Question[0].Name, "sec.test.") && q.Question[0].Qtype == dns.TypeDS {
			set := b.test.records("sec.test.", dns.TypeDS)
			m.Answer = append(set, b.test.key.sign(t, set, func(s *dns.RRSIG) { s.Expiration = uint32(secNow.Unix()) + 100 }))
		}
	})
	b.fresh()
	if got := b.want("long.sec.test", dns.TypeA, secInsecure, bogusNone, 0); got.ttl != 100 {
		t.Errorf("insecure: %d", got.ttl)
	}
}

// After a key rollover the keys at hand fail: they are read again, once.
func TestAuditKeyRollover(t *testing.T) {
	b := newSignedLab(t)
	b.secure("www.sec.test", dns.TypeA)
	b.sec.setKey(newSecKey(t, "sec.test.", dns.ED25519, dns.ZONE|dns.SEP, 2))
	b.test.setDS("sec.test.", b.sec.key.ds(dns.SHA256))
	b.asked()
	b.now = b.now.Add(time.Minute) // keys younger than that are not read again
	b.secure("www.sec.test", dns.TypeA)
	log := b.asked()
	if times(log, "sec.test. DS") != 1 || times(log, "sec.test. DNSKEY") != 1 {
		t.Errorf("%v", log)
	}
	// The zone above has new keys, and a zone not asked about yet is checked with the old ones first.
	b.test.setKey(newSecKey(t, "test.", dns.ED25519, dns.ZONE|dns.SEP, 2))
	b.root.setDS("test.", b.test.key.ds(dns.SHA256))
	b.now = b.now.Add(time.Minute)
	b.secure("www.n3.test", dns.TypeA)
	b.asked()
	b.now = b.now.Add(time.Minute)
	// A zone that is broken stays bogus after one more reading.
	forge := func(_, m *dns.Msg, _ string) { spoil(m, dns.TypeA) }
	b.sSec.change(forge)
	b.sSec2.change(forge)
	b.bogus("www.sec.test", dns.TypeA, bogusSignature)
	if log := b.asked(); times(log, "sec.test. DNSKEY") != 1 || times(log, ". DNSKEY") != 1 {
		t.Errorf("%v", log)
	}
}

// snapshot is everything recursion keeps about servers, and the counters.
func snapshot(r *Resolver) string {
	rc := r.rec
	rc.mu.Lock()
	defer rc.mu.Unlock()
	out := fmt.Sprintln("down", rc.down, "bad", rc.badZone.m, "case", rc.noCase.m, "trips", rc.breaker.count())
	for _, k := range slices.Sorted(maps.Keys(rc.rtt.m)) {
		out += fmt.Sprintln("rtt", k, rc.rtt.m[k].srtt)
	}
	for _, k := range slices.Sorted(maps.Keys(rc.delegations)) {
		out += fmt.Sprintln("delegation", *rc.delegations[k])
	}
	size := 0
	for i := range r.shards {
		size += r.shards[i].size
	}
	return out + fmt.Sprintln("cache", size, "stats", r.Stats())
}

// What people ask and get is the same, byte for byte, with audits and without; and audits note nothing about servers
// where people's lookups would see it, even when TCP to a server is closed.
func TestAuditLeavesPeopleAlone(t *testing.T) {
	b := newSignedLab(t)
	names := []string{"www.sec.test", "nope.n3.test", "back.plain.test", "tosec.sec.test", "www.co.uk", "www.plain.co.uk"}
	var queries [][]byte
	for _, name := range names {
		queries = append(queries, query(name, dns.TypeA))
	}
	people := func(r *Resolver) (answers, asked []string) {
		b.asked()
		for _, q := range queries {
			answers = append(answers, fmt.Sprintf("%x", r.Exchange(context.Background(), q, "client")))
		}
		asked = b.asked()
		slices.Sort(asked)
		return answers, asked
	}
	old := exploreOne
	exploreOne = 0 // two servers of sec.test: the same order both times
	t.Cleanup(func() { exploreOne = old })
	rtts := func(r *Resolver) {
		for i, s := range b.servers() {
			r.rec.rtt.m[netip.MustParseAddrPort(s.addr).String()] = &rttState{srtt: time.Duration(i+1) * 100 * time.Millisecond}
		}
	}

	plain := b.resolver(nil)
	rtts(plain)
	answers, asked := people(plain)
	for _, q := range asked {
		if !strings.HasSuffix(q, "false") {
			t.Errorf("a person's query with DO: %s", q)
		}
	}
	audited := b.resolver(nil)
	rtts(audited)
	for _, name := range names {
		audited.audit(context.Background(), name, dns.TypeA)
	}
	answersAfter, askedAfter := people(audited)
	if !slices.Equal(answers, answersAfter) || !slices.Equal(asked, askedAfter) {
		t.Errorf("after audits:\n%v\n%v", asked, askedAfter)
	}
	audited.aud = newAuditor(&audited.opts)
	before := snapshot(audited)
	for _, name := range names {
		audited.audit(context.Background(), name, dns.TypeA)
	}
	if after := snapshot(audited); after != before {
		t.Errorf("state:\n%s\n%s", before, after)
	}
}

// TCP may be closed to the large signed answers: that is "unchecked", and no server is dead for it.
func TestAuditTCPClosed(t *testing.T) {
	b := newSignedLab(t)
	truncate := func(_, m *dns.Msg, network string) {
		if network == "udp" && hasQType(m.Answer, "sec.test.", dns.TypeDNSKEY) {
			m.Truncated, m.Answer = true, nil
		}
	}
	b.sSec.change(truncate)
	b.sSec2.change(truncate)
	b.r = b.resolver(func(o *Options) {
		o.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if network == "tcp" && (addr == b.sSec.addr || addr == b.sSec2.addr) {
				return nil, errors.New("TCP closed")
			}
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}
	})
	if !hasA(resolve(t, b.r, "www.sec.test", dns.TypeA), "www.sec.test", "192.0.2.1") {
		t.Fatal("no address")
	}
	before := snapshot(b.r)
	b.unchecked("www.sec.test", dns.TypeA, whyNoAnswer)
	if after := snapshot(b.r); after != before {
		t.Errorf("state:\n%s\n%s", before, after)
	}
	if len(b.r.aud.keys.items) != 2 { // the root and test.
		t.Errorf("%d entries remembered", len(b.r.aud.keys.items))
	}
}

func TestAuditNotAsked(t *testing.T) {
	b := newSignedLab(t)
	b.unchecked("www.sec.test", dns.TypeRRSIG, whyNotAsked)
	b.unchecked("www.sec.test", dns.TypeANY, whyNotAsked)
	b.unchecked(strings.Repeat("a", 64)+".test", dns.TypeA, whyNotAsked)
	b.now = time.Unix(releasedAt-1, 0)
	b.unchecked("www.sec.test", dns.TypeA, whyClock)
	b.now = secNow
	for _, edit := range []func(*Options){
		func(o *Options) { o.NoRecursion = true },
		func(o *Options) { o.Upstreams = []string{"192.0.2.53"} },
	} {
		got := b.resolver(edit).audit(context.Background(), "www.sec.test", dns.TypeA)
		if got.status != secUnchecked || got.why != whyNotAsked {
			t.Errorf("%+v", got)
		}
	}
	if log := b.asked(); len(log) != 0 {
		t.Errorf("asked: %v", log)
	}
	// Just after the release the clock is believed, and these signatures are not yet valid.
	b.now = time.Unix(releasedAt, 0)
	b.bogus("www.sec.test", dns.TypeA, bogusExpired)
}

func TestAuditReasons(t *testing.T) {
	b := newSignedLab(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := b.r.audit(ctx, "www.sec.test", dns.TypeA); got.status != secUnchecked || got.why != whyTime {
		t.Errorf("cancelled: %+v", got)
	}
	// The keys of the root are not the ones we know.
	anchors := trustAnchors
	trustAnchors = func() []dns.RR {
		ds := newSecKey(t, ".", dns.ED25519, dns.ZONE|dns.SEP, 1).ds(dns.SHA256)
		ds.Hdr.Ttl = 300
		return []dns.RR{ds}
	}
	b.unchecked("www.sec.test", dns.TypeA, whyRootKey)
	b.asked()
	b.unchecked("www.sec.test", dns.TypeA, whyRootKey)
	if log := b.asked(); len(log) != 0 {
		t.Errorf("the root was asked again within a minute: %v", log)
	}
	b.now = b.now.Add(time.Minute)
	b.unchecked("www.sec.test", dns.TypeA, whyRootKey)
	if n := times(b.asked(), ". DNSKEY"); n == 0 {
		t.Error("the root keys were not asked again")
	}
	trustAnchors = anchors
	b.fresh()

	// The DS set names algorithms we do not check: unsigned, and the keys are not asked for.
	ds := b.sec.key.ds(dns.SHA256)
	ds.Algorithm = dns.ED448
	b.test.setDS("sec.test.", ds)
	b.fresh()
	b.insecure("www.sec.test", dns.TypeA)
	if n := times(b.asked(), "sec.test. DNSKEY"); n != 0 {
		t.Errorf("DNSKEY asked %d times", n)
	}

	// A key we do not use: too short an RSA key.
	short := rsaJunk(t, 1234, 1, 64)
	short.Hdr.Name = "sec.test."
	b.test.setDS("sec.test.", short.ToDS(dns.SHA256))
	b.fresh()
	junk := func(q, m *dns.Msg, _ string) {
		if q.Question[0].Qtype == dns.TypeDNSKEY {
			now := uint32(secNow.Unix())
			m.Answer = []dns.RR{short, &dns.RRSIG{Hdr: dns.RR_Header{Name: "sec.test.", Rrtype: dns.TypeRRSIG,
				Class: dns.ClassINET, Ttl: 300}, TypeCovered: dns.TypeDNSKEY, Algorithm: short.Algorithm, Labels: 2,
				OrigTtl: short.Hdr.Ttl, Inception: now - day, Expiration: now + day, KeyTag: short.KeyTag(), SignerName: "sec.test.",
				Signature: base64.StdEncoding.EncodeToString(make([]byte, 64))}}
		}
	}
	b.sSec.change(junk)
	b.sSec2.change(junk)
	b.unchecked("www.sec.test", dns.TypeA, whyKey)

	// Servers that keep silent.
	b.test.setDS("sec.test.", b.sec.key.ds(dns.SHA256))
	silent := func(_, m *dns.Msg, _ string) { m.Response = false } // nothing the resolver takes
	b.sSec.change(silent)
	b.sSec2.change(silent)
	b.fresh()
	b.unchecked("www.sec.test", dns.TypeA, whyNoAnswer)
	b.fresh()
	// Ended while a server is asked. Not by a deadline: that one is the connection's too, and either may be noticed first.
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	asked := 0
	r := b.resolver(func(o *Options) {
		o.Dial = func(context.Context, string, string) (net.Conn, error) {
			asked++
			cancel()
			return nil, errors.New("no connection")
		}
	})
	if got := r.audit(ctx, "www.sec.test", dns.TypeA); got.status != secUnchecked || got.why != whyTime || asked != 1 {
		t.Errorf("cancelled on the way: %+v, %d servers asked", got, asked)
	}
}

// Every label is a DS question: a deep name runs out of the 16 that an audit may ask, within the 32 queries.
func TestAuditQueryLimits(t *testing.T) {
	b := newSignedLab(t)
	labels := "a.b.c.d.e.f.g.h.i.j.k.l.m.n.o"
	b.n3.add(t, labels+".n3.test. 300 IN A 192.0.2.1")
	b.unchecked(labels+".n3.test", dns.TypeA, whyLimit)
	log := b.asked()
	if n := times(log, "") - times(log, "www.") - strings.Count(strings.Join(log, "\n"), " NS "); n > maxChainQueries+2 {
		t.Errorf("%d queries: %v", n, log)
	}
	// What was learnt is kept, so the next audit gets further.
	b.secure(labels+".n3.test", dns.TypeA)

	// Truncated answers cost two packets each: the 32 of a lookup end it.
	b.fresh()
	cut := func(_, m *dns.Msg, network string) {
		if network == "udp" {
			m.Truncated, m.Answer, m.Ns = true, nil, nil
		}
	}
	for _, s := range b.servers() {
		s.change(cut)
	}
	b.unchecked(labels+".n3.test", dns.TypeA, whyLimit)
	if n := len(b.asked()); n > maxUpstreamQueries {
		t.Errorf("%d queries", n)
	}

	// The second question about a bogus answer counts too.
	b.fresh()
	b.sN3.change(func(_, m *dns.Msg, network string) {
		if network == "udp" {
			drop(m, 0, dns.TypeNSEC3)
		}
	})
	for _, s := range b.servers() {
		if s != b.sN3 {
			s.change(nil)
		}
	}
	b.unchecked(labels+".n3.test", dns.TypeA, whyLimit)
	if all := strings.Join(b.asked(), "\n"); strings.Count(all, " DS ")+strings.Count(all, " DNSKEY ") > maxChainQueries {
		t.Errorf("%s", all)
	}
}

// The signature checks of one audit are those of one lookup.
func TestAuditSignatureBudget(t *testing.T) {
	b := newSignedLab(t)
	n := countChecks(t)
	for i := range 8 {
		b.n3.add(t, fmt.Sprintf("s%d.n3.test. 300 IN CNAME s%d.n3.test.", i, i+1))
	}
	b.n3.add(t, "s8.n3.test. 300 IN A 192.0.2.1")
	b.secure("s0.n3.test", dns.TypeA)
	if got := n.Load(); got > maxSigChecks {
		t.Errorf("%d checks", got)
	}
	// Each of the 9 names costs a NSEC3 proof for its DS and a signature: more than one lookup may check.
	b.n3.add(t, "a.s9.n3.test. 300 IN A 192.0.2.1")
	for i := range 8 {
		b.n3.add(t, fmt.Sprintf("x.y.t%d.n3.test. 300 IN CNAME x.y.t%d.n3.test.", i, i+1))
	}
	b.n3.add(t, "x.y.t8.n3.test. 300 IN A 192.0.2.1")
	b.fresh()
	before := n.Load()
	got := b.audit("x.y.t0.n3.test", dns.TypeA)
	if got.status != secUnchecked || got.why != whyLimit || n.Load()-before > maxSigChecks {
		t.Errorf("%+v after %d checks", got, n.Load()-before)
	}
}

func TestKeyMemory(t *testing.T) {
	b := newSignedLab(t)
	for _, rr := range rootAnchors() {
		if rr.Header().Ttl != 86400 {
			t.Errorf("anchor TTL %d", rr.Header().Ttl)
		}
	}
	b.secure("www.sec.test", dns.TypeA)
	cold := b.asked()
	b.secure("www.sec.test", dns.TypeA)
	if warm := b.asked(); len(warm) != 1 || !strings.HasPrefix(warm[0], "www.sec.test. A") {
		t.Errorf("warm: %v", warm)
	}
	t.Logf("cold: %d queries %v", len(cold), cold)
	for _, name := range []string{".", "test.", "sec.test.", "www.sec.test."} {
		if b.r.aud.keys.items[name] == nil {
			t.Errorf("%s is not remembered", name)
		}
	}
	if e := b.r.aud.keys.items["www.sec.test."].Value.(*keyEntry); e.step.keys != nil || e.step.zone != "" {
		t.Errorf("a name that is no zone keeps keys: %+v", e.step)
	}
	// As long as the DS set lives, the root as long as its anchors.
	b.now = secNow.Add(299 * time.Second)
	b.secure("www.sec.test", dns.TypeA)
	if log := b.asked(); len(log) != 1 {
		t.Errorf("before the TTL: %v", log)
	}
	b.now = secNow.Add(301 * time.Second)
	b.secure("www.sec.test", dns.TypeA)
	if log := b.asked(); times(log, "sec.test. DS") != 1 || times(log, ". DNSKEY") != 0 {
		t.Errorf("after the TTL: %v", log)
	}

	// An unsigned delegation is remembered too, and a name that does not exist is not.
	b.insecure("www.plain.test", dns.TypeA)
	b.asked()
	b.insecure("www.plain.test", dns.TypeA)
	if log := b.asked(); len(log) != 1 {
		t.Errorf("unsigned, warm: %v", log)
	}
	b.secure("x.wild.sec.test", dns.TypeA)
	b.secure("nope.sec.test", dns.TypeA)
	if b.r.aud.keys.items["nope.sec.test."] != nil {
		t.Error("a name that does not exist is remembered")
	}

	// A signature over a DS set that ends soon ends the memory of the zone below (GHSA-479r-5fmc-p9xq).
	b.now = secNow
	b.sTest.change(func(q, m *dns.Msg, _ string) {
		if q.Question[0].Qtype == dns.TypeDS && len(m.Answer) > 0 && strings.EqualFold(q.Question[0].Name, "sec.test.") {
			set := b.test.records("sec.test.", dns.TypeDS)
			m.Answer = append(set, b.test.key.sign(t, set, func(s *dns.RRSIG) { s.Expiration = uint32(secNow.Unix()) + 100 }))
		}
	})
	b.fresh()
	b.secure("www.sec.test", dns.TypeA)
	b.asked()
	b.now = secNow.Add(101 * time.Second)
	b.secure("www.sec.test", dns.TypeA)
	if log := b.asked(); times(log, "sec.test. DS") != 1 || times(log, "sec.test. DNSKEY") != 1 {
		t.Errorf("after the signature over the DS set: %v", log)
	}
	b.sTest.change(nil)

	// And so does one over the keys.
	b.now = secNow
	short := func(q, m *dns.Msg, _ string) {
		if q.Question[0].Qtype == dns.TypeDNSKEY {
			set := b.sec.records("sec.test.", dns.TypeDNSKEY)
			m.Answer = append(set, b.sec.key.sign(t, set, func(s *dns.RRSIG) { s.Expiration = uint32(secNow.Unix()) + 100 }))
		}
	}
	b.sSec.change(short)
	b.sSec2.change(short)
	b.fresh()
	b.secure("www.sec.test", dns.TypeA)
	b.asked()
	b.now = secNow.Add(101 * time.Second)
	b.secure("www.sec.test", dns.TypeA)
	if log := b.asked(); times(log, "sec.test. DNSKEY") != 1 {
		t.Errorf("after the signature: %v", log)
	}
}

// A bogus zone is remembered for a minute (GHSA-29q9-p769-j8gq), a failure to check not at all (GHSA-xv7c-h5g9-x25x).
func TestKeyMemoryOfFailures(t *testing.T) {
	b := newSignedLab(t)
	fail := func(q, m *dns.Msg, _ string) {
		if q.Question[0].Qtype == dns.TypeDNSKEY {
			m.Rcode, m.Answer = dns.RcodeServerFailure, nil
		}
	}
	b.sSec.change(fail)
	b.sSec2.change(fail)
	b.unchecked("www.sec.test", dns.TypeA, whyNoAnswer)
	b.sSec.change(nil)
	b.sSec2.change(nil)
	b.r.aud.rec = newRecursor(&b.r.opts) // the servers are tried again, the memory of keys stays
	b.secure("www.sec.test", dns.TypeA)

	forge := func(q, m *dns.Msg, _ string) {
		if q.Question[0].Qtype == dns.TypeDNSKEY {
			spoil(m, dns.TypeDNSKEY)
		}
	}
	b.sSec.change(forge)
	b.sSec2.change(forge)
	b.fresh()
	b.bogus("www.sec.test", dns.TypeA, bogusSignature)
	if e := b.r.aud.keys.items["sec.test."].Value.(*keyEntry); e.step.keys != nil {
		t.Error("the keys of a bogus zone are kept")
	}
	b.asked()
	b.now = secNow.Add(59 * time.Second)
	b.bogus("www.sec.test", dns.TypeA, bogusSignature)
	if log := b.asked(); len(log) != 0 {
		t.Errorf("within a minute: %v", log)
	}
	b.sSec.change(nil)
	b.sSec2.change(nil)
	b.now = secNow.Add(61 * time.Second)
	b.secure("www.sec.test", dns.TypeA)
}

func TestKeyMemoryLimit(t *testing.T) {
	b := newSignedLab(t)
	old := keyMemoryBytes
	keyMemoryBytes = 1500
	t.Cleanup(func() { keyMemoryBytes = old })
	for _, name := range []string{"www.sec.test", "www.n3.test", "www.co.uk", "www.plain.test", "a.ent.sec.test"} {
		b.audit(name, dns.TypeA)
		k, size := b.r.aud.keys, 0
		for _, e := range k.items {
			size += e.Value.(*keyEntry).size
		}
		if size != k.size || size > keyMemoryBytes || k.lru.Len() != len(k.items) {
			t.Errorf("%s: %d bytes counted as %d, %d entries", name, size, k.size, len(k.items))
		}
	}
	// What is used stays, what was not used longest goes.
	k := newAuditor(&b.r.opts).keys
	keep := func(name string) { k.put(name, step{verdict: verdict{status: secSecure, ttl: 60}}) }
	keyMemoryBytes = 3 * (300 + 2*len("a."))
	keep("a.")
	keep("b.")
	keep("c.")
	k.get(context.Background(), "a.")
	keep("d.")
	if got := slices.Sorted(maps.Keys(k.items)); !slices.Equal(got, []string{"a.", "c.", "d."}) {
		t.Errorf("%v", got)
	}
	// Remembered again, an entry takes the place of the old one; one that does not fit pushes nothing out.
	keep("a.")
	keep("a.")
	k.put("big.", step{verdict: verdict{status: secSecure, ttl: 60}, keys: slices.Repeat(setOf(b.sec.key.rr), 20)})
	if k.size != keyMemoryBytes || len(k.items) != 3 || k.items["big."] != nil {
		t.Errorf("%d bytes, %d entries", k.size, len(k.items))
	}
	// Names that differ in where a label ends are different names (GHSA-rx82-4p2j-j5cv).
	k = newAuditor(&b.r.opts).keys
	keep(`a\.b.`)
	if _, ok, done := k.get(context.Background(), "a.b."); ok {
		t.Error("a label boundary is lost")
	} else {
		done()
	}
}

// Audits that run at once ask for a zone once.
func TestAuditsShareAChain(t *testing.T) {
	b := newSignedLab(t)
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			if got := b.audit(fmt.Sprintf("n%d.wild.sec.test", i), dns.TypeA); got.status != secSecure {
				t.Errorf("%+v", got)
			}
		})
	}
	wg.Wait()
	log := b.asked()
	for _, q := range strings.Split(". DNSKEY|test. DS|test. DNSKEY|sec.test. DS|sec.test. DNSKEY|wild.sec.test. DS", "|") {
		if n := times(log, q); n != 1 {
			t.Errorf("%s asked %d times", q, n)
		}
	}
	// A waiter whose time is up does not wait on.
	k := newAuditor(&b.r.opts).keys
	_, _, done := k.get(context.Background(), "x.")
	defer done()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if _, ok, turn := k.get(ctx, "x."); ok || turn != nil {
		t.Error("the waiter was given a turn")
	}
}
