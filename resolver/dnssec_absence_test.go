package resolver

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// The records of RFC 4035 appendix A and RFC 5155 appendix A are the RFC's; their RSA/SHA-1 signatures are replaced by
// ones we check, so the logic is tested against the RFC's data.
const rfc4035SOA = "example. 3600 IN SOA ns1.example. bugs.x.w.example. 1081539377 3600 300 3600000 3600"

var rfc4035NSEC = []string{rfc4035SOA,
	"example. 3600 IN NSEC a.example. NS SOA MX RRSIG NSEC DNSKEY",
	"a.example. 3600 IN NSEC ai.example. NS DS RRSIG NSEC",
	"ai.example. 3600 IN NSEC b.example. A HINFO AAAA RRSIG NSEC",
	"b.example. 3600 IN NSEC ns1.example. NS RRSIG NSEC",
	"ns1.example. 3600 IN NSEC ns2.example. A RRSIG NSEC",
	"ns2.example. 3600 IN NSEC *.w.example. A RRSIG NSEC",
	"*.w.example. 3600 IN NSEC x.w.example. MX RRSIG NSEC",
	"x.w.example. 3600 IN NSEC x.y.w.example. MX RRSIG NSEC",
	"x.y.w.example. 3600 IN NSEC xx.example. MX RRSIG NSEC",
	"xx.example. 3600 IN NSEC example. A HINFO AAAA RRSIG NSEC",
}

// rfc5155 gives the NSEC3 zone with the given flags; the RFC publishes it with 1, Opt-Out.
func rfc5155(flags int) []string {
	out := []string{"example. 3600 IN SOA ns1.example. bugs.x.w.example. 1 3600 300 3600000 3600"}
	for _, r := range []string{
		"0p9mhaveqvm6t7vbl5lop2u3t2rp3tom 2t7b4g4vsa5smi47k61mv5bv1a22bojr NS SOA MX RRSIG DNSKEY NSEC3PARAM",
		"2t7b4g4vsa5smi47k61mv5bv1a22bojr 2vptu5timamqttgl4luu9kg21e0aor3s A RRSIG",
		"2vptu5timamqttgl4luu9kg21e0aor3s 35mthgpgcu1qg68fab165klnsnk3dpvl MX RRSIG",
		"35mthgpgcu1qg68fab165klnsnk3dpvl b4um86eghhds6nea196smvmlo4ors995 NS DS RRSIG",
		"b4um86eghhds6nea196smvmlo4ors995 gjeqe526plbf1g8mklp59enfd789njgi MX RRSIG",
		"gjeqe526plbf1g8mklp59enfd789njgi ji6neoaepv8b5o6k4ev33abha8ht9fgc A HINFO AAAA RRSIG",
		"ji6neoaepv8b5o6k4ev33abha8ht9fgc k8udemvp1j2f7eg6jebps17vp3n8i58h",
		"k8udemvp1j2f7eg6jebps17vp3n8i58h kohar7mbb8dc2ce8a9qvl8hon4k53uhi",
		"kohar7mbb8dc2ce8a9qvl8hon4k53uhi q04jkcevqvmu85r014c7dkba38o0ji5r A RRSIG",
		"q04jkcevqvmu85r014c7dkba38o0ji5r r53bq7cc2uvmubfu5ocmm6pers9tk9en A RRSIG",
		"r53bq7cc2uvmubfu5ocmm6pers9tk9en t644ebqk9bibcna874givr6joj62mlhv MX RRSIG",
		"t644ebqk9bibcna874givr6joj62mlhv 0p9mhaveqvm6t7vbl5lop2u3t2rp3tom A HINFO AAAA RRSIG",
	} {
		f := strings.Fields(r)
		out = append(out, fmt.Sprintf("%s.example. 3600 IN NSEC3 1 %d 12 aabbccdd %s", f[0], flags, strings.Join(f[1:], " ")))
	}
	return out
}

// absZone is a zone's key and its records of absence, each signed.
type absZone struct {
	t       testing.TB
	name    string
	key     secKey
	keys    []dns.RR
	records []dns.RR
	sigs    []*dns.RRSIG
}

func newAbsZone(t testing.TB, name string, records ...string) *absZone {
	t.Helper()
	z := &absZone{t: t, name: name, key: newSecKey(t, name, dns.ED25519, dns.ZONE)}
	z.keys = setOf(z.key.rr)
	for _, rr := range rrs(t, records...) {
		z.add(rr)
	}
	return z
}

func (z *absZone) add(rr dns.RR) {
	z.records = append(z.records, rr)
	z.sigs = append(z.sigs, z.key.sign(z.t, []dns.RR{rr}))
}

// auth is an authority section: the records with these owners, or owners beginning so, and their signatures. "SOA" is
// the SOA.
func (z *absZone) auth(owners ...string) []dns.RR {
	z.t.Helper()
	var out []dns.RR
	for _, owner := range owners {
		found := -1
		for i, rr := range z.records {
			h := rr.Header()
			switch {
			case (owner == "SOA") != (h.Rrtype == dns.TypeSOA):
			case owner == "SOA", h.Name == owner:
				found = i
			case found < 0 && !strings.HasSuffix(owner, ".") && strings.HasPrefix(h.Name, owner):
				found = i
			}
		}
		if found < 0 {
			z.t.Fatalf("no record of %s", owner)
		}
		out = append(out, z.records[found], z.sigs[found])
	}
	return out
}

func (z *absZone) noName(name string, auth []dns.RR) verdict {
	return check().noName(z.name, z.keys, auth, name)
}

func (z *absZone) noData(name string, qtype uint16, auth []dns.RR) verdict {
	return check().noData(z.name, z.keys, auth, name, qtype)
}

func (z *absZone) delegation(child string, auth []dns.RR) verdict {
	return check().delegation(z.name, z.keys, auth, child)
}

// expansion makes records of the wildcard, verifies them under name and asks for the proof.
func (z *absZone) expansion(wildcard, name string, auth []dns.RR) verdict {
	z.t.Helper()
	star := rrs(z.t, wildcard+" 3600 IN MX 1 ai.example.")
	set, sigs := secRename(name, star, z.key.sign(z.t, star))
	v := check()
	from := v.rrset(z.name, z.keys, set, sigs)
	if from.wildcard != wildcard {
		z.t.Fatalf("%s from %s: %+v", name, wildcard, from)
	}
	return v.expansion(z.name, z.keys, auth, name, from)
}

func wantProof(t *testing.T, name string, got verdict, status secStatus) {
	t.Helper()
	reason := bogusNone
	if status == secBogus {
		reason = bogusNoProof
	}
	want(t, name, got, status, reason)
}

// RFC 4035 appendix B, the negative and wildcard responses.
func TestNSECExamples(t *testing.T) {
	z := newAbsZone(t, "example.", rfc4035NSEC...)
	b2 := z.noName("ml.example.", z.auth("SOA", "b.example.", "example."))
	wantProof(t, "B.2 name error", b2, secSecure)
	if b2.ttl != 3600 {
		t.Errorf("ttl %d", b2.ttl)
	}
	wantProof(t, "B.3 no data", z.noData("ns1.example.", dns.TypeMX, z.auth("SOA", "ns1.example.")), secSecure)
	wantProof(t, "B.3 a type that is there", z.noData("ns1.example.", dns.TypeA, z.auth("SOA", "ns1.example.")), secBogus)
	wantProof(t, "B.4 signed delegation", z.delegation("a.example.", z.auth("a.example.")), secBogus)
	wantProof(t, "B.5 unsigned delegation", z.delegation("b.example.", z.auth("b.example.")), secInsecure)
	wantProof(t, "B.6 wildcard", z.expansion("*.w.example.", "a.z.w.example.", z.auth("x.y.w.example.")), secSecure)
	b7 := z.auth("SOA", "x.y.w.example.", "*.w.example.")
	wantProof(t, "B.7 wildcard no data", z.noData("a.z.w.example.", dns.TypeAAAA, b7), secSecure)
	wantProof(t, "B.7 a type of the wildcard", z.noData("a.z.w.example.", dns.TypeMX, b7), secBogus)
	wantProof(t, "B.8 the child's record is not no DS", z.noData("example.", dns.TypeDS, z.auth("SOA", "example.")), secBogus)
	// Empty non-terminals exist (GHSA-86vr-jm6c-7cpg): no data for them, and no name error.
	for name, owner := range map[string]string{"w.example.": "ns2.example.", "y.w.example.": "x.w.example."} {
		auth := z.auth("SOA", owner, "example.")
		wantProof(t, name+" no data", z.noData(name, dns.TypeA, auth), secSecure)
		wantProof(t, name+" no DS", z.noData(name, dns.TypeDS, auth), secSecure)
		wantProof(t, name+" ANY", z.noData(name, dns.TypeANY, auth), secSecure)
		wantProof(t, name+" no cut", z.delegation(name, auth), secSecure)
		wantProof(t, name+" name error", z.noName(name, auth), secBogus)
	}
	wantProof(t, "ANY of a name with records", z.noData("ns1.example.", dns.TypeANY, z.auth("ns1.example.")), secBogus)
}

// RFC 5155 appendix B. As published every record has Opt-Out, which leaves no proof of a closest encloser secure.
func TestNSEC3Examples(t *testing.T) {
	for flags, c := range []struct{ b1, b3, b4, b5 secStatus }{
		{secSecure, secBogus, secSecure, secSecure},
		{secInsecure, secInsecure, secInsecure, secInsecure},
	} {
		t.Run(fmt.Sprint("flags ", flags), func(t *testing.T) {
			z := newAbsZone(t, "example.", rfc5155(flags)...)
			v := check()
			b1 := v.noName("example.", z.keys, z.auth("SOA", "0p9m", "b4um", "35mt"), "a.c.x.w.example.")
			wantProof(t, "B.1 name error", b1, c.b1)
			if v.hashed != 4 { // the name, c.x.w, x.w and *.x.w: nothing above the zone
				t.Errorf("%d hashes", v.hashed)
			}
			wantProof(t, "B.2 no data", z.noData("ns1.example.", dns.TypeMX, z.auth("SOA", "2t7b")), secSecure)
			wantProof(t, "B.2 a type that is there", z.noData("ns1.example.", dns.TypeA, z.auth("2t7b")), secBogus)
			wantProof(t, "B.2.1 empty non-terminal", z.noData("y.w.example.", dns.TypeA, z.auth("SOA", "ji6n")), secSecure)
			wantProof(t, "B.3 opt-out referral", z.delegation("c.example.", z.auth("35mt", "0p9m")), c.b3)
			wantProof(t, "B.3 as a DS answer", z.noData("c.example.", dns.TypeDS, z.auth("35mt", "0p9m")), c.b3)
			wantProof(t, "B.4 wildcard", z.expansion("*.w.example.", "a.z.w.example.", z.auth("q04j")), c.b4)
			b5 := z.auth("SOA", "k8ud", "q04j", "r53b")
			wantProof(t, "B.5 wildcard no data", z.noData("a.z.w.example.", dns.TypeAAAA, b5), c.b5)
			wantProof(t, "B.5 a type of the wildcard", z.noData("a.z.w.example.", dns.TypeMX, b5), secBogus)
			wantProof(t, "B.6 the child's record", z.noData("example.", dns.TypeDS, z.auth("SOA", "0p9m")), secBogus)
			wantProof(t, "signed delegation", z.delegation("a.example.", z.auth("35mt")), secBogus)
			// GHSA-3jvh-8vj5-65rq: no data at the apex needs the record of the apex.
			wantProof(t, "apex without its record", z.noData("example.", dns.TypeTXT, z.auth("SOA", "35mt", "b4um")), secBogus)
		})
	}
}

// RFC 4034 section 6.1, in the order given there.
func TestCanonicalOrder(t *testing.T) {
	names := []string{"example.", "a.example.", "yljkjljk.a.example.", "Z.a.example.", "zABC.a.EXAMPLE.", "z.example.",
		`\001.z.example.`, "*.z.example.", `\200.z.example.`}
	for i := range names {
		for j := range names {
			a, _ := plainName(names[i])
			b, _ := plainName(names[j])
			want := 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			if got := compareNames(a, b); got != want {
				t.Errorf("%s against %s: %d", names[i], names[j], got)
			}
		}
	}
	// A dot inside a label is not the end of one, and escapes and case are one name.
	if compareNames(`a\.b.example.`, "b.example.") >= 0 || compareNames(`a\.b.example.`, "a.a.example.") <= 0 {
		t.Error("an escaped dot")
	}
	for in, out := range map[string]string{`\065.Example`: "a.example.", `A\.B.`: `a\.b.`, ".": "."} {
		if got, ok := plainName(in); !ok || got != out {
			t.Errorf("%s: %q", in, got)
		}
	}
	if _, ok := plainName(strings.Repeat("a", 64) + "."); ok {
		t.Error("a label of 64 octets")
	}
}

// GHSA-3r6v-f3jh-vvqm, GHSA-624w-vvww-xvpw, RFC 6840 section 4.1: the parent's record at a delegation says nothing
// about the child, nor a record at a DNAME about the names it redirects.
func TestAncestorDelegationAndDNAME(t *testing.T) {
	z := newAbsZone(t, "example.", append(slices.Clone(rfc4035NSEC),
		"d.example. 3600 IN NSEC e.example. DNAME RRSIG NSEC")...)
	cut := z.auth("SOA", "b.example.", "example.")
	wantProof(t, "name error below a cut", z.noName("x.b.example.", cut), secBogus)
	wantProof(t, "no data below a cut", z.noData("x.b.example.", dns.TypeA, cut), secBogus)
	wantProof(t, "no DS below a cut", z.delegation("x.b.example.", cut), secBogus)
	wantProof(t, "wildcard below a cut", z.expansion("*.example.", "x.b.example.", cut), secBogus)
	wantProof(t, "the types of a child's apex", z.noData("b.example.", dns.TypeA, cut), secBogus)
	wantProof(t, "the DS of the cut", z.noData("b.example.", dns.TypeDS, cut), secSecure)
	dname := z.auth("SOA", "d.example.", "example.")
	wantProof(t, "name error below a DNAME", z.noName("x.d.example.", dname), secBogus)
	wantProof(t, "no data below a DNAME", z.noData("x.d.example.", dns.TypeA, dname), secBogus)
	wantProof(t, "wildcard below a DNAME", z.expansion("*.example.", "x.d.example.", dname), secBogus)
	wantProof(t, "beside the DNAME", z.noData("d.example.", dns.TypeA, dname), secSecure)

	z3 := newAbsZone(t, "example.", rfc5155(0)...)
	below := z3.auth("SOA", "35mt", "0p9m", "b4um", "q04j", "r53b", "t644", "kohar")
	wantProof(t, "NSEC3 name error below a cut", z3.noName("x.a.example.", below), secBogus)
	wantProof(t, "NSEC3 no data below a cut", z3.noData("x.a.example.", dns.TypeA, below), secBogus)
	wantProof(t, "NSEC3 no DS below a cut", z3.delegation("x.a.example.", below), secBogus)
	// The same proof at a closest encloser that is no cut, and then with a DNAME there.
	wantProof(t, "NSEC3 name error below x.w", z3.noName("c.x.w.example.", z3.auth("0p9m", "b4um", "35mt")), secSecure)
	rr := dns.Copy(z3.auth("b4um")[0]).(*dns.NSEC3)
	rr.TypeBitMap = []uint16{dns.TypeDNAME, dns.TypeRRSIG}
	z3.add(rr)
	auth := append(z3.auth("0p9m", "35mt"), rr, z3.sigs[len(z3.sigs)-1])
	wantProof(t, "NSEC3 name error below a DNAME", z3.noName("c.x.w.example.", auth), secBogus)
}

// GHSA-qw83-5pm2-ggp5: only the last record of the chain wraps, and it says so itself.
func TestNSECEdgeOfZone(t *testing.T) {
	z := newAbsZone(t, "example.", rfc4035NSEC...)
	wantProof(t, "after the last name", z.noName("zz.example.", z.auth("SOA", "xx.example.", "example.")), secSecure)
	wantProof(t, "not covered by another", z.noName("zz.example.", z.auth("SOA", "ai.example.", "example.")), secBogus)
	wantProof(t, "not before the last name", z.noName("xa.example.", z.auth("SOA", "xx.example.", "example.")), secBogus)
	// A record that goes backwards to a name that is not the apex covers nothing.
	broken := newAbsZone(t, "example.", append(slices.Clone(rfc4035NSEC),
		"zzz.example. 3600 IN NSEC ns1.example. A RRSIG NSEC")...)
	wantProof(t, "backwards", broken.noName("zzzz.example.", broken.auth("zzz.example.", "example.")), secBogus)
	// The only record of an empty zone covers every name below it.
	one := newAbsZone(t, "example.", "example. 300 IN NSEC example. NS SOA RRSIG NSEC DNSKEY")
	wantProof(t, "zone of one name", one.noName("a.b.example.", one.auth("example.")), secSecure)
}

// GHSA-3v94-mw7p-v465: the walk to the closest encloser ends at the zone, whatever is asked.
func TestNameOutsideZone(t *testing.T) {
	for _, zone := range []*absZone{newAbsZone(t, "example.", rfc4035NSEC...), newAbsZone(t, "example.", rfc5155(0)...)} {
		all := zone.records
		auth := zone.auth(all[1].Header().Name, all[2].Header().Name, "SOA")
		for _, name := range []string{"a.other.", ".", "examples.", "www.example.com."} {
			wantProof(t, name, zone.noName(name, auth), secBogus)
			wantProof(t, name, zone.noData(name, dns.TypeA, auth), secBogus)
			wantProof(t, name, zone.delegation(name, auth), secBogus)
		}
	}
}

// GHSA-57pw-897j-v4j6: a record is read only when its signature holds.
func TestProofRecordsAreVerified(t *testing.T) {
	z := newAbsZone(t, "example.", rfc4035NSEC...)
	good := z.auth("ns1.example.")
	wantProof(t, "good", z.noData("ns1.example.", dns.TypeMX, good), secSecure)
	want(t, "unsigned", z.noData("ns1.example.", dns.TypeMX, good[:1]), secBogus, bogusNoSig)
	changed := dns.Copy(good[0]).(*dns.NSEC)
	changed.TypeBitMap = []uint16{dns.TypeRRSIG, dns.TypeNSEC}
	want(t, "changed", z.noData("ns1.example.", dns.TypeA, []dns.RR{changed, good[1]}), secBogus, bogusSignature)
	want(t, "one bad beside the good", z.noData("ns1.example.", dns.TypeMX, append(z.auth("ns1.example."), z.records[1])),
		secBogus, bogusNoSig)
	old := z.key.sign(t, good[:1], func(s *dns.RRSIG) {
		s.Inception, s.Expiration = uint32(secNow.Unix())-30*day, uint32(secNow.Unix())-10*day
	})
	want(t, "expired", z.noData("ns1.example.", dns.TypeMX, []dns.RR{good[0], old}), secBogus, bogusExpired)
	other := newSecKey(t, "example.", dns.ED25519, dns.ZONE, 1)
	want(t, "another key", z.noData("ns1.example.", dns.TypeMX, []dns.RR{good[0], other.sign(t, good[:1])}), secBogus,
		bogusNoKey)
	// A record of absence expanded from a wildcard proves nothing.
	star := z.auth("*.w.example.")
	set, sigs := secRename("a.w.example.", star[:1], star[1].(*dns.RRSIG))
	want(t, "from a wildcard", z.noData("a.w.example.", dns.TypeA, append(set, sigs[0])), secBogus, bogusNoSig)
	wantProof(t, "no records", z.noData("ns1.example.", dns.TypeMX, z.auth("SOA")), secBogus)
	wantProof(t, "nothing", z.noName("ml.example.", nil), secBogus)
}

// GHSA-8hq4-5836-w6q4: the SOA of a negative answer is verified, and bounds its life.
func TestSOAOfNegativeAnswer(t *testing.T) {
	z := newAbsZone(t, "example.", rfc4035NSEC...)
	soa := z.auth("SOA")
	nsec := z.auth("ns1.example.")
	ask := func(auth ...dns.RR) verdict { return z.noData("ns1.example.", dns.TypeMX, append(auth, nsec...)) }
	want(t, "unsigned", ask(soa[0]), secBogus, bogusNoSig)
	changed := dns.Copy(soa[0]).(*dns.SOA)
	changed.Minttl = 86400
	want(t, "changed", ask(changed, soa[1]), secBogus, bogusSignature)
	other := newAbsZone(t, "other.", "other. 3600 IN SOA ns.other. a.other. 1 2 3 4 5")
	wantProof(t, "of another zone", ask(other.auth("SOA")...), secBogus)
	sub := dns.Copy(soa[0]).(*dns.SOA)
	sub.Hdr.Name = "sub.example."
	wantProof(t, "of a name in the zone", ask(sub, z.key.sign(t, []dns.RR{sub})), secBogus)
	// Without the SOA the proof holds, but it is not kept. With it, or for a referral, it is.
	wantProof(t, "no SOA", ask(), secSecure)
	wantProof(t, "no SOA, no name", z.noName("ml.example.", z.auth("b.example.", "example.")), secSecure)
	for name, got := range map[string]verdict{"no data": ask(), "no name": z.noName("ml.example.", z.auth("b.example.", "example."))} {
		if got.ttl != 0 {
			t.Errorf("%s without SOA: ttl %d", name, got.ttl)
		}
	}
	if with, cut := ask(soa...), z.delegation("b.example.", z.auth("b.example.")); with.ttl != 3600 || cut.ttl != 3600 {
		t.Errorf("ttl %d with the SOA, %d of a referral", with.ttl, cut.ttl)
	}

	short := dns.Copy(soa[0]).(*dns.SOA)
	short.Minttl = 30
	if got := ask(short, z.key.sign(t, []dns.RR{short})); got.ttl != 30 {
		t.Errorf("SOA minimum: ttl %d", got.ttl)
	}
	brief := dns.Copy(nsec[0])
	brief.Header().Ttl = 40
	if got := z.noData("ns1.example.", dns.TypeMX, append(z.auth("SOA"), brief, z.key.sign(t, []dns.RR{brief}))); got.ttl != 40 {
		t.Errorf("record TTL: ttl %d", got.ttl)
	}
	// A referral has no SOA to check.
	wantProof(t, "referral", z.delegation("b.example.", append(z.auth("b.example."), soa[0])), secInsecure)
}

// GHSA-vrv5-968r-5ggm: a wildcard answer needs the proof that no closer name exists.
func TestWildcardExpansionNeedsProof(t *testing.T) {
	z := newAbsZone(t, "example.", rfc4035NSEC...)
	wantProof(t, "no authority", z.expansion("*.w.example.", "a.z.w.example.", nil), secBogus)
	wantProof(t, "another span", z.expansion("*.w.example.", "a.z.w.example.", z.auth("ai.example.")), secBogus)
	// x.w exists, so *.w does not reach below it.
	wantProof(t, "a closer name exists", z.expansion("*.w.example.", "a.x.w.example.", z.auth("x.w.example.")), secBogus)
	wantProof(t, "the name exists", z.expansion("*.w.example.", "x.w.example.", z.auth("x.w.example.")), secBogus)
	// y.w is an empty non-terminal: it exists, and *.w does not answer for it or below it.
	wantProof(t, "an empty non-terminal", z.expansion("*.w.example.", "y.w.example.", z.auth("x.w.example.")), secBogus)
	// The wildcard of the verdict must enclose the name.
	from := verdict{wildcard: "*.ns1.example.", ttl: 60}
	wantProof(t, "wildcard elsewhere",
		check().expansion("example.", z.keys, z.auth("x.y.w.example."), "a.z.w.example.", from), secBogus)
	// With NSEC3 the covered name is made of as many labels as the wildcard says: it must be a suffix of its own.
	z3 := newAbsZone(t, "example.", rfc5155(0)...)
	from.wildcard = "*.c.example."
	wantProof(t, "NSEC3 wildcard elsewhere",
		check().expansion("example.", z3.keys, z3.auth("q04j"), "a.z.w.example.", from), secBogus)
	got := check().expansion("example.", z.keys, z.auth("x.y.w.example."), "a.z.w.example.",
		verdict{wildcard: "*.w.example.", ttl: 60})
	wantProof(t, "shorter life", got, secSecure)
	if got.ttl != 60 || got.wildcard != "" {
		t.Errorf("%+v", got)
	}
	for _, v := range []verdict{{status: secSecure, ttl: 5}, {}, bogus(bogusExpired)} {
		if got := check().expansion("example.", z.keys, nil, "a.example.", v); got != v {
			t.Errorf("%+v became %+v", v, got)
		}
	}
}

// RFC 6840 sections 4.3 and 4.4 (GHSA-7php-9j59-g3ch).
func TestTypeBits(t *testing.T) {
	z := newAbsZone(t, "example.", append(slices.Clone(rfc4035NSEC),
		"c.example. 3600 IN NSEC d.example. CNAME RRSIG NSEC")...)
	for _, qtype := range []uint16{dns.TypeA, dns.TypeDS, dns.TypeCNAME, dns.TypeANY} {
		wantProof(t, "CNAME bit "+dns.TypeToString[qtype], z.noData("c.example.", qtype, z.auth("c.example.")), secBogus)
	}
	wantProof(t, "not a delegation", z.delegation("ns1.example.", z.auth("ns1.example.")), secSecure)
	wantProof(t, "a CNAME is no cut", z.delegation("c.example.", z.auth("c.example.")), secSecure)
	wantProof(t, "the zone itself", z.delegation("example.", z.auth("example.")), secBogus)
	wantProof(t, "a name that does not exist", z.delegation("ml.example.", z.auth("b.example.", "example.")), secBogus)
}

// Below a wildcard there is no delegation, and the server says so with the wildcard's own record.
func TestNoDelegationBelowAWildcard(t *testing.T) {
	nsec, nsec3 := newAbsZone(t, "example.", rfc4035NSEC...), newAbsZone(t, "example.", rfc5155(0)...)
	wantProof(t, "NSEC", nsec.delegation("z.w.example.", nsec.auth("x.y.w.example.", "*.w.example.")), secSecure)
	wantProof(t, "NSEC without the wildcard", nsec.delegation("z.w.example.", nsec.auth("x.y.w.example.")), secBogus)
	wantProof(t, "NSEC3", nsec3.delegation("z.w.example.", nsec3.auth("k8ud", "q04j", "r53b")), secSecure)
	wantProof(t, "NSEC3 without the wildcard", nsec3.delegation("z.w.example.", nsec3.auth("k8ud", "q04j")), secBogus)
}

// Servers that sign as they answer make records for the name asked: "there is a name, with nothing at it" (RFC 9824),
// or the narrowest span around it (RFC 4470).
func TestRecordsMadeForTheQuestion(t *testing.T) {
	compact := newAbsZone(t, "example.",
		"example. 300 IN SOA ns1.example. a.example. 1 2 3 4 300",
		`nx.example. 300 IN NSEC \000.nx.example. RRSIG NSEC TYPE128`,
		`www.example. 300 IN NSEC \000.www.example. A RRSIG NSEC`)
	for _, qtype := range []uint16{dns.TypeA, dns.TypeDS, dns.TypeANY} {
		wantProof(t, "no name "+dns.TypeToString[qtype], compact.noData("nx.example.", qtype, compact.auth("SOA", "nx.example.")), secSecure)
	}
	wantProof(t, "no cut", compact.delegation("nx.example.", compact.auth("SOA", "nx.example.")), secSecure)
	wantProof(t, "no AAAA", compact.noData("www.example.", dns.TypeAAAA, compact.auth("www.example.")), secSecure)
	wantProof(t, "ANY of a name with A", compact.noData("www.example.", dns.TypeANY, compact.auth("www.example.")), secBogus)

	narrow := newAbsZone(t, "example.",
		`nw~.example. 300 IN NSEC nx\000.example. RRSIG NSEC`,
		`\).example. 300 IN NSEC +.example. RRSIG NSEC`)
	auth := []dns.RR{narrow.records[0], narrow.sigs[0], narrow.records[1], narrow.sigs[1]}
	wantProof(t, "a span around the name", narrow.noName("nx.example.", auth), secSecure)
	wantProof(t, "a name one label deeper", narrow.noName("a.nx.example.", auth), secSecure)
	wantProof(t, "a name outside the span", narrow.noName("ny.example.", auth), secBogus)
}

// From a packet, miekg/dns gives the next hash in capitals.
func TestNSEC3FromAPacket(t *testing.T) {
	z := newAbsZone(t, "example.", rfc5155(0)...)
	m := &dns.Msg{Compress: true, Ns: z.auth("SOA", "0p9m", "b4um", "35mt")}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	var got dns.Msg
	if err := got.Unpack(b); err != nil {
		t.Fatal(err)
	}
	wantProof(t, "name error", z.noName("a.c.x.w.example.", got.Ns), secSecure)
	covered := map[secStatus]int{}
	for i := range 100 { // hashes of every kind, inside the three spans and outside
		name, from := fmt.Sprintf("n%d.example.", i), verdict{wildcard: "*.example.", ttl: 60}
		plain := check().expansion("example.", z.keys, m.Ns, name, from).status
		covered[plain]++
		if packed := check().expansion("example.", z.keys, got.Ns, name, from).status; packed != plain {
			t.Errorf("%s: %d from a packet, %d before", name, packed, plain)
		}
	}
	if covered[secSecure] < 10 || covered[secBogus] < 10 {
		t.Error(covered)
	}
}

// The name asked may come in any case and with any escapes.
func TestProofNameSpelling(t *testing.T) {
	for _, z := range []*absZone{newAbsZone(t, "example.", rfc4035NSEC...), newAbsZone(t, "example.", rfc5155(0)...)} {
		auth := z.auth("SOA", map[bool]string{true: "ns1.example.", false: "2t7b"}[z.records[1].Header().Rrtype == dns.TypeNSEC])
		for _, name := range []string{"NS1.ExAmPlE.", `\110s1.example.`, "ns1.example"} {
			wantProof(t, name, check().noData("EXAMPLE.", z.keys, auth, name, dns.TypeMX), secSecure)
		}
	}
}

func TestNSEC3Parameters(t *testing.T) {
	apex := func(edit func(*dns.NSEC3)) (*absZone, []dns.RR) {
		z := newAbsZone(t, "example.", rfc5155(0)...)
		rr := dns.Copy(z.auth("2t7b")[0]).(*dns.NSEC3)
		edit(rr)
		z.add(rr)
		return z, []dns.RR{rr, z.sigs[len(z.sigs)-1]}
	}
	ask := func(edit func(*dns.NSEC3)) verdict {
		z, auth := apex(edit)
		return z.noData("ns1.example.", dns.TypeMX, auth)
	}
	// Unknown hash algorithms and flags: the record is as good as absent (RFC 5155 sections 8.1, 8.2).
	wantProof(t, "hash 0", ask(func(r *dns.NSEC3) { r.Hash = 0 }), secBogus)
	wantProof(t, "hash 2", ask(func(r *dns.NSEC3) { r.Hash = 2 }), secBogus)
	wantProof(t, "flags 2", ask(func(r *dns.NSEC3) { r.Flags = 2 }), secBogus)
	wantProof(t, "no next hash", ask(func(r *dns.NSEC3) { r.NextDomain, r.HashLength = "", 0 }), secBogus)
	want(t, "salt of 65 octets", ask(func(r *dns.NSEC3) { r.Salt, r.SaltLength = strings.Repeat("ab", 65), 65 }),
		secUnchecked, bogusNone)
	wantProof(t, "salt of 64 octets", ask(func(r *dns.NSEC3) { r.Salt, r.SaltLength = strings.Repeat("ab", 64), 64 }),
		secBogus) // worked out, and the hash is another
	wantProof(t, "50 iterations", ask(func(r *dns.NSEC3) { r.Iterations = 50 }), secBogus)

	// Above 50 iterations the answer is insecure, once the signature says they are the zone's (RFC 9276 section 3.2).
	z, auth := apex(func(r *dns.NSEC3) { r.Iterations = 51 })
	v := check()
	got := v.noName("example.", z.keys, auth, "nothing.example.")
	wantProof(t, "51 iterations", got, secInsecure)
	if v.hashed != 0 || v.left != maxSigChecks-1 || got.ttl != 0 { // no SOA
		t.Errorf("%d hashes, %d checks left, ttl %d", v.hashed, v.left, got.ttl)
	}
	cut := z.delegation("c.example.", auth)
	wantProof(t, "51 iterations, referral", cut, secInsecure)
	if cut.ttl != 3600 {
		t.Errorf("51 iterations, referral: ttl %d", cut.ttl)
	}
	forged := dns.Copy(z.auth("2t7b")[0]).(*dns.NSEC3)
	forged.Iterations = 51
	want(t, "51 iterations not signed", z.noData("ns1.example.", dns.TypeA, []dns.RR{forged, z.auth("2t7b")[1]}), secBogus,
		bogusSignature)

	// All records of a response have the same parameters.
	z = newAbsZone(t, "example.", rfc5155(0)...)
	for name, edit := range map[string]func(*dns.NSEC3){
		"iterations": func(r *dns.NSEC3) { r.Iterations = 1 },
		"salt":       func(r *dns.NSEC3) { r.Salt = "aabbccde" },
	} {
		rr := dns.Copy(z.auth("0p9m")[0]).(*dns.NSEC3)
		edit(rr)
		odd := []dns.RR{rr, z.key.sign(t, []dns.RR{rr})}
		// Before and after the good record: whichever parameters were taken, the response is refused.
		for _, auth := range [][]dns.RR{append(z.auth("2t7b"), odd...), append(odd, z.auth("2t7b")...)} {
			wantProof(t, "mixed "+name, z.noData("ns1.example.", dns.TypeMX, auth), secBogus)
		}
	}
	upper := dns.Copy(z.auth("0p9m")[0]).(*dns.NSEC3)
	upper.Salt = "AABBCCDD"
	auth = append(z.auth("2t7b"), upper, z.key.sign(t, []dns.RR{upper}))
	wantProof(t, "salt in capitals", z.noData("ns1.example.", dns.TypeMX, auth), secSecure)
}

// Records of another zone, of the other kind, or at an owner that is no hash of this zone.
func TestProofFromElsewhere(t *testing.T) {
	z := newAbsZone(t, "example.", rfc5155(0)...)
	mine := z.auth("2t7b")
	sub := newAbsZone(t, "sub.example.", "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom.sub.example. 3600 IN NSEC3 1 0 12 aabbccdd "+
		"2t7b4g4vsa5smi47k61mv5bv1a22bojr A RRSIG")
	want(t, "a child's NSEC3", z.noData("ns1.example.", dns.TypeMX, append(sub.auth("0p9m"), mine...)), secBogus, bogusNoSig)
	for name, owner := range map[string]string{
		"two labels below":    "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom.sub.example.",
		"no hash":             "short.example.",
		"the zone's own name": "example.",
	} {
		rr := dns.Copy(mine[0])
		rr.Header().Name = owner
		auth := append([]dns.RR{rr, z.key.sign(t, []dns.RR{rr})}, mine...)
		wantProof(t, name, z.noData("ns1.example.", dns.TypeMX, auth), secBogus)
	}
	nsec := newAbsZone(t, "example.", rfc4035NSEC...)
	wantProof(t, "NSEC and NSEC3 together", z.noData("ns1.example.", dns.TypeMX, append(nsec.auth("ns1.example."), mine...)),
		secBogus)
}

// GHSA-588m-chg6-8jqj: the last record of the NSEC3 ring covers what is before the first hash and after the last one.
func TestNSEC3LastLinkOfTheRing(t *testing.T) {
	z := newAbsZone(t, "example.", rfc5155(0)...)
	found := 0
	for _, after := range []bool{true, false} {
		for i := range 2000 {
			name := fmt.Sprintf("n%d.example.", i)
			hash := strings.ToLower(dns.HashName(name, dns.SHA1, 12, "aabbccdd"))
			if after && hash <= "t644ebqk9bibcna874givr6joj62mlhv" || !after && hash >= "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom" {
				continue
			}
			found++
			proof, _ := check().read("example.", z.keys, z.auth("t644"), false)
			var owner string // of the record that covers *.example, found by miekg/dns
			for _, rr := range z.records[1:] {
				if r := rr.(*dns.NSEC3); r.Cover("*.example.") {
					owner = r.Hdr.Name
				}
			}
			if proof.(*nsec3Proof).cover(hash) == nil || owner == "" {
				t.Fatalf("%s (%s) is not covered", name, hash)
			}
			wantProof(t, name, z.noName(name, z.auth("0p9m", "t644", owner)), secSecure)
			break
		}
	}
	if found != 2 {
		t.Fatalf("%d names", found)
	}
	// One record: it covers every hash but its own.
	only := &nsec3Proof{records: []nsec3{{hash: "m", next: "m"}}}
	if only.cover("a") == nil || only.cover("z") == nil || only.cover("m") != nil {
		t.Error("a chain of one record")
	}
	ring := &nsec3Proof{records: []nsec3{{hash: "b", next: "d"}, {hash: "d", next: "b"}}}
	for hash, owner := range map[string]string{"a": "d", "c": "b", "e": "d"} {
		if got := ring.cover(hash); got == nil || got.hash != owner {
			t.Errorf("%s: %+v", hash, got)
		}
	}
	if ring.cover("b") != nil || ring.cover("d") != nil {
		t.Error("an owner is not covered")
	}
}

func TestProofLimits(t *testing.T) {
	z := newAbsZone(t, "example.", rfc5155(0)...)
	all := z.auth("0p9m", "2t7b", "2vpt", "35mt", "b4um", "gjeq", "ji6n", "k8ud")
	n := countChecks(t)
	wantProof(t, "8 records", z.noData("ns1.example.", dns.TypeMX, all), secSecure)
	before := n.Load()
	want(t, "9 records", z.noData("ns1.example.", dns.TypeMX, append(all, z.auth("kohar")...)), secUnchecked, bogusNone)
	if n.Load() != before {
		t.Error("9 records were checked")
	}

	// A name of many labels costs a hash each on the way up; the lookup has 32 for all its proofs.
	deep := strings.Repeat("a.", 40) + "example."
	v := check()
	auth := z.auth("0p9m", "b4um", "35mt")
	want(t, "deep name", v.noName("example.", z.keys, auth, deep), secUnchecked, bogusNone)
	if v.hashed != maxHashes {
		t.Errorf("%d hashes", v.hashed)
	}
	for name, got := range map[string]verdict{
		"name error": v.noName("example.", z.keys, auth, "a.c.x.w.example."),
		"no data":    v.noData("example.", z.keys, z.auth("2t7b"), "ns1.example.", dns.TypeMX),
		"referral":   v.delegation("example.", z.keys, z.auth("35mt", "0p9m"), "c.example."),
		"wildcard": v.expansion("example.", z.keys, z.auth("q04j"), "a.z.w.example.",
			verdict{wildcard: "*.w.example.", ttl: 60}),
	} {
		want(t, name+" after the hashes", got, secUnchecked, bogusNone)
	}
	v = check()
	v.hashed = maxHashes - 2
	want(t, "wildcard at the hash limit", v.delegation("example.", z.keys, z.auth("k8ud", "q04j", "r53b"), "z.w.example."),
		secUnchecked, bogusNone)
	want(t, "records", check().noData("example.", z.keys, append(z.auth("2t7b"), slices.Repeat(rrs(t, "x. 1 IN A 192.0.2.1"), maxSection)...),
		"ns1.example.", dns.TypeMX), secUnchecked, bogusNone)
	// Every place that hashes stops at the limit.
	for left := range 4 {
		v := check()
		v.hashed = maxHashes - left
		want(t, fmt.Sprint("name error with ", left), v.noName("example.", z.keys, auth, "a.c.x.w.example."), secUnchecked,
			bogusNone)
		v.left, v.hashed = maxSigChecks, maxHashes-left%3
		b5 := z.auth("k8ud", "q04j", "r53b")
		want(t, fmt.Sprint("wildcard with ", left%3), v.noData("example.", z.keys, b5, "a.z.w.example.", dns.TypeAAAA),
			secUnchecked, bogusNone)
	}

	// The signatures of proofs come out of the lookup's budget.
	v = check()
	v.left = 2
	want(t, "signature budget", v.noName("example.", z.keys, z.auth("SOA", "0p9m", "b4um", "35mt"), "a.c.x.w.example."),
		secUnchecked, bogusNone)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	want(t, "cancelled", newValidation(ctx, secNow).noData("example.", z.keys, z.auth("2t7b"), "ns1.example.", dns.TypeMX),
		secUnchecked, bogusNone)
}

// The oracle: a whole zone, its chains built here, and what is true of it. Every few genuine records of a chain, as an
// attacker may replay them, must prove only what is true, and every truth must have a proof among them.

var oracleZone = map[string][]uint16{
	"example.":       {dns.TypeNS, dns.TypeSOA, dns.TypeMX, dns.TypeDNSKEY},
	"a.example.":     {dns.TypeNS, dns.TypeDS},
	"b.example.":     {dns.TypeNS},
	"c.example.":     {dns.TypeA},
	"d.example.":     {dns.TypeCNAME},
	"e.example.":     {dns.TypeDNAME},
	"*.w.example.":   {dns.TypeMX},
	"x.y.w.example.": {dns.TypeMX},
	"y.*.v.example.": {dns.TypeTXT},
	"zz.example.":    {dns.TypeA},
}

func oracleParent(name string) string { return lastLabels(name, dns.CountLabel(name)-1) }

func oracleExists(name string) bool {
	for n := range oracleZone {
		if dns.IsSubDomain(name, n) {
			return true
		}
	}
	return false
}

// oracleSilent: the zone can say nothing about the name, it is outside it, below a delegation or below a DNAME.
func oracleSilent(name string) bool {
	if !dns.IsSubDomain("example.", name) {
		return true
	}
	for name != "example." {
		name = oracleParent(name)
		types := oracleZone[name]
		if slices.Contains(types, dns.TypeDNAME) || name != "example." && slices.Contains(types, dns.TypeNS) {
			return true
		}
	}
	return false
}

func oracleEncloser(name string) string {
	for !oracleExists(name) {
		name = oracleParent(name)
	}
	return name
}

func oracleLacks(name string, qtype uint16) bool {
	types := oracleZone[name]
	switch {
	case qtype == dns.TypeANY:
		return len(types) == 0
	case slices.Contains(types, qtype), slices.Contains(types, dns.TypeCNAME):
		return false
	case qtype == dns.TypeDS:
		return name != "example."
	}
	return name == "example." || !slices.Contains(types, dns.TypeNS)
}

type claim struct {
	what     string
	name     string
	qtype    uint16
	encloser string
}

// oracleClaims lists every question and the true answer to it: secBogus where nothing may be proven.
func oracleClaims() map[claim]secStatus {
	names := map[string]bool{"other.": true, "0.example.": true}
	for n := range oracleZone {
		for ; dns.IsSubDomain("example.", n); n = oracleParent(n) {
			for _, prefix := range []string{"", "0.", "z.", "*."} {
				names[prefix+n] = true
			}
			if n == "example." {
				break
			}
		}
	}
	truth := func(ok bool) secStatus { return proven(ok) }
	out := map[claim]secStatus{}
	for name := range names {
		silent, exists := oracleSilent(name), !oracleSilent(name) && oracleExists(name)
		var wildcard string
		if !silent {
			wildcard = "*." + oracleEncloser(name)
		}
		out[claim{what: "name", name: name}] = truth(!silent && !exists && !oracleExists(wildcard))
		for _, qtype := range []uint16{dns.TypeA, dns.TypeMX, dns.TypeTXT, dns.TypeNS, dns.TypeSOA, dns.TypeDS, dns.TypeCNAME,
			dns.TypeANY} {
			ok := !silent && (exists && oracleLacks(name, qtype) ||
				!exists && oracleExists(wildcard) && oracleLacks(wildcard, qtype))
			out[claim{what: "data", name: name, qtype: qtype}] = truth(ok)
		}
		// The types of the name, or of the wildcard that answers for it.
		types, answers := oracleZone[name], exists
		if !silent && !exists {
			types, answers = oracleZone[wildcard], oracleExists(wildcard)
		}
		status := secBogus
		switch {
		case !answers || name == "example." || slices.Contains(types, dns.TypeDS):
		case slices.Contains(types, dns.TypeNS):
			status = secInsecure
		default:
			status = secSecure
		}
		out[claim{what: "cut", name: name}] = status
		// A wildcard answer can only come from a wildcard that the zone has.
		for ce := name; !silent && ce != "example."; {
			ce = oracleParent(ce)
			if _, ok := oracleZone["*."+ce]; ok || ce == "v.example." {
				out[claim{what: "closer", name: name, encloser: ce}] = truth(!exists && oracleEncloser(name) == ce)
			}
		}
	}
	return out
}

func askAbsence(a absence, c claim) secStatus {
	switch c.what {
	case "name":
		return a.noName(c.name)
	case "data":
		return a.noData(c.name, c.qtype)
	case "cut":
		return a.delegation(c.name)
	}
	return a.noCloser(c.name, c.encloser)
}

// oracleNSEC is the NSEC chain of the zone, oracleNSEC3 the NSEC3 one; with Opt-Out the unsigned delegation is left out.
func oracleNSEC(t testing.TB) *absZone {
	names := make([]string, 0, len(oracleZone))
	for n := range oracleZone {
		names = append(names, n)
	}
	slices.SortFunc(names, compareNames)
	z := newAbsZone(t, "example.")
	for i, n := range names {
		types := append(slices.Clone(oracleZone[n]), dns.TypeRRSIG, dns.TypeNSEC)
		slices.Sort(types)
		z.add(&dns.NSEC{Hdr: dns.RR_Header{Name: n, Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: 300},
			NextDomain: names[(i+1)%len(names)], TypeBitMap: types})
	}
	return z
}

func oracleNSEC3(t testing.TB, optOut bool) *absZone {
	names := map[string][]uint16{}
	for n := range oracleZone {
		if optOut && n == "b.example." {
			continue
		}
		for ; n != "example."; n = oracleParent(n) {
			types := slices.Clone(oracleZone[n])
			if len(types) > 0 && !slices.Equal(types, []uint16{dns.TypeNS}) {
				types = append(types, dns.TypeRRSIG)
			}
			slices.Sort(types)
			names[n] = types
		}
	}
	names["example."] = []uint16{dns.TypeNS, dns.TypeSOA, dns.TypeMX, dns.TypeRRSIG, dns.TypeDNSKEY}
	var flags uint8
	if optOut {
		flags = 1
	}
	return nsec3Chain(t, "example.", 1, "ab", flags, names)
}

// nsec3Chain signs the NSEC3 chain of a zone with these names and types.
func nsec3Chain(t testing.TB, zone string, iterations uint16, salt string, flags uint8,
	names map[string][]uint16) *absZone {
	byHash := map[string][]uint16{}
	for n, types := range names {
		byHash[strings.ToLower(dns.HashName(n, dns.SHA1, iterations, salt))] = types
	}
	hashes := slices.Sorted(maps.Keys(byHash))
	z := newAbsZone(t, zone)
	for i, h := range hashes {
		owner := h + "." + strings.TrimPrefix(zone, ".")
		z.add(&dns.NSEC3{Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeNSEC3, Class: dns.ClassINET, Ttl: 300},
			Hash: dns.SHA1, Flags: flags, Iterations: iterations, Salt: salt, SaltLength: uint8(len(salt) / 2), HashLength: 20,
			NextDomain: hashes[(i+1)%len(hashes)], TypeBitMap: byHash[h]})
	}
	return z
}

// The root is a zone too: the closest encloser of a name it does not have is ".". Its NSEC3 chain here has no salt and
// no extra iterations, as RFC 9276 section 3.1 asks.
func TestRootZone(t *testing.T) {
	soa := ". 3600 IN SOA a. b. 1 1800 900 604800 86400"
	nsec := newAbsZone(t, ".", soa,
		". 3600 IN NSEC aaa. NS SOA RRSIG NSEC DNSKEY",
		"aaa. 3600 IN NSEC zw. NS DS RRSIG NSEC",
		"zw. 3600 IN NSEC . NS RRSIG NSEC")
	nsec3 := nsec3Chain(t, ".", 0, "", 0, map[string][]uint16{
		".":    {dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeDNSKEY},
		"aaa.": {dns.TypeNS, dns.TypeDS, dns.TypeRRSIG},
		"zw.":  {dns.TypeNS},
	})
	nsec3.add(rrs(t, soa)[0])
	for kind, z := range map[string]*absZone{"NSEC": nsec, "NSEC3": nsec3} {
		var auth []dns.RR
		for i, rr := range z.records {
			auth = append(auth, rr, z.sigs[i])
		}
		for _, name := range []string{"nope.", "zzz.", "x.nope."} {
			wantProof(t, kind+" name error "+name, z.noName(name, auth), secSecure)
		}
		wantProof(t, kind+" no data", z.noData(".", dns.TypeTXT, auth), secSecure)
		wantProof(t, kind+" no DS", z.noData("zw.", dns.TypeDS, auth), secSecure)
		wantProof(t, kind+" unsigned", z.delegation("zw.", auth), secInsecure)
		wantProof(t, kind+" signed", z.delegation("aaa.", auth), secBogus)
		wantProof(t, kind+" a name it has", z.noName("aaa.", auth), secBogus)
		wantProof(t, kind+" below a cut", z.noName("www.zw.", auth), secBogus)
	}
}

func TestProofsAgainstWholeZone(t *testing.T) {
	old := verifySig
	verifySig = func(*dns.RRSIG, *dns.DNSKEY, []dns.RR) error { return nil } // the records are genuine
	t.Cleanup(func() { verifySig = old })
	claims := oracleClaims()
	zones := map[string]*absZone{"NSEC": oracleNSEC(t), "NSEC3": oracleNSEC3(t, false), "Opt-Out": oracleNSEC3(t, true)}
	for name, z := range zones {
		t.Run(name, func(t *testing.T) {
			optOut := name == "Opt-Out"
			proofs := map[claim]bool{}
			wrong := 0
			ask := func(picked ...int) {
				var auth []dns.RR
				for _, i := range picked {
					auth = append(auth, z.records[i], z.sigs[i])
				}
				v := check()
				a, read := v.read("example.", z.keys, auth, false)
				if a == nil {
					t.Fatalf("not read: %+v", read)
				}
				for c, truth := range claims {
					if !dns.IsSubDomain("example.", c.name) {
						continue
					}
					v.hashed = 0
					got := askAbsence(a, c)
					ok := got == secBogus || got == truth
					if optOut {
						// What an Opt-Out span leaves open is insecure, but never a name the chain has.
						hash := strings.ToLower(dns.HashName(c.name, dns.SHA1, 1, "ab"))
						listed := slices.ContainsFunc(z.records, func(rr dns.RR) bool {
							return strings.HasPrefix(rr.Header().Name, hash)
						})
						ok = ok || got == secInsecure && (c.what != "cut" || !listed)
					}
					if !ok && wrong < 10 {
						wrong++
						t.Errorf("records %v prove %+v as %d, the truth is %d", picked, c, got, truth)
					}
					if got == truth {
						proofs[c] = true
					}
				}
			}
			for i := range z.records {
				ask(i)
				for j := range i {
					ask(j, i)
					for k := range j {
						ask(k, j, i)
					}
				}
			}
			for c, truth := range claims {
				if !optOut && truth != secBogus && !proofs[c] {
					t.Errorf("no proof of %+v, which is %d", c, truth)
				}
			}
		})
	}
}

// Whatever is made of a zone's signed records, nothing untrue is proven.
func FuzzAbsence(f *testing.F) {
	z, z3 := oracleNSEC(f), oracleNSEC3(f, false)
	claims := oracleClaims()
	keys := z.keys
	for _, zone := range []*absZone{z, z3} {
		for i := range zone.records {
			j := (i + 1) % len(zone.records)
			m := &dns.Msg{Ns: []dns.RR{zone.records[i], zone.sigs[i], zone.records[j], zone.sigs[j]}}
			m.SetQuestion("0."+zone.records[i].Header().Name, dns.TypeA)
			b, err := m.Pack()
			if err != nil {
				f.Fatal(err)
			}
			f.Add(b)
		}
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		m := new(dns.Msg)
		if m.Unpack(b) != nil || len(m.Question) != 1 {
			return
		}
		name, ok := plainName(m.Question[0].Name)
		if !ok || name == "." { // the root has no parent to name
			return
		}
		qtype := m.Question[0].Qtype
		from := verdict{wildcard: wildcardOf(oracleParent(name)), ttl: 60}
		asked := map[claim]verdict{
			{what: "name", name: name}:                                 check().noName("example.", keys, m.Ns, name),
			{what: "data", name: name, qtype: qtype}:                   check().noData("example.", keys, m.Ns, name, qtype),
			{what: "cut", name: name}:                                  check().delegation("example.", keys, m.Ns, name),
			{what: "closer", name: name, encloser: oracleParent(name)}: check().expansion("example.", keys, m.Ns, name, from),
		}
		for c, got := range asked {
			truth, known := claims[c]
			if known && (got.status == secSecure || got.status == secInsecure) && got.status != truth {
				t.Fatalf("%+v proven as %d, the truth is %d", c, got.status, truth)
			}
		}
	})
}
