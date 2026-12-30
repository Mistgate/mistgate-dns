package resolver

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// secNow is the time of the generated signatures.
var secNow = time.Unix(1_900_000_000, 0)

const day = 86400

type secKey struct {
	rr   *dns.DNSKEY
	priv crypto.Signer
}

var secKeys sync.Map // generated once: RSA keys are slow to make

// newSecKey returns a key of zone. id tells keys of the same kind apart. All but RSA keys are made from their name: fuzzing
// runs in several processes, and a message signed in one has to be right in the others.
func newSecKey(t testing.TB, zone string, alg uint8, flags uint16, id ...int) secKey {
	t.Helper()
	bits := map[uint8]int{dns.RSASHA1: 2048, dns.RSASHA256: 2048, dns.RSASHA512: 2048, dns.ECDSAP256SHA256: 256,
		dns.ECDSAP384SHA384: 384, dns.ED25519: 256}[alg]
	if len(id) > 1 {
		bits = id[1]
	}
	name := fmt.Sprint(zone, alg, flags, id)
	if k, ok := secKeys.Load(name); ok {
		return k.(secKey)
	}
	rr := &dns.DNSKEY{Hdr: dns.RR_Header{Name: zone, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
		Flags: flags, Protocol: 3, Algorithm: alg}
	k := secKey{rr: rr}
	seed := sha512.Sum512([]byte(name))
	switch alg {
	case dns.ED25519:
		priv := ed25519.NewKeyFromSeed(seed[:ed25519.SeedSize])
		rr.PublicKey = base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))
		k.priv = priv
	case dns.ECDSAP256SHA256, dns.ECDSAP384SHA384:
		curve := elliptic.P256()
		if alg == dns.ECDSAP384SHA384 {
			curve = elliptic.P384()
		}
		priv, err := ecdsa.ParseRawPrivateKey(curve, seed[:bits/8])
		if err != nil {
			t.Fatal(err)
		}
		pub, err := priv.PublicKey.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		rr.PublicKey = base64.StdEncoding.EncodeToString(pub[1:]) // without the mark of an uncompressed point
		k.priv = steadySigner{priv}
	default:
		priv, err := rr.Generate(bits)
		if err != nil {
			t.Fatal(err)
		}
		k.priv = priv.(crypto.Signer)
	}
	secKeys.Store(name, k)
	return k
}

// steadySigner makes the same ECDSA signature of the same data each time (RFC 6979).
type steadySigner struct{ *ecdsa.PrivateKey }

func (s steadySigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.PrivateKey.Sign(nil, digest, opts)
}

// sign signs set; edit changes the fields of the signature before it is made.
func (k secKey) sign(t testing.TB, set []dns.RR, edit ...func(*dns.RRSIG)) *dns.RRSIG {
	t.Helper()
	now := uint32(secNow.Unix())
	sig := &dns.RRSIG{Hdr: dns.RR_Header{Ttl: set[0].Header().Ttl}, Algorithm: k.rr.Algorithm, KeyTag: k.rr.KeyTag(),
		SignerName: k.rr.Hdr.Name, Inception: now - day, Expiration: now + 14*day}
	for _, f := range edit {
		f(sig)
	}
	if err := sig.Sign(k.priv, set); err != nil {
		t.Fatal(err)
	}
	return sig
}

func (k secKey) ds(digest uint8) *dns.DS { return k.rr.ToDS(digest) }

func rrs(t testing.TB, records ...string) []dns.RR {
	t.Helper()
	var out []dns.RR
	for _, s := range records {
		rr, err := dns.NewRR(s)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, rr)
	}
	return out
}

func sigsOf(s ...*dns.RRSIG) []*dns.RRSIG { return s }

func setOf[T dns.RR](records ...T) []dns.RR {
	var out []dns.RR
	for _, r := range records {
		out = append(out, r)
	}
	return out
}

// secRename returns copies of the records and the signature under another owner.
func secRename(name string, set []dns.RR, sig *dns.RRSIG) ([]dns.RR, []*dns.RRSIG) {
	var out []dns.RR
	for _, rr := range set {
		c := dns.Copy(rr)
		c.Header().Name = name
		out = append(out, c)
	}
	s := dns.Copy(sig).(*dns.RRSIG)
	s.Hdr.Name = name
	return out, sigsOf(s)
}

// tamper returns the signature with one bit changed.
func tamper(t testing.TB, sig *dns.RRSIG, bit int) *dns.RRSIG {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(sig.Signature)
	if err != nil {
		t.Fatal(err)
	}
	b[bit/8%len(b)] ^= 1 << (bit % 8)
	out := dns.Copy(sig).(*dns.RRSIG)
	out.Signature = base64.StdEncoding.EncodeToString(b)
	return out
}

func check() *validation { return newValidation(context.Background(), secNow) }

func want(t *testing.T, name string, got verdict, status secStatus, reason bogusReason) {
	t.Helper()
	if got.status != status || got.reason != reason {
		t.Errorf("%s: status %d reason %d, want %d and %d", name, got.status, got.reason, status, reason)
	}
}

// countChecks counts the signature checks that are really made.
func countChecks(t *testing.T) *atomic.Int32 {
	var n atomic.Int32
	old := verifySig
	verifySig = func(s *dns.RRSIG, k *dns.DNSKEY, set []dns.RR) error { n.Add(1); return old(s, k, set) }
	t.Cleanup(func() { verifySig = old })
	return &n
}

// junkKey returns a key that signed nothing and has the given tag.
func junkKey(t testing.TB, zone string, tag uint16, id int) *dns.DNSKEY {
	t.Helper()
	pub := make([]byte, 32)
	binary.BigEndian.PutUint32(pub, uint32(id+1))
	k := &dns.DNSKEY{Hdr: dns.RR_Header{Name: zone, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
		Flags: dns.ZONE, Protocol: 3, Algorithm: dns.ED25519, PublicKey: base64.StdEncoding.EncodeToString(pub)}
	base := k.KeyTag()
	for d := -2; d <= 2; d++ { // the tag is a checksum: the last two bytes set it
		binary.BigEndian.PutUint16(pub[30:], tag-base+uint16(d))
		k.PublicKey = base64.StdEncoding.EncodeToString(pub)
		if k.KeyTag() == tag {
			return k
		}
	}
	t.Fatal("no key with the tag")
	return nil
}

var secAlgorithms = []uint8{dns.RSASHA256, dns.RSASHA512, dns.ECDSAP256SHA256, dns.ECDSAP384SHA384, dns.ED25519}

// secZone is a signed zone: a key that the parent knows, a key for the records.
type secZone struct {
	ksk, zsk  secKey
	ds, keys  []dns.RR
	keySigs   []*dns.RRSIG
	data      []dns.RR
	dataSigs  []*dns.RRSIG
	zone, www string
}

func newSecZone(t testing.TB, zone string, alg uint8) *secZone {
	t.Helper()
	z := &secZone{zone: zone, www: "www." + zone}
	z.ksk, z.zsk = newSecKey(t, zone, alg, dns.ZONE|dns.SEP), newSecKey(t, zone, alg, dns.ZONE)
	z.ds = setOf(z.ksk.ds(dns.SHA256))
	z.keys = setOf(z.ksk.rr, z.zsk.rr)
	z.keySigs = sigsOf(z.ksk.sign(t, z.keys))
	z.data = rrs(t, z.www+" 300 IN A 192.0.2.1", z.www+" 300 IN A 192.0.2.2")
	z.dataSigs = sigsOf(z.zsk.sign(t, z.data))
	return z
}

func TestZeroVerdictClaimsNothing(t *testing.T) {
	if v := (verdict{}); v.status != secUnchecked || v.status == secSecure || v.reason != bogusNone {
		t.Fatalf("zero verdict: %+v", v)
	}
}

func TestSecureChainPerAlgorithm(t *testing.T) {
	for _, alg := range secAlgorithms {
		t.Run(dns.AlgorithmToString[alg], func(t *testing.T) {
			z := newSecZone(t, "example.", alg)
			want(t, "DNSKEY", check().dnskeys(z.zone, z.ds, z.keys, z.keySigs), secSecure, bogusNone)
			want(t, "data", check().rrset(z.zone, z.keys, z.data, z.dataSigs), secSecure, bogusNone)
			changed := rrs(t, z.www+" 300 IN A 192.0.2.1", z.www+" 300 IN A 203.0.113.9")
			want(t, "changed data", check().rrset(z.zone, z.keys, changed, z.dataSigs), secBogus, bogusSignature)
			want(t, "stripped data", check().rrset(z.zone, z.keys, z.data[:1], z.dataSigs), secBogus, bogusSignature)
			want(t, "bad signature", check().rrset(z.zone, z.keys, z.data, sigsOf(tamper(t, z.dataSigs[0], 9))), secBogus,
				bogusSignature)
			want(t, "no signature", check().rrset(z.zone, z.keys, z.data, nil), secBogus, bogusNoSig)
			want(t, "unsigned keys", check().dnskeys(z.zone, z.ds, z.keys, nil), secBogus, bogusNoSig)
		})
	}
}

// The examples of the RFCs: signatures made by others. The verdict of dnskeys without signatures says whether the DS
// record of the example matched the key: "no signature" if it did, "no key" if not.
func TestRFCExamples(t *testing.T) {
	for _, c := range []struct {
		name, zone, key, ds, data, sig string
		now                            int64
	}{
		{"RFC 8080 Ed25519", "example.com.",
			"example.com. 3600 IN DNSKEY 257 3 15 l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4=",
			"example.com. 3600 IN DS 3613 15 2 3aa5ab37efce57f737fc1627013fee07bdf241bd10f3b1964ab55c78e79a304b",
			"example.com. 3600 IN MX 10 mail.example.com.",
			"example.com. 3600 IN RRSIG MX 15 2 3600 1440021600 1438207200 3613 example.com. " +
				"oL9krJun7xfBOIWcGHi7mag5/hdZrKWw15jPGrHpjQeRAvTdszaPD+QLs3fx8A4M3e23mRZ9VrbpMngwcrqNAg==", 1439000000},
		{"RFC 6605 P-256", "example.net.",
			"example.net. 3600 IN DNSKEY 257 3 13 " +
				"GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edbkrSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA==",
			"example.net. 3600 IN DS 55648 13 2 b4c8c1fe2e7477127b27115656ad6256f424625bf5c1e2770ce6d6e37df61d17",
			"www.example.net. 3600 IN A 192.0.2.1",
			"www.example.net. 3600 IN RRSIG A 13 3 3600 20100909100439 20100812100439 55648 example.net. " +
				"qx6wLYqmh+l9oCKTN6qIc+bw6ya+KJ8oMz0YP107epXAyGmt+3SNruPFKG7tZoLBLlUzGGus7ZwmwWep666VCw==", 1282000000},
		{"RFC 6605 P-384", "example.net.",
			"example.net. 3600 IN DNSKEY 257 3 14 " +
				"xKYaNhWdGOfJ+nPrL8/arkwf2EY3MDJ+SErKivBVSum1w/egsXvSADtNJhyem5RCOpgQ6K8X1DRSEkrbYQ+OB+v8/uX45NBwY8rp" +
				"65F6Glur8I/mlVNgF6W/qTI37m40",
			"example.net. 3600 IN DS 10771 14 4 72d7b62976ce06438e9c0bf319013cf801f09ecc84b8d7e9495f27e305c6a9b0563a9b5f" +
				"4d288405c3008a946df983d6",
			"www.example.net. 3600 IN A 192.0.2.1",
			"www.example.net. 3600 IN RRSIG A 14 3 3600 20100909102025 20100812102025 10771 example.net. " +
				"/L5hDKIvGDyI1fcARX3z65qrmPsVz73QD1Mr5CEqOiLP95hxQouuroGCeZOvzFaxsT8Glr74hbavRKayJNuydCuzWTSSPdz7wnqXL5" +
				"bdcJzusdnI0RSMROxxwGipWcJm", 1282000000},
		{"RFC 5702 RSA/SHA-512", "example.net.",
			"example.net. 3600 IN DNSKEY 256 3 10 AwEAAdHoNTOW+et86KuJOWRDp1pndvwb6Y83nSVXXyLA3DLroROUkN6X0O6pnWnjJQuj" +
				"X/AyhqFDxj13tOnD9u/1kTg7cV6rklMrZDtJCQ5PCl/D7QNPsgVsMu1J2Q8gpMpztNFLpPBz1bWXjDtaR7ZQBlZ3PFY12ZTSncorffc" +
				"GmhOL",
			"",
			"www.example.net. 3600 IN A 192.0.2.91",
			"www.example.net. 3600 IN RRSIG A 10 3 3600 20300101000000 20000101000000 3740 example.net. " +
				"tsb4wnjRUDnB1BUi+t6TMTXThjVnG+eCkWqjvvjhzQL1d0YRoOe0CbxrVDYd0xDtsuJRaeUw1ep94PzEWzr0iGYgZBWm/zpq+9fO" +
				"uagYJRfDqfReKBzMweOLDiNa8iP5g9vMhpuv6OPlvpXwm9Sa9ZXIbNl1MBGk0fthPgxdDLw=", secNow.Unix() - 100*day},
	} {
		t.Run(c.name, func(t *testing.T) {
			key, data, sig := rrs(t, c.key), rrs(t, c.data), rrs(t, c.sig)[0].(*dns.RRSIG)
			v := newValidation(context.Background(), time.Unix(c.now, 0))
			want(t, "signature", v.rrset(c.zone, key, data, sigsOf(sig)), secSecure, bogusNone)
			if c.ds != "" {
				want(t, "DS", check().dnskeys(c.zone, rrs(t, c.ds), key, nil), secBogus, bogusNoSig)
			}
		})
	}
}

// The 512-bit key of RFC 5702 is one Go will not use: that is not a forgery.
func TestRFCExampleWithAShortKey(t *testing.T) {
	key := rrs(t, "example.net. 3600 IN DNSKEY 256 3 8 "+
		"AwEAAcFcGsaxxdgiuuGmCkVImy4h99CqT7jwY3pexPGcnUFtR2Fh36BponcwtkZ4cAgtvd4Qs8PkxUdp6p/DlUmObdk=")
	sig := rrs(t, "www.example.net. 3600 IN RRSIG A 8 3 3600 20300101000000 20000101000000 9033 example.net. "+
		"kRCOH6u7l0QGy9qpC9l1sLncJcOKFLJ7GhiUOibu4teYp5VE9RncriShZNz85mwlMgNEacFYK/lPtPiVYP4bwg==")[0].(*dns.RRSIG)
	v := newValidation(context.Background(), time.Unix(1_500_000_000, 0))
	got := v.rrset("example.net.", key, rrs(t, "www.example.net. 3600 IN A 192.0.2.91"), sigsOf(sig))
	want(t, "512 bits", got, secUnchecked, bogusNone)
}

// The keys of the root as IANA publishes them must give the anchors that are built in.
func TestRootAnchors(t *testing.T) {
	root := func(flags uint16, public string) dns.RR {
		return &dns.DNSKEY{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 172800},
			Flags: flags, Protocol: 3, Algorithm: 8, PublicKey: public}
	}
	public := map[uint16]string{
		20326: "AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTOiW1vkIbzxeF3+/4RgWOq7HrxRixHlFlExOLAJr5emLvN7SWXgnLh4+B5xQl" +
			"NVz8Og8kvArMtNROxVQuCaSnIDdD5LKyWbRd2n9WGe2R8PzgCmr3EgVLrjyBxWezF0jLHwVN8efS3rCj/EWgvIWgb9tarpVUDK/b58Da" +
			"+sqqls3eNbuv7pr+eoZG+SrDK6nWeL3c6H5Apxz7LjVc1uTIdsIXxuOLYA4/ilBmSVIzuDWfdRUfhHdY6+cn8HFRm+2hM8AnXGXws955" +
			"5KrUB5qihylGa8subX2Nn6UwNR1AkUTV74bU=",
		38696: "AwEAAa96jeuknZlaeSrvyAJj6ZHv28hhOKkx3rLGXVaC6rXTsDc449/cidltpkyGwCJNnOAlFNKF2jBosZBU5eeHspaQWOmOElZsjIC" +
			"MQMC3aeHbGiShvZsx4wMYSjH8e7Vrhbu6irwCzVBApESjbUdpWWmEnhathWu1jo+siFUiRAAxm9qyJNg/wOZqqzL/dL/q8PkcRU5oUKE" +
			"pUge71M3ej2/7CPqpdVwuMoTvoB+ZOT4YeGyxMvHmbrxlFzGOHOijtzN+u1TQNatX2XBuzZNQ1K+s2CXkPIZo7s6JgZyvaBevYtxPvYL" +
			"w4z9mR7K2vaF18UYH9Z9GNUUeayffKC73PYc=",
	}
	anchors := rootAnchors()
	if len(anchors) != len(public) {
		t.Fatalf("%d anchors", len(anchors))
	}
	for _, rr := range anchors {
		ds := rr.(*dns.DS)
		made := root(257, public[ds.KeyTag]).(*dns.DNSKEY).ToDS(dns.SHA256)
		if made.KeyTag != ds.KeyTag || made.Algorithm != ds.Algorithm || ds.DigestType != dns.SHA256 ||
			!strings.EqualFold(made.Digest, ds.Digest) || ds.Hdr.Name != "." || ds.Hdr.Class != dns.ClassINET || ds.Hdr.Ttl == 0 {
			t.Errorf("anchor %d does not match the published key", ds.KeyTag)
		}
		// "No signature" says the anchor matched the key, "no key" that it did not.
		keys := []dns.RR{root(257, public[ds.KeyTag])}
		want(t, "anchor", check().dnskeys(".", []dns.RR{ds}, keys, nil), secBogus, bogusNoSig)
		revoked := []dns.RR{root(257|dns.REVOKE, public[ds.KeyTag])}
		want(t, "revoked", check().dnskeys(".", []dns.RR{ds}, revoked, nil), secBogus, bogusNoKey)
		// An anchor is a name and a key (GHSA-j2rc-wxwh-62g9): the root's key under another zone is not trusted.
		want(t, "another zone", check().dnskeys("example.", []dns.RR{ds}, keys, nil), secBogus, bogusNoKey)
	}
}

// CVE-2025-25188: one key of the set matching the DS says nothing about a set signed by another key.
func TestDNSKEYSetMustBeSignedByTheDSKey(t *testing.T) {
	a, b := newSecKey(t, "example.", dns.ED25519, dns.ZONE|dns.SEP), newSecKey(t, "example.", dns.ED25519, dns.ZONE, 1)
	set := setOf(a.rr, b.rr)
	want(t, "signed by the other key", check().dnskeys("example.", setOf(a.ds(dns.SHA256)), set, sigsOf(b.sign(t, set))),
		secBogus, bogusNoKey)
	forged := b.sign(t, set)
	forged.KeyTag = a.rr.KeyTag()
	want(t, "the other key's signature under the tag of the DS key",
		check().dnskeys("example.", setOf(a.ds(dns.SHA256)), set, sigsOf(forged)), secBogus, bogusSignature)
	want(t, "signed by both", check().dnskeys("example.", setOf(a.ds(dns.SHA256)), set,
		sigsOf(b.sign(t, set), a.sign(t, set))), secSecure, bogusNone)
}

// GHSA-w7cq-9r7j-xc7m: the names of the DS set, of the DNSKEY set and of the zone must be one.
func TestDSAndDNSKEYNames(t *testing.T) {
	z := newSecZone(t, "victim.", dns.ED25519)
	foreign := z.ksk.ds(dns.SHA256)
	foreign.Hdr.Name = "other."
	want(t, "DS of another zone", check().dnskeys("victim.", setOf(foreign), z.keys, z.keySigs), secBogus, bogusNoKey)

	evil := newSecKey(t, "evil.", dns.ED25519, dns.ZONE|dns.SEP)
	ds := evil.ds(dns.SHA256)
	ds.Hdr.Name = "victim."
	set := setOf(evil.rr)
	want(t, "DNSKEY of another zone", check().dnskeys("victim.", setOf(ds), set, sigsOf(evil.sign(t, set))), secBogus,
		bogusNoKey)
	want(t, "DS of the right zone, key of another", check().dnskeys("victim.", z.ds, set, sigsOf(evil.sign(t, set))),
		secBogus, bogusNoKey)
	mixed := append(setOf(evil.rr), z.keys...)
	want(t, "a foreign key in the set", check().dnskeys("victim.", z.ds, mixed, z.keySigs), secBogus, bogusSignature)
}

func TestDSWeCannotCheck(t *testing.T) {
	z := newSecZone(t, "example.", dns.ED25519)
	with := func(edit func(*dns.DS)) *dns.DS {
		d := z.ksk.ds(dns.SHA256)
		edit(d)
		return d
	}
	unknown := []*dns.DS{
		with(func(d *dns.DS) { d.Algorithm = dns.ED448 }),
		with(func(d *dns.DS) { d.Algorithm = 200 }),
		with(func(d *dns.DS) { d.Algorithm = dns.RSASHA1 }), // RFC 9905 section 2
		with(func(d *dns.DS) { d.Algorithm = dns.RSASHA1NSEC3SHA1 }),
		with(func(d *dns.DS) { d.DigestType = 3 }), // GOST
		with(func(d *dns.DS) { d.DigestType = 5 }), // not SHA-512, whatever miekg/dns calls it
	}
	for i, d := range unknown {
		d.Hdr.Ttl = 700
		// The DS set alone decides: whatever stands for the keys changes nothing.
		got := check().dnskeys("example.", setOf(d), slices.Repeat(z.keys, maxZoneRecords), nil)
		want(t, fmt.Sprint("unknown ", i), got, secInsecure, bogusNone)
		if got.ttl != 700 {
			t.Errorf("unknown %d: ttl %d", i, got.ttl)
		}
		want(t, fmt.Sprint("unknown beside known ", i), check().dnskeys("example.", setOf(d, z.ksk.ds(dns.SHA256)), z.keys,
			z.keySigs), secSecure, bogusNone)
	}
	short := with(func(d *dns.DS) { d.Algorithm = dns.ED448 })
	short.Hdr.Ttl = 40
	if got := check().dnskeys("example.", setOf(unknown[0], short), nil, nil); got.ttl != 40 {
		t.Errorf("ttl of two DS records: %d", got.ttl)
	}
	want(t, "no DS at hand", check().dnskeys("example.", nil, z.keys, z.keySigs), secUnchecked, bogusNone)
}

func TestDSDigests(t *testing.T) {
	z := newSecZone(t, "example.", dns.ED25519)
	absent := newSecKey(t, "example.", dns.ED25519, dns.ZONE|dns.SEP, 7)
	for name, c := range map[string]struct {
		ds     []dns.RR
		status secStatus
		reason bogusReason
	}{
		"SHA-1 alone":            {setOf(z.ksk.ds(dns.SHA1)), secSecure, bogusNone},
		"SHA-384":                {setOf(z.ksk.ds(dns.SHA384)), secSecure, bogusNone},
		"SHA-1 next to SHA-256":  {setOf(z.ksk.ds(dns.SHA1), absent.ds(dns.SHA256)), secBogus, bogusNoKey},
		"SHA-1 next to SHA-384":  {setOf(z.ksk.ds(dns.SHA1), absent.ds(dns.SHA384)), secBogus, bogusNoKey},
		"SHA-256 next to SHA-1":  {setOf(absent.ds(dns.SHA1), z.ksk.ds(dns.SHA256)), secSecure, bogusNone},
		"one of two keys absent": {setOf(absent.ds(dns.SHA256), z.ksk.ds(dns.SHA256)), secSecure, bogusNone},
	} {
		want(t, name, check().dnskeys("example.", c.ds, z.keys, z.keySigs), c.status, c.reason)
	}
}

func TestDSFailureLimit(t *testing.T) {
	z := newSecZone(t, "example.", dns.ED25519)
	bad := func(i int) *dns.DS {
		d := z.ksk.ds(dns.SHA256)
		d.Digest = fmt.Sprintf("%064d", i)
		return d
	}
	good := z.ksk.ds(dns.SHA256)
	want(t, "three wrong digests first", check().dnskeys("example.", setOf(bad(1), bad(2), bad(3), good), z.keys, z.keySigs),
		secSecure, bogusNone)
	want(t, "four wrong digests first", check().dnskeys("example.", setOf(bad(1), bad(2), bad(3), bad(4), good), z.keys,
		z.keySigs), secUnchecked, bogusNone)
	want(t, "four wrong digests", check().dnskeys("example.", setOf(bad(1), bad(2), bad(3), bad(4)), z.keys, z.keySigs),
		secBogus, bogusNoKey)
	// The set matched one DS record, then the limit was reached on the other key: a failure proves nothing.
	other := func(i int) *dns.DS {
		d := z.zsk.ds(dns.SHA256)
		d.Digest = fmt.Sprintf("%064d", i)
		return d
	}
	ds := setOf(good, other(1), other(2), other(3), other(4), other(5))
	want(t, "cut and not signed", check().dnskeys("example.", ds, z.keys, sigsOf(tamper(t, z.keySigs[0], 3))), secUnchecked,
		bogusNone)
	want(t, "cut and signed", check().dnskeys("example.", ds, z.keys, z.keySigs), secSecure, bogusNone)
}

func TestKeysThatMayNotSign(t *testing.T) {
	for name, edit := range map[string]func(*dns.DNSKEY){
		"revoked":     func(k *dns.DNSKEY) { k.Flags |= dns.REVOKE },
		"no zone bit": func(k *dns.DNSKEY) { k.Flags = dns.SEP },
		"protocol 2":  func(k *dns.DNSKEY) { k.Protocol = 2 },
		"class CH":    func(k *dns.DNSKEY) { k.Hdr.Class = dns.ClassCHAOS },
	} {
		key := newSecKey(t, "example.", dns.ED25519, dns.ZONE|dns.SEP)
		rr := dns.Copy(key.rr).(*dns.DNSKEY)
		edit(rr)
		key.rr = rr
		set := setOf(rr)
		data := rrs(t, "www.example. 300 IN A 192.0.2.1")
		sig := key.sign(t, data)
		want(t, name+": data", check().rrset("example.", set, data, sigsOf(sig)), secBogus, bogusNoKey)
		keyData := dns.Copy(rr)
		keyData.Header().Class = dns.ClassINET
		ds := keyData.(*dns.DNSKEY).ToDS(dns.SHA256)
		want(t, name+": DS", check().dnskeys("example.", setOf(ds), set, nil), secBogus, bogusNoKey)
	}
}

// GHSA-2vgh-3wfw-qj7c: the signer is the zone, not a zone above, below or beside it.
func TestSignerIsTheZone(t *testing.T) {
	z := newSecZone(t, "example.", dns.ED25519)
	deep := rrs(t, "www.sub.example. 300 IN A 192.0.2.1")
	for name, signer := range map[string]string{"below": "sub.example.", "above": ".", "beside": "other."} {
		sig := z.zsk.sign(t, deep, func(s *dns.RRSIG) { s.SignerName = signer })
		want(t, name, check().rrset("example.", z.keys, deep, sigsOf(sig)), secBogus, bogusNoSig)
	}
	// A valid signature of one zone over records of another.
	other := newSecZone(t, "other.", dns.ED25519)
	sig := other.zsk.sign(t, z.data)
	want(t, "signer elsewhere", check().rrset("example.", z.keys, z.data, sigsOf(sig)), secBogus, bogusNoSig)
	want(t, "owner outside the zone", check().rrset("other.", other.keys, z.data, sigsOf(sig)), secBogus, bogusNoSig)
	// A signature of the right zone, but of another type or name.
	aaaa := rrs(t, z.www+" 300 IN AAAA 2001:db8::1")
	want(t, "another type", check().rrset("example.", z.keys, aaaa, z.dataSigs), secBogus, bogusNoSig)
	mail := rrs(t, "mail.example. 300 IN A 192.0.2.1", "mail.example. 300 IN A 192.0.2.2")
	want(t, "another name", check().rrset("example.", z.keys, mail, z.dataSigs), secBogus, bogusNoSig)
}

// GHSA-wjgj-fvg9-65w9, GHSA-r22c-jv85-9pj3: only class IN.
func TestClass(t *testing.T) {
	z := newSecZone(t, "example.", dns.ED25519)
	for name, class := range map[string]uint16{"CH": dns.ClassCHAOS, "HS": dns.ClassHESIOD} {
		data := rrs(t, "www.example. 300 IN A 192.0.2.1")
		data[0].Header().Class = class
		sig := z.zsk.sign(t, data)
		want(t, name+" records", check().rrset("example.", z.keys, data, sigsOf(sig)), secBogus, bogusSignature)
		mixed := append(rrs(t, "www.example. 300 IN A 192.0.2.1"), data[0])
		want(t, name+" among IN", check().rrset("example.", z.keys, mixed, z.dataSigs), secBogus, bogusSignature)
		s := dns.Copy(z.dataSigs[0]).(*dns.RRSIG)
		s.Hdr.Class = class
		want(t, name+" signature", check().rrset("example.", z.keys, z.data, sigsOf(s)), secBogus, bogusNoSig)
		ds := z.ksk.ds(dns.SHA256)
		ds.Hdr.Class = class
		want(t, name+" DS", check().dnskeys("example.", setOf(ds), z.keys, z.keySigs), secBogus, bogusNoKey)
	}
	two := rrs(t, "www.example. 300 IN A 192.0.2.1", "mail.example. 300 IN A 192.0.2.2")
	want(t, "two names", check().rrset("example.", z.keys, two, z.dataSigs), secBogus, bogusSignature)
}

// Servers need not spell the owner the same way in every record, and recursion asks in random case.
func TestLetterCase(t *testing.T) {
	z := newSecZone(t, "example.", dns.ED25519)
	data := rrs(t, "WwW.ExAmPlE. 300 IN A 192.0.2.1", "www.example. 300 IN A 192.0.2.2")
	sig := dns.Copy(z.dataSigs[0]).(*dns.RRSIG)
	sig.Hdr.Name, sig.SignerName = "wWw.example.", "EXAMPLE."
	want(t, "mixed case", check().rrset("Example.", z.keys, data, sigsOf(sig)), secSecure, bogusNone)
	if data[0].Header().Name != "WwW.ExAmPlE." {
		t.Error("the caller's records were changed")
	}
}

func TestSignatureTime(t *testing.T) {
	z := newSecZone(t, "example.", dns.ED25519)
	now := uint32(secNow.Unix())
	for _, c := range []struct {
		name            string
		from, to, ahead int // seconds from now; ahead: what is left, -1 if the signature is refused
	}{
		{"valid", -day, 14 * day, 14 * day},
		{"a long signature, a day late", -30 * day, -day, 0},
		{"a long signature, later", -30 * day, -day - 1, -1},
		{"a long signature, a day early", day, 30 * day, 30 * day},
		{"a long signature, earlier", day + 1, 30 * day, -1},
		{"a tenth of five days late", -5*day - 43200, -43200, 0},
		{"more than a tenth late", -5*day - 43201, -43201, -1},
		{"a tenth of five days early", 43200, 5*day + 43200, 5*day + 43200},
		{"a short signature, an hour late", -4600, -3600, 0},
		{"a short signature, later", -4601, -3601, -1},
		{"a short signature, an hour early", 3600, 4600, 4600},
		{"a short signature, earlier", 3601, 4601, -1},
		{"ends before it begins", 100, -100, -1},
	} {
		sig := z.zsk.sign(t, z.data, func(s *dns.RRSIG) {
			s.Inception, s.Expiration = now+uint32(c.from), now+uint32(c.to)
		})
		got := check().rrset("example.", z.keys, z.data, sigsOf(sig))
		if c.ahead < 0 {
			want(t, c.name, got, secBogus, bogusExpired)
			continue
		}
		want(t, c.name, got, secSecure, bogusNone)
		if int(got.ttl) != min(c.ahead, 300) {
			t.Errorf("%s: ttl %d", c.name, got.ttl)
		}
	}
	// The times are serial numbers: a signature from before the wrap of 2106 to after it.
	sig := z.zsk.sign(t, z.data, func(s *dns.RRSIG) { s.Inception, s.Expiration = 1<<32-10000, 200 })
	got := newValidation(context.Background(), time.Unix(1<<32+10, 0)).rrset("example.", z.keys, z.data, sigsOf(sig))
	want(t, "across the wrap", got, secSecure, bogusNone)
	if got.ttl != 190 {
		t.Errorf("across the wrap: ttl %d", got.ttl)
	}
	// The DNSKEY set expires like any other.
	old := z.ksk.sign(t, z.keys, func(s *dns.RRSIG) { s.Inception, s.Expiration = now-30*day, now-2*day })
	want(t, "old DNSKEY signature", check().dnskeys("example.", z.ds, z.keys, sigsOf(old)), secBogus, bogusExpired)
}

// GHSA-479r-5fmc-p9xq: a result is not kept longer than the TTL, the signed TTL or the signature.
func TestResultTTL(t *testing.T) {
	z := newSecZone(t, "example.", dns.ED25519)
	for name, c := range map[string]struct{ first, second, sigTTL, signed, left, want uint32 }{
		"record":          {50, 300, 300, 300, 900, 50},
		"the other one":   {300, 50, 300, 300, 900, 50},
		"signature's TTL": {300, 300, 60, 300, 900, 60},
		"signed TTL":      {300, 300, 300, 70, 900, 70},
		"expiration":      {300, 300, 300, 300, 80, 80},
	} {
		data := rrs(t, "www.example. 300 IN A 192.0.2.1", "www.example. 300 IN A 192.0.2.2")
		data[0].Header().Ttl, data[1].Header().Ttl = c.first, c.second
		sig := z.zsk.sign(t, data, func(s *dns.RRSIG) {
			s.Hdr.Ttl, s.OrigTtl, s.Expiration = c.sigTTL, c.signed, uint32(secNow.Unix())+c.left
		})
		got := check().rrset("example.", z.keys, data, sigsOf(sig))
		want(t, name, got, secSecure, bogusNone)
		if got.ttl != c.want {
			t.Errorf("%s: ttl %d, want %d", name, got.ttl, c.want)
		}
	}
	z.ds[0].Header().Ttl = 60 // the parent may name another key by then
	if got := check().dnskeys("example.", z.ds, z.keys, z.keySigs); got.status != secSecure || got.ttl != 60 {
		t.Errorf("DS: %+v", got)
	}
}

// GHSA-vrv5-968r-5ggm: records from a wildcard are not secure without a proof that no closer name exists.
func TestWildcard(t *testing.T) {
	z := newSecZone(t, "example.", dns.ED25519)
	star := rrs(t, "*.example. 300 IN A 192.0.2.1")
	sig := z.zsk.sign(t, star)
	want(t, "the wildcard itself", check().rrset("example.", z.keys, star, sigsOf(sig)), secSecure, bogusNone)
	for _, name := range []string{"a.example.", "a.b.example.", "*.b.example."} {
		set, sigs := secRename(name, star, sig)
		got := check().rrset("example.", z.keys, set, sigs)
		want(t, name, got, secUnchecked, bogusNone)
		if got.wildcard != "*.example." || got.ttl != 300 {
			t.Errorf("%s: wildcard %q ttl %d", name, got.wildcard, got.ttl)
		}
		changed := rrs(t, name+" 300 IN A 203.0.113.9")
		want(t, name+" changed", check().rrset("example.", z.keys, changed, sigs), secBogus, bogusSignature)
	}
	// More labels in the signature than the owner has.
	deep := rrs(t, "a.b.example. 300 IN A 192.0.2.1")
	set, sigs := secRename("b.example.", deep, z.zsk.sign(t, deep))
	want(t, "more labels than the owner", check().rrset("example.", z.keys, set, sigs), secBogus, bogusNoSig)
	// A wildcard above the zone, signed with the zone's key.
	sub := newSecZone(t, "sub.example.", dns.ED25519)
	set, sigs = secRename("a.sub.example.", star, sub.zsk.sign(t, star))
	want(t, "a wildcard above the zone", check().rrset("sub.example.", sub.keys, set, sigs), secBogus, bogusNoSig)
	// DS and DNSKEY sets never come from a wildcard.
	ds := z.zsk.ds(dns.SHA256)
	for name, records := range map[string][]dns.RR{"DS": setOf(ds), "DNSKEY": setOf(z.zsk.rr)} {
		made := dns.Copy(records[0])
		made.Header().Name = "*.example."
		set, sigs = secRename("kid.example.", []dns.RR{made}, z.zsk.sign(t, []dns.RR{made}))
		want(t, "wildcard "+name, check().rrset("example.", z.keys, set, sigs), secBogus, bogusNoSig)
	}
}

// What we do not use (SHA-1, Ed448, short and huge RSA keys) is "unchecked", unless a key we use says "forged".
func TestKeysWeDoNotUse(t *testing.T) {
	z := newSecZone(t, "example.", dns.ED25519)
	old := newSecKey(t, "example.", dns.RSASHA1, dns.ZONE)
	keys := append(setOf(old.rr), z.keys...)
	sig := old.sign(t, z.data)
	n := countChecks(t)
	want(t, "SHA-1", check().rrset("example.", keys, z.data, sigsOf(sig)), secUnchecked, bogusNone)
	if n.Load() != 0 {
		t.Error("a SHA-1 signature was checked")
	}
	broken := tamper(t, z.dataSigs[0], 5)
	want(t, "SHA-1 beside a broken signature", check().rrset("example.", keys, z.data, sigsOf(sig, broken)), secUnchecked,
		bogusNone)
	both := sigsOf(sig, z.dataSigs[0])
	want(t, "SHA-1 beside a good one", check().rrset("example.", keys, z.data, both), secSecure, bogusNone)

	ed448 := dns.Copy(z.zsk.rr).(*dns.DNSKEY)
	ed448.Algorithm = dns.ED448
	s := dns.Copy(z.dataSigs[0]).(*dns.RRSIG)
	s.Algorithm, s.KeyTag = dns.ED448, ed448.KeyTag()
	want(t, "Ed448", check().rrset("example.", setOf(ed448), z.data, sigsOf(s)), secUnchecked, bogusNone)
}

func TestShortRSAKey(t *testing.T) {
	t.Setenv("GODEBUG", "rsa1024min=0") // lets the test make such a key and Go accept it: the rule is ours
	key := newSecKey(t, "example.", dns.RSASHA256, dns.ZONE|dns.SEP, 0, 512)
	set := setOf(key.rr)
	sig := key.sign(t, set)
	if err := sig.Verify(key.rr, set); err != nil {
		t.Fatal(err)
	}
	want(t, "DNSKEY", check().dnskeys("example.", setOf(key.ds(dns.SHA256)), set, sigsOf(sig)), secUnchecked, bogusNone)
}

func TestUsableRSAKey(t *testing.T) {
	rsaKey := func(exponent []byte, bits int, long bool) *dns.DNSKEY {
		b := []byte{byte(len(exponent))}
		if long {
			b = []byte{0, 0, byte(len(exponent))}
		}
		modulus := make([]byte, (bits+7)/8)
		modulus[0] = 1 << ((bits - 1) % 8)
		modulus[len(modulus)-1] |= 1
		b = append(append(b, exponent...), modulus...)
		return &dns.DNSKEY{Algorithm: dns.RSASHA256, PublicKey: base64.StdEncoding.EncodeToString(b)}
	}
	f4 := []byte{1, 0, 1}
	for name, c := range map[string]struct {
		key  *dns.DNSKEY
		want bool
	}{
		"2048":                   {rsaKey(f4, 2048, false), true},
		"1024":                   {rsaKey(f4, 1024, false), true},
		"1023":                   {rsaKey(f4, 1023, false), false},
		"512":                    {rsaKey(f4, 512, false), false},
		"4096":                   {rsaKey(f4, 4096, false), true},
		"4097":                   {rsaKey(f4, 4097, false), false},
		"exponent of 31 bits":    {rsaKey([]byte{0x7f, 0xff, 0xff, 0xff}, 2048, false), true},
		"exponent of 32 bits":    {rsaKey([]byte{0x80, 0, 0, 1}, 2048, false), false},
		"exponent of 33 bits":    {rsaKey([]byte{1, 0, 0, 0, 1}, 2048, false), false},
		"long form of a length":  {rsaKey(f4, 2048, true), true},
		"leading zero, exponent": {rsaKey([]byte{0, 1, 0, 1}, 2048, false), false},
		"leading zero, modulus":  {&dns.DNSKEY{Algorithm: dns.RSASHA256, PublicKey: base64.StdEncoding.EncodeToString(append([]byte{1, 3, 0}, bytes.Repeat([]byte{9}, 255)...))}, false},
		// Broken keys stay usable: their signatures fail, and that is "forged".
		"empty":                  {&dns.DNSKEY{Algorithm: dns.RSASHA256}, true},
		"not base64":             {&dns.DNSKEY{Algorithm: dns.RSASHA256, PublicKey: "*"}, true},
		"length past the end":    {&dns.DNSKEY{Algorithm: dns.RSASHA256, PublicKey: "/wEC"}, true},
		"long length, cut short": {&dns.DNSKEY{Algorithm: dns.RSASHA256, PublicKey: "AP//"}, true},
	} {
		if got := usableKey(c.key); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// rsaJunk returns an RSA key with the given tag that signed nothing.
func rsaJunk(t testing.TB, tag uint16, id, size int) *dns.DNSKEY {
	t.Helper()
	b := append([]byte{3, 1, 0, 1}, bytes.Repeat([]byte{0xc1, byte(id)}, size/2)...)
	at := (len(b) - 3) &^ 1
	k := &dns.DNSKEY{Hdr: dns.RR_Header{Name: "example.", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
		Flags: dns.ZONE, Protocol: 3, Algorithm: dns.RSASHA256}
	binary.BigEndian.PutUint16(b[at:], 0)
	k.PublicKey = base64.StdEncoding.EncodeToString(b)
	base := k.KeyTag()
	for d := -2; d <= 2; d++ {
		binary.BigEndian.PutUint16(b[at:], tag-base+uint16(d))
		k.PublicKey = base64.StdEncoding.EncodeToString(b)
		if k.KeyTag() == tag {
			return k
		}
	}
	t.Fatal("no key with the tag")
	return nil
}

// A key we do not use and one we do may share a tag. The failure of the second says nothing about a signature of the first.
func TestUnusedKeyWithACollidingTag(t *testing.T) {
	good := newSecKey(t, "example.", dns.RSASHA256, dns.ZONE)
	data := rrs(t, "www.example. 300 IN A 192.0.2.1")
	sig := good.sign(t, data)
	tag := good.rr.KeyTag()
	short, long := rsaJunk(t, tag, 1, 64), rsaJunk(t, tag, 2, 256)
	want(t, "both", check().rrset("example.", setOf(short, long), data, sigsOf(sig)), secUnchecked, bogusNone)
	want(t, "the usable one alone", check().rrset("example.", setOf(long), data, sigsOf(sig)), secBogus, bogusSignature)
	want(t, "the good one after it", check().rrset("example.", setOf(short, good.rr), data, sigsOf(sig)), secSecure, bogusNone)
	stray := dns.Copy(sig).(*dns.RRSIG)
	stray.Algorithm, stray.KeyTag, stray.Signature = dns.ECDSAP256SHA256, 1, "AAAA"
	want(t, "beside a short signature of no key", check().rrset("example.", setOf(short), data, sigsOf(sig, stray)), secUnchecked, bogusNone)
	want(t, "a short signature of no key", check().rrset("example.", setOf(long), data, sigsOf(stray)), secBogus, bogusNoKey)
}

// The root from 2027-01-11: the old key is revoked and signs next to the new one.
func TestRevokedKeyBesideALiveOne(t *testing.T) {
	live, old := newSecKey(t, ".", dns.RSASHA256, 257), newSecKey(t, ".", dns.RSASHA256, 257, 5)
	revoked := secKey{dns.Copy(old.rr).(*dns.DNSKEY), old.priv}
	revoked.rr.Flags |= dns.REVOKE
	set, ds := setOf(revoked.rr, live.rr), setOf(old.ds(dns.SHA256), live.ds(dns.SHA256))
	want(t, "both", check().dnskeys(".", ds, set, sigsOf(revoked.sign(t, set), live.sign(t, set))), secSecure, bogusNone)
	want(t, "only the revoked one", check().dnskeys(".", ds, set, sigsOf(revoked.sign(t, set))), secBogus, bogusNoKey)
}

func TestAlgorithmRollover(t *testing.T) {
	a, b := newSecKey(t, "example.", dns.RSASHA256, 257), newSecKey(t, "example.", dns.ECDSAP256SHA256, 257)
	set := setOf(a.rr)
	want(t, "the DS of the new key first", check().dnskeys("example.", setOf(b.ds(2), a.ds(2)), set, sigsOf(a.sign(t, set))), secSecure, bogusNone)
	set = setOf(a.rr, b.rr)
	n := countChecks(t)
	broken := tamper(t, a.sign(t, set), 9)
	want(t, "two digests of one key", check().dnskeys("example.", setOf(a.ds(2), a.ds(4)), set, sigsOf(broken)), secBogus, bogusSignature)
	if n.Load() != 1 {
		t.Errorf("%d checks of one signature by one key", n.Load())
	}
	want(t, "both sign, twice the same record", check().dnskeys("EXAMPLE.", setOf(a.ds(2)), append(set, set...), sigsOf(b.sign(t, set), a.sign(t, set))), secSecure, bogusNone)
}

// Records come from a packet with compressed names, and the letters of names inside them are lowered to sign.
func TestSetsFromAPacket(t *testing.T) {
	z := newSecZone(t, "example.", dns.ED25519)
	for _, r := range [][]string{
		{"example. 300 IN NS NS1.Example.", "example. 300 IN NS ns2.EXAMPLE."},
		{"example. 300 IN MX 10 Mail.Example.", "example. 300 IN MX 9 mail.example."},
		{"example. 300 IN SOA NS1.Example. Host.Example. 1 2 3 4 5"},
		{"a.example. 300 IN CNAME WWW.Example."},
		{"a.example. 300 IN DNAME WWW.Example."},
		{"a.example. 300 IN SRV 1 2 3 WWW.Example."},
		{"a.example. 300 IN NSEC B.Example. A NS RRSIG NSEC TYPE1234"},
		{"abcd.example. 300 IN NSEC3 1 0 0 - 2T7B4G4VSA5SMI47K61MV5BV1A22BOJR A RRSIG"},
		{`a.example. 300 IN TXT "" "a\\b\"c" "\000\255"`},
		{`a.example. 300 IN HTTPS 1 . alpn="h3,h2" ipv4hint=192.0.2.1 ipv6hint=2001:db8::1`},
		{`a.example. 300 IN TYPE65000 \# 4 01020304`},
		{`\000a.b\.c.example. 300 IN A 192.0.2.1`},
	} {
		set := rrs(t, r...)
		m := &dns.Msg{Compress: true, Answer: append(slices.Clone(set), z.zsk.sign(t, set))}
		b, err := m.Pack()
		if err != nil {
			t.Fatal(r, err)
		}
		var got dns.Msg
		if err := got.Unpack(b); err != nil {
			t.Fatal(r, err)
		}
		last := len(got.Answer) - 1
		want(t, r[0], check().rrset("example.", z.keys, got.Answer[:last], sigsOf(got.Answer[last].(*dns.RRSIG))), secSecure, bogusNone)
	}
}

// Large sets use up the lookup sooner: their checks cost more.
func TestLargeSetsCountForMore(t *testing.T) {
	z := newSecZone(t, "example.", dns.ED25519)
	var set []dns.RR
	for i := range 100 {
		set = append(set, rrs(t, fmt.Sprintf(`www.example. 300 IN TXT "%s%d"`, strings.Repeat("x", 200), i))...)
	}
	good := z.zsk.sign(t, set)
	n := countChecks(t)
	v := check()
	want(t, "good", v.rrset("example.", z.keys, set, sigsOf(good)), secSecure, bogusNone)
	if v.left > maxSigChecks-5 {
		t.Errorf("%d left after a set of 20 KB", v.left)
	}
	var bad []*dns.RRSIG
	for i := range maxSetChecks {
		bad = append(bad, tamper(t, good, i))
	}
	n.Store(0)
	want(t, "bad", check().rrset("example.", z.keys, set, bad), secUnchecked, bogusNone)
	if n.Load() > 6 {
		t.Errorf("%d checks of a set of 20 KB", n.Load())
	}
}

// A key that is not on the curve cannot have signed anything.
func TestBrokenKey(t *testing.T) {
	z := newSecZone(t, "example.", dns.ECDSAP256SHA256)
	k := dns.Copy(z.zsk.rr).(*dns.DNSKEY)
	k.PublicKey = base64.StdEncoding.EncodeToString(make([]byte, 64))
	s := dns.Copy(z.dataSigs[0]).(*dns.RRSIG)
	s.KeyTag = k.KeyTag()
	want(t, "off the curve", check().rrset("example.", setOf(k), z.data, sigsOf(s)), secBogus, bogusSignature)
}

// miekg/dns accepts an ECDSA signature padded with zeros; it is not the signature of RFC 6605.
func TestPaddedECDSASignature(t *testing.T) {
	for _, alg := range []uint8{dns.ECDSAP256SHA256, dns.ECDSAP384SHA384} {
		z := newSecZone(t, "example.", alg)
		b, _ := base64.StdEncoding.DecodeString(z.dataSigs[0].Signature)
		b = slices.Insert(b, len(b)/2, 0)
		b = slices.Insert(b, 0, 0)
		s := dns.Copy(z.dataSigs[0]).(*dns.RRSIG)
		s.Signature = base64.StdEncoding.EncodeToString(b)
		if err := s.Verify(z.zsk.rr, z.data); err != nil {
			t.Log("miekg/dns refuses it now:", err)
		}
		want(t, dns.AlgorithmToString[alg], check().rrset("example.", z.keys, z.data, sigsOf(s)), secBogus, bogusSignature)
	}
}

func TestEveryBitOfASignature(t *testing.T) {
	for _, alg := range []uint8{dns.ECDSAP256SHA256, dns.ED25519} {
		z := newSecZone(t, "example.", alg)
		for bit := range 512 {
			sigs := sigsOf(tamper(t, z.dataSigs[0], bit))
			if got := check().rrset("example.", z.keys, z.data, sigs); got.status != secBogus {
				t.Fatalf("algorithm %d, bit %d: %+v", alg, bit, got)
			}
		}
	}
}

// The reason says the most that was learnt, whatever the order of the signatures.
func TestReasonOfSeveralSignatures(t *testing.T) {
	z := newSecZone(t, "example.", dns.ED25519)
	now := uint32(secNow.Unix())
	expired := z.zsk.sign(t, z.data, func(s *dns.RRSIG) { s.Inception, s.Expiration = now-30*day, now-10*day })
	stranger := dns.Copy(z.dataSigs[0]).(*dns.RRSIG)
	stranger.KeyTag++
	broken := tamper(t, z.dataSigs[0], 5)
	for name, c := range map[string]struct {
		sigs   []*dns.RRSIG
		reason bogusReason
	}{
		"stranger":                   {sigsOf(stranger), bogusNoKey},
		"expired and a stranger":     {sigsOf(expired, stranger), bogusExpired},
		"broken and expired":         {sigsOf(broken, expired, stranger), bogusSignature},
		"stranger, expired, broken":  {sigsOf(stranger, expired, broken), bogusSignature},
		"broken before anything new": {sigsOf(broken, stranger), bogusSignature},
	} {
		want(t, name, check().rrset("example.", z.keys, z.data, c.sigs), secBogus, c.reason)
	}
	among := sigsOf(broken, expired, z.dataSigs[0])
	want(t, "one good among bad", check().rrset("example.", z.keys, z.data, among), secSecure, bogusNone)
}

func TestKeyTagCollisions(t *testing.T) {
	z := newSecZone(t, "example.", dns.ED25519)
	keys := func(junk int) []dns.RR {
		var out []dns.RR
		for i := range junk {
			out = append(out, junkKey(t, "example.", z.zsk.rr.KeyTag(), i))
		}
		return append(out, z.zsk.rr)
	}
	n := countChecks(t)
	want(t, "four keys of one tag", check().rrset("example.", keys(3), z.data, z.dataSigs), secSecure, bogusNone)
	want(t, "eight keys of one tag", check().rrset("example.", keys(7), z.data, z.dataSigs), secSecure, bogusNone)
	if n.Load() != 4+8 {
		t.Errorf("%d checks", n.Load())
	}
	want(t, "nine keys of one tag", check().rrset("example.", keys(8), z.data, z.dataSigs), secUnchecked, bogusNone)
}

// KeyTrap: many keys of one tag and many signatures stop at the limits.
func TestKeyTrap(t *testing.T) {
	z := newSecZone(t, "example.", dns.ED25519)
	keys := setOf(z.zsk.rr)
	for i := range maxZoneRecords - 1 {
		keys = append(keys, junkKey(t, "example.", z.zsk.rr.KeyTag(), i))
	}
	slices.Reverse(keys) // the real key is tried last
	var sigs []*dns.RRSIG
	for i := range maxZoneRecords {
		sigs = append(sigs, tamper(t, z.dataSigs[0], i))
	}
	n := countChecks(t)
	v := check()
	for i := range 6 {
		before := n.Load()
		want(t, fmt.Sprint("set ", i), v.rrset("example.", keys, z.data, sigs), secUnchecked, bogusNone)
		if made := n.Load() - before; made > maxSetChecks {
			t.Errorf("set %d: %d checks", i, made)
		}
	}
	if n.Load() != maxSigChecks || v.left != 0 {
		t.Errorf("%d checks, %d left", n.Load(), v.left)
	}
	want(t, "a good set after the budget", v.rrset("example.", z.keys, z.data, z.dataSigs), secUnchecked, bogusNone)
	want(t, "keys after the budget", v.dnskeys("example.", z.ds, z.keys, z.keySigs), secUnchecked, bogusNone)
	if n.Load() != maxSigChecks {
		t.Errorf("%d checks after the budget", n.Load())
	}
}

// The last check of the budget failing is still a failure when there was nothing else to check.
func TestBudgetSpentToTheEnd(t *testing.T) {
	z := newSecZone(t, "example.", dns.ED25519)
	v := check()
	v.left = 1
	want(t, "last check", v.rrset("example.", z.keys, z.data, sigsOf(tamper(t, z.dataSigs[0], 1))), secBogus, bogusSignature)
}

func TestInputLimits(t *testing.T) {
	z := newSecZone(t, "example.", dns.ED25519)
	n := countChecks(t)
	many := func(count int, rr dns.RR) []dns.RR {
		var out []dns.RR
		for range count {
			out = append(out, dns.Copy(rr))
		}
		return out
	}
	var sigs []*dns.RRSIG
	for range maxZoneRecords + 1 {
		sigs = append(sigs, z.dataSigs[0])
	}
	txt := &dns.TXT{Hdr: dns.RR_Header{Name: z.www, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
		Txt: []string{strings.Repeat("x", 255)}}
	a := &dns.A{Hdr: dns.RR_Header{Name: z.www, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 1)}
	for name, got := range map[string]verdict{
		"records":          check().rrset("example.", z.keys, many(maxSetRecords+1, a), z.dataSigs),
		"bytes":            check().rrset("example.", z.keys, many(200, txt), z.dataSigs),
		"signatures":       check().rrset("example.", z.keys, z.data, sigs),
		"keys":             check().rrset("example.", many(maxZoneRecords+1, z.zsk.rr), z.data, z.dataSigs),
		"DS records":       check().dnskeys("example.", many(maxZoneRecords+1, z.ds[0]), z.keys, z.keySigs),
		"strange DNSKEYs":  check().dnskeys("example.", z.ds, many(maxZoneRecords+1, junkKey(t, "example.", 1, 1)), z.keySigs),
		"DNSKEY records":   check().dnskeys("example.", z.ds, many(maxZoneRecords+1, z.ksk.rr), z.keySigs),
		"no records":       check().rrset("example.", z.keys, nil, z.dataSigs),
		"no records, keys": check().dnskeys("example.", z.ds, nil, z.keySigs),
	} {
		if name == "no records, keys" {
			want(t, name, got, secBogus, bogusNoKey)
			continue
		}
		want(t, name, got, secUnchecked, bogusNone)
	}
	if n.Load() != 0 {
		t.Errorf("%d checks", n.Load())
	}
}

func TestCancelledLookup(t *testing.T) {
	z := newSecZone(t, "example.", dns.ED25519)
	n := countChecks(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for range 20 { // a free slot and a cancelled context are both ready: it must never win
		got := newValidation(ctx, secNow).rrset("example.", z.keys, z.data, z.dataSigs)
		want(t, "cancelled", got, secUnchecked, bogusNone)
	}

	old := sigSlots
	sigSlots = make(chan struct{}, 1)
	sigSlots <- struct{}{} // taken
	t.Cleanup(func() { sigSlots = old })
	ctx, cancel = context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	v := newValidation(ctx, secNow)
	done := make(chan verdict)
	go func() { done <- v.rrset("example.", z.keys, z.data, z.dataSigs) }()
	select {
	case got := <-done:
		want(t, "gave up waiting", got, secUnchecked, bogusNone)
	case <-time.After(5 * time.Second):
		t.Fatal("still waiting for a slot")
	}
	if n.Load() != 0 || v.left != maxSigChecks {
		t.Errorf("%d checks, %d left", n.Load(), v.left)
	}
}

func TestChecksAtOnce(t *testing.T) {
	if cap(sigSlots) != runtime.GOMAXPROCS(0) {
		t.Fatalf("%d slots", cap(sigSlots))
	}
	z := newSecZone(t, "example.", dns.ED25519)
	oldSlots, oldVerify := sigSlots, verifySig
	t.Cleanup(func() { sigSlots, verifySig = oldSlots, oldVerify })
	sigSlots = make(chan struct{}, 2)
	var running, most atomic.Int32
	verifySig = func(s *dns.RRSIG, k *dns.DNSKEY, set []dns.RR) error {
		now := running.Add(1)
		for m := most.Load(); now > m && !most.CompareAndSwap(m, now); m = most.Load() {
		}
		time.Sleep(10 * time.Millisecond)
		running.Add(-1)
		return oldVerify(s, k, set)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			want(t, "in turn", check().rrset("example.", z.keys, z.data, z.dataSigs), secSecure, bogusNone)
		})
	}
	wg.Wait()
	if most.Load() > 2 || len(sigSlots) != 0 {
		t.Errorf("%d at once, %d slots held", most.Load(), len(sigSlots))
	}
}

// secContent is what a signature covers of a record set, apart from the signed TTL.
func secContent(set []dns.RR) string {
	var out []string
	for _, rr := range set {
		c := dns.Copy(rr)
		c.Header().Name, c.Header().Ttl = dns.CanonicalName(c.Header().Name), 0
		out = append(out, c.String())
	}
	slices.Sort(out)
	return strings.Join(slices.Compact(out), "\n")
}

func secSigned(t testing.TB, s *dns.RRSIG) string {
	b, err := base64.StdEncoding.DecodeString(s.Signature)
	if err != nil {
		return "not base64"
	}
	return fmt.Sprint(s.TypeCovered, s.Algorithm, s.Labels, s.OrigTtl, s.Expiration, s.Inception, s.KeyTag,
		dns.CanonicalName(s.Hdr.Name), dns.CanonicalName(s.SignerName), b)
}

// The processes of a fuzz run share nothing but the messages: with other keys in each, no signature would ever fit there,
// and the fuzz tests would find nothing.
func TestSignaturesAreTheSameInEveryProcess(t *testing.T) {
	set := rrs(t, "www.example. 300 IN A 192.0.2.1")
	for alg, want := range map[uint8]string{
		dns.ED25519:         "gOvy3VS51ikXEPuO",
		dns.ECDSAP256SHA256: "yAVnSWwmaUwtnr1V",
		dns.ECDSAP384SHA384: "rkp+qEItdxlHizVG",
	} {
		if got := newSecKey(t, "example.", alg, dns.ZONE).sign(t, set).Signature; !strings.HasPrefix(got, want) {
			t.Errorf("algorithm %d: signature %s, want %s...", alg, got, want)
		}
	}
}

// Whatever is done to a signed answer, only what was signed is secure.
func FuzzSignedSet(f *testing.F) {
	var keys []dns.RR
	signed := map[string]string{} // signature to records
	var ds []dns.RR
	add := func(set []dns.RR, sig *dns.RRSIG) {
		signed[secSigned(f, sig)] = secContent(set)
		m := &dns.Msg{Answer: append(slices.Clone(set), sig)}
		b, err := m.Pack()
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	var zones []*secZone
	for _, alg := range secAlgorithms {
		if alg == dns.RSASHA256 || alg == dns.RSASHA512 {
			continue // every process has RSA keys of its own
		}
		z := newSecZone(f, "example.", alg)
		zones = append(zones, z)
		keys = append(keys, z.zsk.rr)
		ds = append(ds, z.ds[0])
		add(z.data, z.dataSigs[0])
	}
	all := slices.Clone(keys)
	for _, z := range zones {
		all = append(all, z.ksk.rr)
	}
	for _, z := range zones {
		add(all, z.ksk.sign(f, all))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		m := new(dns.Msg)
		if m.Unpack(b) != nil {
			return
		}
		var set []dns.RR
		var sigs []*dns.RRSIG
		for _, rr := range m.Answer {
			if s, ok := rr.(*dns.RRSIG); ok {
				sigs = append(sigs, s)
			} else {
				set = append(set, rr)
			}
		}
		for name, got := range map[string]verdict{
			"data":   check().rrset("example.", all, set, sigs),
			"DNSKEY": check().dnskeys("example.", ds, set, sigs),
		} {
			if got.status == secInsecure {
				t.Fatalf("%s: insecure", name)
			}
			if got.status != secSecure && got.wildcard == "" {
				continue
			}
			content := secContent(set)
			if got.wildcard != "" {
				t.Fatalf("%s: no wildcard was signed: %q\n%s", name, got.wildcard, content)
			}
			if !slices.ContainsFunc(sigs, func(s *dns.RRSIG) bool { return signed[secSigned(t, s)] == content }) {
				t.Fatalf("%s: secure, but never signed:\n%s", name, content)
			}
		}
	})
}

func BenchmarkSignedSet(b *testing.B) {
	for _, c := range []struct {
		name string
		alg  uint8
		bits int
	}{
		{"RSA-2048", dns.RSASHA256, 2048}, {"RSA-4096", dns.RSASHA256, 4096}, {"P-256", dns.ECDSAP256SHA256, 256},
		{"P-384", dns.ECDSAP384SHA384, 384}, {"Ed25519", dns.ED25519, 256},
	} {
		b.Run(c.name, func(b *testing.B) {
			key := newSecKey(b, "example.", c.alg, dns.ZONE, 0, c.bits)
			keys, data := setOf(key.rr), rrs(b, "www.example. 300 IN A 192.0.2.1", "www.example. 300 IN A 192.0.2.2")
			sigs := sigsOf(key.sign(b, data))
			b.ReportAllocs()
			for b.Loop() {
				if got := check().rrset("example.", keys, data, sigs); got.status != secSecure {
					b.Fatal(got)
				}
			}
		})
	}
}
