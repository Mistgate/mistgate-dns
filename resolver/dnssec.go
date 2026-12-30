package resolver

import (
	"context"
	"encoding/base64"
	"math/big"
	"runtime"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// DNSSEC: is a record set what its zone signed? No network, no proofs of absence, and nothing that answers people calls
// this yet. miekg/dns does the mathematics of a signature; its time, wildcards, the edge of the zone and which key to
// believe are decided here (RFC 4035 section 5).

// secStatus is the outcome of a check. The zero value claims nothing.
type secStatus uint8

const (
	secUnchecked secStatus = iota // could not tell: a limit, a cancelled lookup, a key we do not use
	secSecure                     // signed by a key that the parent's DS set vouches for
	secInsecure                   // the parent's DS set names nothing we can check: the zone counts as unsigned
	secBogus                      // should be signed and is not
)

// bogusReason says why. A larger value tells more, and wins when the signatures of a set fail differently.
type bogusReason uint8

const (
	bogusNone      bogusReason = iota
	bogusNoSig                 // no signature of the zone covers the set
	bogusNoKey                 // no key that may be believed made the signature
	bogusExpired               // the signature is outside its time
	bogusSignature             // the signature does not match the records
)

type verdict struct {
	status   secStatus
	reason   bogusReason // set with secBogus
	ttl      uint32      // set with secSecure, secInsecure and wildcard: the result is kept no longer than this
	wildcard string      // the records were made from this wildcard: unchecked until a proof says no closer name exists
	why      uncheckedWhy
}

func bogus(r bogusReason) verdict { return verdict{status: secBogus, reason: r} }

// The limits of one lookup. Without them a zone with many keys of one tag and many signatures costs seconds of CPU
// (KeyTrap, CVE-2023-50387). Past a limit the answer is "unchecked": we did not see enough to call it forged.
const (
	maxSigChecks   = 32 // signature checks of one lookup; a large set counts for more, see check
	maxSetChecks   = 8  // of them for one record set
	maxDSFailures  = 4  // DS digests that do not match the key with their tag
	maxZoneRecords = 32 // DS or DNSKEY records of a zone, and signatures of one set
	maxSetRecords  = 256
	maxSetBytes    = 32 << 10
)

// A clock may be this far off, in seconds: a tenth of the signature's life within these bounds, as in Unbound.
const minSkew, maxSkew = 3600, 86400

// sigSlots bounds the signature checks that run at once in the process: one client may ask for many names a second,
// and the machine has other work.
var sigSlots = make(chan struct{}, runtime.GOMAXPROCS(0))

// verifySig is a variable so that tests can count and hold the checks.
var verifySig = (*dns.RRSIG).Verify

// rootAnchors are the keys of the root, from https://data.iana.org/root-anchors/root-anchors.xml. 20326 is revoked on
// 2027-01-11 and gone on 2027-03-22: remove it then. The keys of the root are believed a day at a time.
func rootAnchors() []dns.RR {
	anchor := func(tag uint16, digest string) dns.RR {
		return &dns.DS{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeDS, Class: dns.ClassINET, Ttl: 86400},
			KeyTag: tag, Algorithm: dns.RSASHA256, DigestType: dns.SHA256, Digest: digest}
	}
	return []dns.RR{
		anchor(20326, "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D"),
		anchor(38696, "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16"),
	}
}

// validation is what one client lookup may still spend on signatures. It is not safe for concurrent use.
type validation struct {
	ctx    context.Context
	now    uint32 // seconds, as signature times are written
	left   int    // of maxSigChecks
	hashed int    // NSEC3 names, of maxHashes
}

func newValidation(ctx context.Context, now time.Time) *validation {
	return &validation{ctx: ctx, now: uint32(now.Unix()), left: maxSigChecks}
}

// dnskeys checks the DNSKEY set of zone against its DS set, which the caller has verified with the parent's keys (or
// rootAnchors). The set is believed only if a key that a DS names has signed it: that one key of the set matches says
// nothing about the others (CVE-2025-25188).
func (v *validation) dnskeys(zone string, ds, set []dns.RR, sigs []*dns.RRSIG) verdict {
	zone = dns.CanonicalName(zone)
	if len(ds) == 0 || len(ds) > maxZoneRecords {
		return verdict{} // no DS at hand is not a proof that there is none
	}
	var own []*dns.DS
	for _, rr := range ds {
		if d, ok := rr.(*dns.DS); ok && ownedBy(&d.Hdr, zone) {
			own = append(own, d)
		}
	}
	if len(own) == 0 {
		return bogus(bogusNoKey)
	}
	ttl := own[0].Hdr.Ttl
	for _, d := range own {
		ttl = min(ttl, d.Hdr.Ttl)
	}
	usable := usableDS(own)
	if len(usable) == 0 {
		return verdict{status: secInsecure, ttl: ttl} // the DS set alone decides this
	}
	if len(set) > maxZoneRecords {
		return verdict{}
	}

	var named []dns.RR // the keys of the set that a DS names
	failures, cut := 0, false
keys:
	for _, rr := range set {
		k, ok := rr.(*dns.DNSKEY)
		if !ok || !zoneKey(k, zone) {
			continue
		}
		tag := k.KeyTag()
		for _, d := range usable {
			if d.KeyTag != tag || d.Algorithm != k.Algorithm {
				continue
			}
			if failures == maxDSFailures {
				cut = true
				break keys
			}
			if made := k.ToDS(d.DigestType); made != nil && strings.EqualFold(made.Digest, d.Digest) {
				named = append(named, k)
				break
			}
			failures++
		}
	}
	out := bogus(bogusNoKey)
	if len(named) > 0 {
		out = v.rrset(zone, named, set, sigs)
		out.ttl = min(out.ttl, ttl) // a key that the parent has replaced is not believed for longer than its DS
	}
	if cut && out.status == secBogus {
		return verdict{} // a key we did not look at might have done
	}
	return out
}

// rrset checks one record set against the signatures of zone. keys is a DNSKEY set that dnskeys found secure. A DS set
// belongs to the parent of its owner, so zone is the parent there.
func (v *validation) rrset(zone string, keys, set []dns.RR, sigs []*dns.RRSIG) verdict {
	zone = dns.CanonicalName(zone)
	if len(set) == 0 || len(set) > maxSetRecords || len(keys) > maxZoneRecords || len(sigs) > maxZoneRecords {
		return verdict{}
	}
	size := 0
	for _, rr := range set {
		size += dns.Len(rr)
	}
	if size > maxSetBytes {
		return verdict{}
	}
	set, ttl, ok := oneSet(set)
	if !ok {
		return bogus(bogusSignature)
	}
	owner, rrtype := set[0].Header().Name, set[0].Header().Rrtype
	if !dns.IsSubDomain(zone, owner) {
		return bogus(bogusNoSig)
	}
	type signer struct {
		key    *dns.DNSKEY
		tag    uint16
		usable bool
	}
	var signing []signer // each key is looked at once, however many signatures name it
	for _, rr := range keys {
		if k, ok := rr.(*dns.DNSKEY); ok && zoneKey(k, zone) {
			signing = append(signing, signer{k, k.KeyTag(), usableKey(k)})
		}
	}
	labels := dns.CountLabel(owner)
	if strings.HasPrefix(owner, "*.") {
		labels-- // RFC 4034 section 3.1.3: the asterisk is not counted
	}

	reason, checks, unusable := bogusNoSig, 0, false
	for _, sig := range sigs {
		// Fewer labels than the owner has: the server made the set from a wildcard. It must be a wildcard of this zone,
		// and keys and DS records are never made so.
		n := int(sig.Labels)
		if sig.TypeCovered != rrtype || sig.Hdr.Class != dns.ClassINET || dns.CanonicalName(sig.Hdr.Name) != owner ||
			dns.CanonicalName(sig.SignerName) != zone || n > labels || n < dns.CountLabel(zone) ||
			n < labels && (rrtype == dns.TypeDNSKEY || rrtype == dns.TypeDS) {
			continue
		}
		left, inTime := timeLeft(sig, v.now)
		if !inTime {
			reason = max(reason, bogusExpired)
			continue
		}
		reason = max(reason, bogusNoKey)
		short := wrongLength(sig)
		for _, k := range signing {
			if k.tag != sig.KeyTag || k.key.Algorithm != sig.Algorithm {
				continue
			}
			if !k.usable {
				unusable = true
				continue
			}
			if short {
				reason = bogusSignature
				continue
			}
			if checks == maxSetChecks {
				return verdict{}
			}
			good, done := v.check(sig, k.key, set, size)
			if !done {
				return verdict{}
			}
			checks++
			if !good {
				reason = bogusSignature
				continue
			}
			ttl = min(ttl, sig.Hdr.Ttl, sig.OrigTtl, left)
			if n < labels {
				return verdict{ttl: ttl, wildcard: "*." + lastLabels(owner, n)}
			}
			return verdict{status: secSecure, ttl: ttl}
		}
	}
	// A key we do not use may well have signed. A failed check beside it says nothing: tags collide.
	if unusable {
		return unchecked(whyKey)
	}
	return bogus(reason)
}

// check makes one signature check, if the lookup may still make one. done is false if it was not made. miekg/dns packs and
// sorts the set anew for each check, which for a large set costs far more than the mathematics: every 4 KB of size count
// as one more check.
func (v *validation) check(sig *dns.RRSIG, k *dns.DNSKEY, set []dns.RR, size int) (good, done bool) {
	if v.left <= 0 || v.ctx.Err() != nil {
		return false, false
	}
	select {
	case sigSlots <- struct{}{}:
	case <-v.ctx.Done():
		return false, false
	}
	defer func() { <-sigSlots }()
	v.left -= 1 + size/4096
	return verifySig(sig, k, set) == nil, true
}

// oneSet copies the records with their owners spelled alike, which miekg/dns needs and servers do not promise. ttl is
// the shortest of theirs. ok is false if they are not one set of class IN.
func oneSet(rrs []dns.RR) (set []dns.RR, ttl uint32, ok bool) {
	first := rrs[0].Header()
	owner, ttl := dns.CanonicalName(first.Name), first.Ttl
	for _, rr := range rrs {
		h := rr.Header()
		if h.Class != dns.ClassINET || h.Rrtype != first.Rrtype || dns.CanonicalName(h.Name) != owner {
			return nil, 0, false
		}
		c := dns.Copy(rr)
		c.Header().Name = owner
		set = append(set, c)
		ttl = min(ttl, h.Ttl)
	}
	return set, ttl, true
}

func ownedBy(h *dns.RR_Header, zone string) bool {
	return h.Class == dns.ClassINET && dns.CanonicalName(h.Name) == zone
}

// zoneKey reports a key that may sign for zone (RFC 4034 section 2.1). A revoked key (RFC 5011) signs only to say that
// it is revoked.
func zoneKey(k *dns.DNSKEY, zone string) bool {
	return ownedBy(&k.Hdr, zone) && k.Flags&dns.ZONE != 0 && k.Flags&dns.REVOKE == 0 && k.Protocol == 3
}

// usableAlgorithm lists what we check. RFC 9905 ends SHA-1 (algorithms 5 and 7); miekg/dns has no Ed448.
func usableAlgorithm(a uint8) bool {
	switch a {
	case dns.RSASHA256, dns.RSASHA512, dns.ECDSAP256SHA256, dns.ECDSAP384SHA384, dns.ED25519:
		return true
	}
	return false
}

// usableDS returns the DS records that can be checked. If there is none, the zone counts as unsigned (RFC 4035 section
// 5.2, RFC 6840 section 5.2, RFC 9905 section 2). SHA-1 digests are not used next to SHA-2 ones (RFC 4509 section 3).
func usableDS(all []*dns.DS) []*dns.DS {
	var sha1, sha2 []*dns.DS
	for _, d := range all {
		if !usableAlgorithm(d.Algorithm) {
			continue
		}
		switch d.DigestType {
		case dns.SHA1:
			sha1 = append(sha1, d)
		case dns.SHA256, dns.SHA384:
			sha2 = append(sha2, d)
		}
	}
	if len(sha2) > 0 {
		return sha2
	}
	return sha1
}

// usableKey reports a key whose signatures we check. Go refuses RSA keys under 1024 bits and exponents over 31 bits,
// miekg/dns moduli over 4096 bits (RFC 3110 has the layout). Other resolvers accept some of these, so their signatures
// are not forgeries to us, only unchecked. The same goes for leading zeros, which RFC 3110 forbids. A key that is merely
// broken stays usable and fails its check.
func usableKey(k *dns.DNSKEY) bool {
	if !usableAlgorithm(k.Algorithm) {
		return false
	}
	if k.Algorithm != dns.RSASHA256 && k.Algorithm != dns.RSASHA512 {
		return true
	}
	b, err := base64.StdEncoding.DecodeString(k.PublicKey)
	if err != nil || len(b) < 3 {
		return true
	}
	size, off := int(b[0]), 1
	if size == 0 {
		size, off = int(b[1])<<8|int(b[2]), 3
	}
	if off+size > len(b) {
		return true
	}
	if size > 0 && b[off] == 0 || off+size < len(b) && b[off+size] == 0 {
		return false
	}
	exponent, modulus := new(big.Int).SetBytes(b[off:off+size]), new(big.Int).SetBytes(b[off+size:])
	return exponent.BitLen() <= 31 && modulus.BitLen() >= 1024 && modulus.BitLen() <= 4096
}

// wrongLength reports an ECDSA signature that is not two numbers of the curve's size (RFC 6605 section 4). miekg/dns
// halves whatever it gets, so a signature padded with zeros would pass.
func wrongLength(sig *dns.RRSIG) bool {
	want := 64
	switch sig.Algorithm {
	case dns.ECDSAP256SHA256:
	case dns.ECDSAP384SHA384:
		want = 96
	default:
		return false
	}
	b, err := base64.StdEncoding.DecodeString(sig.Signature)
	return err != nil || len(b) != want
}

// timeLeft returns the seconds until the signature expires, and whether it may be used now. Signature times are serial
// numbers that wrap (RFC 1982), so only their differences mean something.
func timeLeft(sig *dns.RRSIG, now uint32) (left uint32, ok bool) {
	life := int32(sig.Expiration - sig.Inception)
	skew := min(max(life/10, minSkew), maxSkew)
	early, rest := int32(sig.Inception-now), int32(sig.Expiration-now)
	if life < 0 || early > skew || rest < -skew {
		return 0, false
	}
	return uint32(max(rest, 0)), true
}
