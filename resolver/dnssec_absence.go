package resolver

import (
	"bytes"
	"slices"
	"strings"

	"github.com/miekg/dns"
)

// DNSSEC: the proofs that something is not there, with NSEC (RFC 4035 section 5.4, RFC 6840 section 4) or NSEC3
// (RFC 5155 section 8, RFC 9276). Nothing that answers people calls this yet. rrset verifies each record before it is
// read, out of the same budget.

// bogusNoProof: the signatures may be good, but what had to be proven is not.
const bogusNoProof = bogusSignature + 1

const (
	maxSection      = 128 // records of a section that are looked at
	maxProofRecords = 8   // NSEC or NSEC3 records of one response: a proof takes three
	maxHashes       = 32  // NSEC3 names hashed in one lookup
	maxIterations   = 50  // above it a proof is not worked out (RFC 9276 section 3.2)
	maxSaltBytes    = 64  // no salt is recommended; the wire allows 255
)

// absence is what the verified records of one response can prove. secSecure: proven. secInsecure: an Opt-Out span
// leaves room for an unsigned delegation, so it is not proven and not forged. secBogus: not proven. secUnchecked: out
// of hashes.
type absence interface {
	noName(name string) secStatus
	noData(name string, qtype uint16) secStatus
	noCloser(name, encloser string) secStatus
	delegation(child string) secStatus
}

// noName checks an NXDOMAIN of zone: there is no such name, and no wildcard stands in for it. authority is that section
// of the response, keys is a DNSKEY set that dnskeys found secure.
func (v *validation) noName(zone string, keys, authority []dns.RR, name string) verdict {
	return v.prove(zone, keys, authority, name, true, func(a absence, name string) secStatus { return a.noName(name) })
}

// noData checks an answer without records: the name, or the wildcard that answers for it, has none of qtype. A record of
// the name itself is taken without a look at the names above: a zone has no names below its DNAME (RFC 6672 section 2.4).
func (v *validation) noData(zone string, keys, authority []dns.RR, name string, qtype uint16) verdict {
	return v.prove(zone, keys, authority, name, true, func(a absence, name string) secStatus { return a.noData(name, qtype) })
}

// expansion completes the verdict of rrset on records made from a wildcard: they are secure if no name closer to name
// than the wildcard exists. Other verdicts are returned as they are.
func (v *validation) expansion(zone string, keys, authority []dns.RR, name string, from verdict) verdict {
	if from.wildcard == "" {
		return from
	}
	encloser, ok := plainName(strings.TrimPrefix(from.wildcard, "*."))
	if !ok {
		return bogus(bogusNoProof)
	}
	out := v.prove(zone, keys, authority, name, false, func(a absence, name string) secStatus {
		if !below(name, encloser) {
			return secBogus
		}
		return a.noCloser(name, encloser)
	})
	out.ttl = min(out.ttl, from.ttl)
	return out
}

// delegation tells what zone says about child when a referral or a DS answer brings no DS set. secInsecure: child is,
// or with Opt-Out or too many iterations may be, delegated without a DS, so nothing below it can be checked. secSecure:
// child is no delegation, so it is still zone, also when a wildcard answers for a child that does not exist. Anything
// else: unproven, and the chain stops here. A name that nothing answers for is a matter for noName.
func (v *validation) delegation(zone string, keys, authority []dns.RR, child string) verdict {
	return v.prove(zone, keys, authority, child, false, func(a absence, child string) secStatus { return a.delegation(child) })
}

func (v *validation) prove(zone string, keys, authority []dns.RR, name string, soa bool,
	ask func(absence, string) secStatus) verdict {
	zone, zoneOK := plainName(zone)
	name, nameOK := plainName(name)
	if !zoneOK || !nameOK || !dns.IsSubDomain(zone, name) {
		return bogus(bogusNoProof)
	}
	proof, read := v.read(zone, keys, authority, soa)
	if proof == nil {
		return read
	}
	switch status := ask(proof, name); status {
	case secSecure, secInsecure:
		return verdict{status: status, ttl: read.ttl}
	case secBogus:
		return bogus(bogusNoProof)
	}
	return verdict{}
}

// read verifies the NSEC or NSEC3 records of a response and, with soa, the SOA beside them, and only then reads them.
// Without a proof the verdict says why; with one it carries the TTL.
func (v *validation) read(zone string, keys, authority []dns.RR, soa bool) (absence, verdict) {
	type id struct {
		owner  string
		rrtype uint16
	}
	sets, sigs := map[id][]dns.RR{}, map[id][]*dns.RRSIG{}
	var order []id
	var params *dns.NSEC3 // of the first NSEC3 record; all must agree
	records, nsecs := 0, 0
	if len(authority) > maxSection {
		return nil, verdict{}
	}
	for _, rr := range authority {
		key := id{rrtype: rr.Header().Rrtype}
		switch r := rr.(type) {
		case *dns.RRSIG:
			key.rrtype = r.TypeCovered
		case *dns.NSEC:
			records, nsecs = records+1, nsecs+1
		case *dns.NSEC3:
			// Records of a hash or with flags that we do not know say nothing (RFC 5155 sections 8.1 and 8.2).
			if r.Hash != dns.SHA1 || r.Flags > 1 || len(r.NextDomain) != 32 {
				continue
			}
			if len(r.Salt) > 2*maxSaltBytes {
				return nil, verdict{}
			}
			if params == nil {
				params = r
			} else if r.Iterations != params.Iterations || !strings.EqualFold(r.Salt, params.Salt) {
				return nil, bogus(bogusNoProof)
			}
			records++
		case *dns.SOA:
			if !soa {
				continue
			}
		default:
			continue
		}
		if key.rrtype != dns.TypeNSEC && key.rrtype != dns.TypeNSEC3 && key.rrtype != dns.TypeSOA {
			continue
		}
		var ok bool
		if key.owner, ok = plainName(rr.Header().Name); !ok {
			return nil, bogus(bogusNoProof)
		}
		if s, isSig := rr.(*dns.RRSIG); isSig {
			sigs[key] = append(sigs[key], s)
			continue
		}
		if key.rrtype == dns.TypeSOA && key.owner != zone {
			return nil, bogus(bogusNoProof)
		}
		if sets[key] == nil {
			order = append(order, key)
		}
		sets[key] = append(sets[key], rr)
	}
	if records > maxProofRecords {
		return nil, verdict{}
	}
	if records == 0 || nsecs > 0 && nsecs < records { // a zone has one kind of chain
		return nil, bogus(bogusNoProof)
	}

	out := verdict{status: secSecure, ttl: ^uint32(0)}
	for _, key := range order {
		got := v.rrset(zone, keys, sets[key], sigs[key])
		if got.wildcard != "" {
			return nil, bogus(bogusNoSig) // records of absence are never made from a wildcard
		}
		if got.status != secSecure {
			return nil, got
		}
		out.ttl = min(out.ttl, got.ttl)
		if s, ok := sets[key][0].(*dns.SOA); ok {
			out.ttl = min(out.ttl, s.Minttl) // RFC 2308 section 5
		}
	}
	if soa && sets[id{zone, dns.TypeSOA}] == nil {
		out.ttl = 0 // without the SOA a negative answer is not kept (RFC 2308 section 5)
	}
	// Only now are the iterations known to be the zone's own (RFC 9276 section 3.2).
	if params != nil && params.Iterations > maxIterations {
		return nil, verdict{status: secInsecure, ttl: out.ttl}
	}

	proof3 := &nsec3Proof{v: v, zone: zone}
	proof := &nsecProof{zone: zone}
	for _, key := range order {
		for _, rr := range sets[key] {
			switch r := rr.(type) {
			case *dns.NSEC:
				next, ok := plainName(r.NextDomain)
				if !ok {
					return nil, bogus(bogusNoProof)
				}
				proof.records = append(proof.records, nsec{key.owner, next, r.TypeBitMap})
			case *dns.NSEC3:
				// The owner is a hash, one label below the zone.
				labels := dns.SplitDomainName(key.owner)
				if len(labels) != dns.CountLabel(zone)+1 || len(labels[0]) != 32 {
					return nil, bogus(bogusNoProof)
				}
				proof3.iterations, proof3.salt = r.Iterations, r.Salt
				proof3.records = append(proof3.records, nsec3{labels[0], strings.ToLower(r.NextDomain), r.Flags&1 != 0, r.TypeBitMap})
			}
		}
	}
	if params != nil {
		return proof3, out
	}
	return proof, out
}

// plainName returns the one spelling of a name that is compared and hashed here: as on the wire, in lower case. In
// text, escapes and letter case give one name several.
func plainName(name string) (string, bool) {
	var wire [256]byte
	n, err := dns.PackDomainName(dns.Fqdn(name), wire[:], 0, nil, false)
	if err != nil {
		return "", false
	}
	for i, b := range wire[:n] { // a length byte is below 'A'
		if 'A' <= b && b <= 'Z' {
			wire[i] = b + 'a' - 'A'
		}
	}
	plain, _, err := dns.UnpackDomainName(wire[:n], 0)
	return plain, err == nil
}

// compareNames orders two plain names as RFC 4034 section 6.1 does: label by label from the root, each as a string of
// octets, and a name before the names below it.
func compareNames(a, b string) int {
	labels := func(name string) [][]byte {
		var wire [256]byte
		n, err := dns.PackDomainName(name, wire[:], 0, nil, false)
		var out [][]byte
		for i := 0; err == nil && i < n && wire[i] != 0; i += 1 + int(wire[i]) {
			out = append(out, wire[i+1:i+1+int(wire[i])])
		}
		slices.Reverse(out)
		return out
	}
	return slices.CompareFunc(labels(a), labels(b), bytes.Compare)
}

// below reports that name is under parent, not parent itself.
func below(name, parent string) bool { return name != parent && dns.IsSubDomain(parent, name) }

// wildcardOf is the wildcard right below name.
func wildcardOf(name string) string { return "*." + strings.TrimPrefix(name, ".") }

// The rest reads the type lists of NSEC and NSEC3 records, which are the same.

// barrier reports a delegation as the parent sees it, or a DNAME: the record says nothing about the names below it
// (RFC 6840 section 4.1).
func barrier(types []uint16) bool {
	return slices.Contains(types, dns.TypeDNAME) ||
		slices.Contains(types, dns.TypeNS) && !slices.Contains(types, dns.TypeSOA)
}

// lacks reports that the record of a name proves there is no qtype at it.
func lacks(types []uint16, qtype uint16) secStatus {
	has := func(t uint16) bool { return slices.Contains(types, t) }
	switch {
	case qtype == dns.TypeANY:
		// NXNAME marks a name that does not exist, for servers that sign answers as they go (RFC 9824).
		return proven(!slices.ContainsFunc(types, func(t uint16) bool {
			return t != dns.TypeRRSIG && t != dns.TypeNSEC && t != dns.TypeNXNAME
		}))
	case has(qtype) || has(dns.TypeCNAME): // a CNAME answers for every type (RFC 6840 section 4.3)
		return secBogus
	case qtype == dns.TypeDS:
		return proven(!has(dns.TypeSOA)) // the child's own record says nothing about the DS in the parent
	}
	return proven(!has(dns.TypeNS) || has(dns.TypeSOA)) // the parent's record says nothing about the child's types
}

// uncut reads the record of a name asked about its DS set (RFC 6840 section 4.4).
func uncut(types []uint16) secStatus {
	switch {
	case slices.Contains(types, dns.TypeDS) || slices.Contains(types, dns.TypeSOA):
		return secBogus // there is a DS set, or this is the child's record
	case slices.Contains(types, dns.TypeNS):
		return secInsecure
	}
	return secSecure
}

func proven(ok bool) secStatus {
	if ok {
		return secSecure
	}
	return secBogus
}

// NSEC: the records name their neighbours.

type nsec struct {
	owner, next string
	types       []uint16
}

type nsecProof struct {
	zone    string
	records []nsec
}

// find returns the record of name, or else one whose span holds it. nonTerminal: name exists after all, with nothing
// of its own and names below it.
func (p *nsecProof) find(name string) (match, cover *nsec, nonTerminal bool) {
	for i := range p.records {
		r := &p.records[i]
		if r.owner == name {
			return r, nil, false
		}
		// The last record of the chain points back to the apex: only there may next not be greater than the name.
		if compareNames(r.owner, name) < 0 && (r.next == p.zone || compareNames(name, r.next) < 0) &&
			!(below(name, r.owner) && barrier(r.types)) {
			cover = r
		}
	}
	return nil, cover, cover != nil && below(cover.next, name)
}

// closest is the longest ancestor of name that exists, as the record covering name shows it.
func closest(name string, r *nsec) string {
	return lastLabels(name, max(dns.CompareDomainName(name, r.owner), dns.CompareDomainName(name, r.next)))
}

func (p *nsecProof) noName(name string) secStatus {
	match, cover, nonTerminal := p.find(name)
	if match != nil || cover == nil || nonTerminal {
		return secBogus
	}
	match, cover, nonTerminal = p.find(wildcardOf(closest(name, cover)))
	return proven(match == nil && cover != nil && !nonTerminal)
}

func (p *nsecProof) noData(name string, qtype uint16) secStatus {
	match, cover, nonTerminal := p.find(name)
	switch {
	case match != nil:
		return lacks(match.types, qtype)
	case cover == nil:
		return secBogus
	case nonTerminal:
		return secSecure
	}
	// There is no such name, so a wildcard answers for it, and that one has nothing of qtype.
	match, _, nonTerminal = p.find(wildcardOf(closest(name, cover)))
	if match != nil {
		return lacks(match.types, qtype)
	}
	return proven(nonTerminal)
}

func (p *nsecProof) noCloser(name, encloser string) secStatus {
	_, cover, _ := p.find(name)
	return proven(cover != nil && closest(name, cover) == encloser)
}

func (p *nsecProof) delegation(child string) secStatus {
	match, cover, nonTerminal := p.find(child)
	if match == nil && cover != nil && !nonTerminal {
		match, _, nonTerminal = p.find(wildcardOf(closest(child, cover)))
	}
	if match != nil {
		return uncut(match.types)
	}
	return proven(nonTerminal)
}

// NSEC3: the records name hashes, so what exists is found by hashing.

type nsec3 struct {
	hash, next string
	optOut     bool
	types      []uint16
}

type nsec3Proof struct {
	v          *validation
	zone       string
	iterations uint16
	salt       string
	records    []nsec3
}

func (p *nsec3Proof) hash(name string) (string, bool) {
	if p.v.hashed >= maxHashes {
		return "", false
	}
	p.v.hashed++
	hash := dns.HashName(name, dns.SHA1, p.iterations, p.salt)
	return strings.ToLower(hash), hash != "" // an empty one would look covered
}

func (p *nsec3Proof) match(hash string) *nsec3 {
	for i := range p.records {
		if p.records[i].hash == hash {
			return &p.records[i]
		}
	}
	return nil
}

// cover returns a record whose span holds the hash. The last record of the chain, or the only one, wraps around.
func (p *nsec3Proof) cover(hash string) *nsec3 {
	for i := range p.records {
		r := &p.records[i]
		after, before := r.hash < hash, hash < r.next
		if r.hash < r.next && after && before || r.hash >= r.next && hash != r.hash && (after || before) {
			return r
		}
	}
	return nil
}

// encloser proves the closest encloser of a name that no record matches (RFC 5155 section 8.3): the longest ancestor
// with a record, where a record covers the name one label longer. It returns that covering record as next.
func (p *nsec3Proof) encloser(name, hash string) (ancestor string, next *nsec3, status secStatus) {
	for name != p.zone {
		ancestor = lastLabels(name, dns.CountLabel(name)-1)
		up, ok := p.hash(ancestor)
		if !ok {
			return "", nil, secUnchecked
		}
		if match := p.match(up); match != nil {
			if next = p.cover(hash); next == nil || barrier(match.types) {
				break
			}
			return ancestor, next, secSecure
		}
		name, hash = ancestor, up
	}
	return "", nil, secBogus
}

// optedOut is the outcome of a proof that rests on next covering a name that does not exist: with Opt-Out an unsigned
// delegation may be there (RFC 5155 section 9.2).
func optedOut(next *nsec3) secStatus {
	if next.optOut {
		return secInsecure
	}
	return secSecure
}

func (p *nsec3Proof) noName(name string) secStatus {
	hash, ok := p.hash(name)
	if !ok {
		return secUnchecked
	}
	if p.match(hash) != nil {
		return secBogus
	}
	ancestor, next, status := p.encloser(name, hash)
	if status != secSecure {
		return status
	}
	wildcard, ok := p.hash(wildcardOf(ancestor))
	if !ok {
		return secUnchecked
	}
	if p.cover(wildcard) == nil {
		return secBogus
	}
	return optedOut(next)
}

func (p *nsec3Proof) noData(name string, qtype uint16) secStatus {
	hash, ok := p.hash(name)
	if !ok {
		return secUnchecked
	}
	if match := p.match(hash); match != nil {
		return lacks(match.types, qtype)
	}
	ancestor, next, status := p.encloser(name, hash)
	if status != secSecure {
		return status
	}
	wildcard, ok := p.hash(wildcardOf(ancestor))
	if !ok {
		return secUnchecked
	}
	if match := p.match(wildcard); match != nil {
		if lacks(match.types, qtype) != secSecure {
			return secBogus
		}
		return optedOut(next)
	}
	// Only an Opt-Out span may hide the name itself: an unsigned delegation, or what exists because of one.
	if next.optOut {
		return secInsecure
	}
	return secBogus
}

func (p *nsec3Proof) noCloser(name, encloser string) secStatus {
	hash, ok := p.hash(lastLabels(name, dns.CountLabel(encloser)+1))
	if !ok {
		return secUnchecked
	}
	if next := p.cover(hash); next != nil {
		return optedOut(next)
	}
	return secBogus
}

func (p *nsec3Proof) delegation(child string) secStatus {
	hash, ok := p.hash(child)
	if !ok {
		return secUnchecked
	}
	if match := p.match(hash); match != nil {
		return uncut(match.types)
	}
	ancestor, next, status := p.encloser(child, hash)
	if status != secSecure {
		return status
	}
	if next.optOut {
		return secInsecure
	}
	wildcard, ok := p.hash(wildcardOf(ancestor))
	if !ok {
		return secUnchecked
	}
	if match := p.match(wildcard); match != nil {
		return uncut(match.types)
	}
	return secBogus
}
