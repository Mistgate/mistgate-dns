package resolver

import (
	"fmt"
	"strings"

	"github.com/miekg/dns"
)

// Names that mean something in a home network only, or nothing at all. A phone behind the VPN keeps asking for them; the
// root and the servers of the reverse zones should not see that.
var (
	// neverPublic is answered here whoever the upstreams are: no DNS server has these.
	neverPublic = zones("localhost invalid onion")
	// notPublic is answered here when the resolver recurses. The owner's own servers may well know such names: many a
	// company network is called company.local.
	notPublic = zones("local lan home home.arpa internal localdomain" +
		// RFC 6303 and RFC 7793, the reverse zones of private and reserved addresses
		" 10.in-addr.arpa 168.192.in-addr.arpa 127.in-addr.arpa 254.169.in-addr.arpa 0.in-addr.arpa 2.0.192.in-addr.arpa" +
		" 100.51.198.in-addr.arpa 113.0.203.in-addr.arpa 255.255.255.255.in-addr.arpa d.f.ip6.arpa 8.e.f.ip6.arpa 9.e.f.ip6.arpa" +
		" a.e.f.ip6.arpa b.e.f.ip6.arpa 8.b.d.0.1.0.0.2.ip6.arpa " + strings.Repeat("0.", 31) + "0.ip6.arpa 1." + strings.Repeat("0.", 31) + "ip6.arpa" +
		numbered(16, 31, "172.in-addr.arpa") + numbered(64, 127, "100.in-addr.arpa"))
)

func zones(list string) map[string]bool {
	m := make(map[string]bool)
	for _, z := range strings.Fields(list) {
		m[z+"."] = true
	}
	return m
}

func numbered(from, to int, parent string) string {
	var b strings.Builder
	for i := from; i <= to; i++ {
		fmt.Fprintf(&b, " %d.%s", i, parent)
	}
	return b.String()
}

// localName says how a name that must not leave the node is answered: no such name, or, for resolver.arpa, no such record
// (RFC 9462: this resolver has no encrypted address to offer), with the SOA of its zone. nil = an ordinary name.
func (r *Resolver) localName(name string) (rcode int, soa []dns.RR) {
	name = strings.ToLower(name)
	for off, end := 0, false; !end; off, end = dns.NextLabel(name, off) {
		zone, rcode := name[off:], dns.RcodeNameError
		switch {
		case zone == "resolver.arpa.":
			rcode = dns.RcodeSuccess
		case neverPublic[zone], len(r.opts.Upstreams) == 0 && notPublic[zone]:
		default:
			continue
		}
		return rcode, []dns.RR{&dns.SOA{Hdr: dns.RR_Header{Name: zone, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 3600},
			Ns: "localhost.", Mbox: "nobody.invalid.", Serial: 1, Refresh: 3600, Retry: 1200, Expire: 604800, Minttl: 3600}}
	}
	return 0, nil
}

// localAnswer is the answer to a question for such a name, nil for an ordinary one.
func (r *Resolver) localAnswer(q *dns.Msg) *dns.Msg {
	rcode, soa := r.localName(q.Question[0].Name)
	if soa == nil {
		return nil
	}
	m := response(q, rcode)
	m.Ns = soa
	return m
}
