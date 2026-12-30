package resolver

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// TestLiveRecursion resolves real names from the real roots. It needs an uncensored network with no DNS
// interception, so it runs only when RESOLVER_LIVE is set.
func TestLiveRecursion(t *testing.T) {
	if os.Getenv("RESOLVER_LIVE") == "" {
		t.Skip("set RESOLVER_LIVE=1 on a clean network")
	}
	r := New(Options{CacheBytes: 4 << 20})
	cases := []struct {
		name  string
		qtype uint16
		rcode int
	}{
		{"www.youtube.com", dns.TypeA, dns.RcodeSuccess},
		{"web.whatsapp.com", dns.TypeA, dns.RcodeSuccess},
		{"www.gosuslugi.ru", dns.TypeA, dns.RcodeSuccess},
		{"github.com", dns.TypeA, dns.RcodeSuccess},
		{"www.google.com", dns.TypeAAAA, dns.RcodeSuccess},
		{"www.bbc.co.uk", dns.TypeA, dns.RcodeSuccess},
		{"www.amazon.co.jp", dns.TypeA, dns.RcodeSuccess},
		{"cloudflare.com", dns.TypeMX, dns.RcodeSuccess},
		{"www.wikipedia.org", dns.TypeA, dns.RcodeSuccess},
		{"yandex.ru", dns.TypeA, dns.RcodeSuccess},
		{"cloudflare.com", dns.TypeDS, dns.RcodeSuccess}, // its servers are known by now, the DS is at com
		{"this-name-does-not-exist-zz9.example.com", dns.TypeA, dns.RcodeNameError},
	}
	for _, c := range cases {
		q := new(dns.Msg)
		q.SetQuestion(dns.Fqdn(c.name), c.qtype)
		b, _ := q.Pack()
		start := time.Now()
		var m dns.Msg
		if err := m.Unpack(r.ExchangeTCP(context.Background(), b, "live")); err != nil {
			t.Fatal(err)
		}
		cold := time.Since(start)
		start = time.Now()
		r.ExchangeTCP(context.Background(), b, "live")
		t.Logf("%-42s %-5s rcode=%-8s answers=%d cold=%v warm=%v", c.name, dns.TypeToString[c.qtype], dns.RcodeToString[m.Rcode], len(m.Answer), cold.Round(time.Millisecond), time.Since(start).Round(time.Microsecond))
		if m.Rcode != c.rcode || (c.rcode == dns.RcodeSuccess && len(m.Answer) == 0) {
			t.Errorf("%s: rcode %s, %d answers", c.name, dns.RcodeToString[m.Rcode], len(m.Answer))
		}
	}
	t.Logf("%+v", r.Stats())
}

// The certificates of the public servers name their IPv6 addresses too, so HTTPS to those can be checked. CI has no IPv6:
// the certificate is read over IPv4.
func TestLiveCertificatesNameIPv6(t *testing.T) {
	if os.Getenv("RESOLVER_LIVE") == "" {
		t.Skip("set RESOLVER_LIVE=1 on a clean network")
	}
	for v4, v6 := range map[string]string{"9.9.9.9": "2620:fe::fe", "1.1.1.1": "2606:4700:4700::1111"} {
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", v4+":443", nil)
		if err != nil {
			t.Error(v4, err)
			continue
		}
		if err := c.ConnectionState().PeerCertificates[0].VerifyHostname(v6); err != nil {
			t.Error(v4, err)
		}
		c.Close()
	}
}

// TestLiveRecursionPopularNames says how often popular names need TCP or the fallback, and who answers a forwarder check.
// The shares are logged: they depend on the network and are for people to read.
func TestLiveRecursionPopularNames(t *testing.T) {
	if os.Getenv("RESOLVER_LIVE") == "" {
		t.Skip("set RESOLVER_LIVE=1 on a clean network")
	}
	doh := []string{"https://9.9.9.9/dns-query", "https://1.1.1.1/dns-query"}
	f := New(Options{Upstreams: doh})
	for _, up := range append(doh[:2:2], "9.9.9.9", "1.1.1.1", "8.8.8.8", "127.0.0.53") {
		start := time.Now()
		f.check(up)
		checked(t, f, up)
		t.Logf("%-28s alive=%v %v", up, !f.isDead(up), time.Since(start).Round(time.Millisecond))
	}
	var tcp, failed atomic.Int32
	r := New(Options{CacheBytes: 4 << 20, Fallback: doh, Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		if network == "tcp" && strings.HasSuffix(addr, ":53") {
			tcp.Add(1)
			if err != nil {
				failed.Add(1)
			}
		}
		return c, err
	}})
	names := strings.Fields(`www.google.com www.youtube.com www.facebook.com www.instagram.com web.whatsapp.com x.com www.reddit.com
		www.wikipedia.org www.amazon.com www.netflix.com www.microsoft.com login.live.com www.apple.com www.icloud.com
		www.linkedin.com www.twitch.tv discord.com telegram.org www.tiktok.com www.bing.com www.ebay.com www.paypal.com
		www.cloudflare.com www.akamai.com www.fastly.com github.com gitlab.com stackoverflow.com www.spotify.com
		store.steampowered.com www.roblox.com www.epicgames.com openai.com claude.ai www.bbc.co.uk www.nytimes.com
		www.cnn.com www.amazon.co.jp www.yahoo.co.jp www.baidu.com www.taobao.com www.aliexpress.com yandex.ru vk.com
		ok.ru mail.ru www.gosuslugi.ru www.sberbank.ru www.ozon.ru www.wildberries.ru www.avito.ru rutube.ru
		www.dw.com www.lemonde.fr www.spiegel.de www.booking.com www.airbnb.com www.uber.com www.zoom.us www.dropbox.com`)
	total, viaFallback, slow, bad := 0, 0, 0, 0
	for _, name := range names {
		for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeHTTPS} {
			total++
			dialled, fallbacks := tcp.Load(), r.Stats().Fallbacks
			q := new(dns.Msg)
			q.SetQuestion(dns.Fqdn(name), qtype)
			start := time.Now()
			m := unpack(t, r.ExchangeTCP(context.Background(), pack(q), ""))
			d, fallback := time.Since(start), r.Stats().Fallbacks > fallbacks
			if fallback {
				viaFallback++
			}
			if d > 500*time.Millisecond {
				slow++
			}
			if m.Rcode != dns.RcodeSuccess {
				bad++
			}
			if fallback || tcp.Load() > dialled || d > 500*time.Millisecond || m.Rcode != dns.RcodeSuccess {
				t.Logf("%-26s %-5s %s tcp=%d fallback=%v %v", name, dns.TypeToString[qtype], dns.RcodeToString[m.Rcode], tcp.Load()-dialled, fallback, d.Round(time.Millisecond))
			}
		}
	}
	t.Logf("SUMMARY %d questions: %d through the fallback, %d over 500 ms, %d not NOERROR; TCP %d, failed %d; %+v", total, viaFallback, slow, bad, tcp.Load(), failed.Load(), r.Stats())
}

// Names for TestLiveDNSSEC. A name alone is asked for A. What each of them is does not matter to the test, Unbound says:
// they are picked to reach signed zones with NSEC and NSEC3, Opt-Out, compact denial, wildcards, CNAMEs from signed into
// unsigned zones and back, unsigned zones, zones that are broken on purpose, and names that do not exist.
const liveSigned = `ietf.org www.ietf.org datatracker.ietf.org iana.org icann.org www.icann.org internetsociety.org isc.org
	www.isc.org nlnetlabs.nl www.nlnetlabs.nl nic.cz www.nic.cz labs.nic.cz knot-dns.cz knot-resolver.cz turris.cz seznam.cz
	cloudflare.com www.cloudflare.com developers.cloudflare.com one.one.one.one cloudflare-dns.com dns.google quad9.net
	paypal.com www.paypal.com comcast.net www.comcast.com verisign.com verisignlabs.com powerdns.com internet.nl sidn.nl
	ripe.net www.ripe.net apnic.net arin.net lacnic.net afrinic.net debian.org www.debian.org kernel.org freebsd.org
	netbsd.org fedoraproject.org torproject.org eff.org switch.ch nic.ch denic.de bund.de www.bsi.bund.de iis.se
	internetstiftelsen.se nrk.no uninett.no nic.br registro.br www.gov.br nasa.gov www.nist.gov whitehouse.gov usa.gov
	irs.gov cdc.gov fbi.gov senate.gov www.gov.uk ripn.net cctld.ru tcinet.ru msk-ix.ru xn--e1ajeds9e.xn--p1ai
	xn--d1abbgf6aiiy.xn--p1ai xn--80aswg.xn--p1ai dnssec.works sigok.verteiltesysteme.net sigok.ippacket.stream
	example.com example.net example.org www.example.com`

const liveUnsigned = `google.com www.google.com youtube.com facebook.com www.facebook.com instagram.com x.com twitter.com
	rutracker.org wikipedia.org www.wikipedia.org github.com gitlab.com stackoverflow.com microsoft.com www.microsoft.com
	apple.com www.apple.com amazon.com www.amazon.com netflix.com reddit.com whatsapp.com web.whatsapp.com telegram.org
	tiktok.com linkedin.com openai.com claude.ai baidu.com taobao.com qq.com yandex.ru vk.com ok.ru mail.ru ozon.ru
	wildberries.ru avito.ru rutube.ru www.sberbank.ru www.gosuslugi.ru habr.com www.bbc.co.uk nytimes.com cnn.com`

const liveBroken = `dnssec-failed.org www.dnssec-failed.org rhybar.cz www.rhybar.cz brokendnssec.net www.brokendnssec.net
	sigfail.verteiltesysteme.net sigfail.ippacket.stream fail01.dnssec.works fail02.dnssec.works fail03.dnssec.works
	fail04.dnssec.works`

// Other types and names that are not there, under NSEC, NSEC3 with Opt-Out (com) and compact denial (cloudflare.com).
const liveOther = `ietf.org/AAAA ietf.org/MX ietf.org/TXT ietf.org/DS ietf.org/DNSKEY nic.cz/NS nic.cz/MX cloudflare.com/DS
	cloudflare.com/TXT cloudflare.com/HTTPS google.com/DS google.com/MX facebook.com/AAAA com/DS com/NS org/DNSKEY ru/DS
	ru/NS xn--p1ai/DS cz/SOA nx-7f3a1c.ietf.org nx-7f3a1c.nic.cz nx-7f3a1c.com nx-7f3a1c.net nx-7f3a1c.org
	nx-7f3a1c.cloudflare.com a.b.nx-7f3a1c.cloudflare.com nx-7f3a1c.ru nx-7f3a1c.se nx-7f3a1c.ch nx-7f3a1c
	nx-7f3a1c.google.com nx-7f3a1c.paypal.com _nx._tcp.isc.org/SRV ietf.org/CAA debian.org/SSHFP`

// liveNames is the list above, or the names of the file in RESOLVER_NAMES: one to a line, anything up to a comma ignored,
// as in the "rank,domain" lists of popular names.
func liveNames(t *testing.T) []string {
	path := os.Getenv("RESOLVER_NAMES")
	if path == "" {
		return strings.Fields(strings.Join([]string{liveSigned, liveUnsigned, liveBroken, liveOther}, " "))
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, line := range strings.Fields(string(b)) {
		names = append(names, line[strings.LastIndexByte(line, ',')+1:])
	}
	return names[:min(len(names), 10_000)]
}

// askUnbound returns what a validating Unbound makes of a question: SERVFAIL that goes away with checking disabled is
// bogus, AD is secure, any other answer insecure. false: it could not tell.
func askUnbound(addr, name string, qtype uint16) (secStatus, *dns.Msg, bool) {
	q := new(dns.Msg)
	q.SetQuestion(name, qtype)
	q.SetEdns0(1232, true)
	q.AuthenticatedData = true
	c := &dns.Client{Net: "tcp", Timeout: 15 * time.Second}
	m, _, err := c.Exchange(q, addr)
	switch {
	case err != nil:
	case m.Rcode == dns.RcodeServerFailure:
		q.CheckingDisabled = true
		if m, _, err = c.Exchange(q, addr); err == nil && m.Rcode != dns.RcodeServerFailure {
			return secBogus, m, true
		}
	case m.Rcode != dns.RcodeSuccess && m.Rcode != dns.RcodeNameError:
	case m.AuthenticatedData:
		return secSecure, m, true
	default:
		return secInsecure, m, true
	}
	return secUnchecked, m, false
}

// stricterThanUnbound names a reason for which a zone that Unbound checks is insecure to us, or nothing: keys of
// an algorithm we do not use (RSASHA1, RFC 9905), or more NSEC3 iterations than we work out (Unbound allows 150).
func stricterThanUnbound(addr, name string) string {
	for i := dns.CountLabel(name) - 1; i >= 0; i-- {
		zone := lastLabels(name, dns.CountLabel(name)-i)
		if _, m, ok := askUnbound(addr, zone, dns.TypeDS); ok {
			var ds []*dns.DS
			for _, rr := range m.Answer {
				if d, isDS := rr.(*dns.DS); isDS {
					ds = append(ds, d)
				}
			}
			if len(ds) > 0 && len(usableDS(ds)) == 0 {
				return fmt.Sprintf("%s has algorithm %d", zone, ds[0].Algorithm)
			}
		}
		if _, m, ok := askUnbound(addr, zone, dns.TypeNSEC3PARAM); ok {
			for _, rr := range m.Answer {
				if p, is := rr.(*dns.NSEC3PARAM); is && p.Iterations > maxIterations {
					return fmt.Sprintf("%s has %d NSEC3 iterations", zone, p.Iterations)
				}
			}
		}
	}
	return ""
}

// link is one name of a chain of CNAMEs, and what the audit says of that name alone.
type link struct {
	name string
	verdict
}

// links walks the chain of name as an audit does. One that is too long ends in a link that could not be checked.
func links(r *Resolver, name string, qtype uint16) []link {
	var out []link
	for range maxCNAMEs + 1 {
		ctx, cancel := context.WithTimeout(context.Background(), recursionBudget)
		a := &audit{w: &walker{r: r, rc: r.aud.rec, ctx: ctx, left: maxUpstreamQueries}, v: newValidation(ctx, auditNow()),
			chain: maxChainQueries}
		s := a.one(name, qtype)
		cancel()
		out = append(out, link{name, s.verdict})
		if s.next == "" {
			return out
		}
		name = strings.ToLower(dns.Fqdn(s.next))
	}
	return append(out, link{name, unchecked(whyLimit)})
}

// leadsElsewhere finds the reason why got is not what Unbound says of a name whose CNAMEs change from one question to
// the next (www.paypal.com goes to a signed and to an unsigned network in turn): a chain that ends elsewhere than that
// of Unbound, that makes got, and of which Unbound says the same link by link. Nothing: there is no such chain. The
// chains it has seen are for the log.
func leadsElsewhere(r *Resolver, addr, name string, qtype uint16, got secStatus) (why string, seen []string) {
	_, m, ok := askUnbound(addr, name, qtype)
	if !ok {
		return "", nil
	}
	theirs := name
	for range maxCNAMEs {
		next := findCNAME(m.Answer, theirs)
		if next == "" {
			break
		}
		theirs = next
	}
	seen = append(seen, "Unbound ends at "+theirs)
	for range 8 {
		ours := links(r, name, qtype)
		all, agree, text := ours[0].verdict, true, ""
		for i, l := range ours {
			about := dns.TypeCNAME // of a link on the way only itself, not what is behind it
			if i == len(ours)-1 {
				about = qtype
			}
			want, _, ok := askUnbound(addr, l.name, about)
			agree = agree && ok && want == l.status
			all = worse(all, l.verdict)
			text += fmt.Sprintf(" %s %s (Unbound: %s)", l.name, statusWords[l.status], statusWords[want])
		}
		if !slices.Contains(seen, text) {
			seen = append(seen, text)
		}
		if end := ours[len(ours)-1].name; agree && all.status == got && !strings.EqualFold(end, theirs) {
			return fmt.Sprintf("leads to %s here, to %s there", end, theirs), seen
		}
	}
	return "", seen
}

var statusWords = [...]string{secUnchecked: "unchecked", secSecure: "secure", secInsecure: "insecure", secBogus: "bogus"}

// A difference is explained by another chain only when Unbound agrees with every link of it.
func TestLeadsElsewhere(t *testing.T) {
	b := newSignedLab(t)
	b.sec.add(t, "swap.sec.test. 300 IN CNAME www.plain.test.", "loop.sec.test. 300 IN CNAME pool.sec.test.",
		"pool.sec.test. 300 IN CNAME loop.sec.test.")
	type says struct {
		to     string
		secure bool
	}
	for _, c := range []struct {
		what, name string
		got        secStatus
		unbound    map[string]says
		explained  bool
	}{
		{"another end", "swap.sec.test.", secInsecure, map[string]says{"swap.sec.test. A": {"www.n3.test.", true},
			"swap.sec.test. CNAME": {"", true}, "www.plain.test. A": {}}, true},
		{"the same chain", "swap.sec.test.", secInsecure, map[string]says{"swap.sec.test. A": {"www.plain.test.", true},
			"swap.sec.test. CNAME": {"", true}, "www.plain.test. A": {}}, false},
		{"no chain at all", "www.sec.test.", secInsecure, map[string]says{"www.sec.test. A": {"", true}}, false},
		{"the end is signed to Unbound", "swap.sec.test.", secInsecure, map[string]says{"swap.sec.test. A": {"www.n3.test.", true},
			"swap.sec.test. CNAME": {"", true}, "www.plain.test. A": {"", true}}, false},
		{"a link on the way is unsigned to Unbound", "swap.sec.test.", secInsecure, map[string]says{
			"swap.sec.test. A": {"www.n3.test.", true}, "swap.sec.test. CNAME": {}, "www.plain.test. A": {}}, false},
		{"another end, and a verdict that no chain makes", "tosec.sec.test.", secInsecure, map[string]says{
			"tosec.sec.test. A": {"www.sec.test.", true}, "tosec.sec.test. CNAME": {"", true}, "www.n3.test. A": {"", true}}, false},
		{"a chain without an end", "loop.sec.test.", secSecure, map[string]says{"loop.sec.test. A": {"www.n3.test.", true},
			"loop.sec.test. CNAME": {"", true}, "pool.sec.test. CNAME": {"", true}, "pool.sec.test. A": {"", true}}, false},
	} {
		addr := b.l.serve(dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(q)
			about := q.Question[0]
			s := c.unbound[about.Name+" "+dns.TypeToString[about.Qtype]]
			m.AuthenticatedData = s.secure
			if s.to != "" {
				rr, _ := dns.NewRR(about.Name + " 300 IN CNAME " + s.to)
				m.Answer = append(m.Answer, rr)
			}
			w.WriteMsg(m)
		}))
		why, seen := leadsElsewhere(b.r, addr, c.name, dns.TypeA, c.got)
		if (why != "") != c.explained {
			t.Errorf("%s: %q, %v", c.what, why, seen)
		}
	}
}

// TestLiveDNSSEC compares the verdicts of the audit with those of a validating Unbound at RESOLVER_UNBOUND (host:port).
// A difference that we cannot explain fails it. What we could not check is counted apart.
func TestLiveDNSSEC(t *testing.T) {
	unbound := os.Getenv("RESOLVER_UNBOUND")
	if os.Getenv("RESOLVER_LIVE") == "" || unbound == "" {
		t.Skip("set RESOLVER_LIVE=1 on a clean network and RESOLVER_UNBOUND to a validating Unbound")
	}
	names := liveNames(t)
	var queries atomic.Int32 // each is asked over a socket of its own
	opts := Options{CacheBytes: 1 << 20, Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
		queries.Add(1)
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}}
	r := New(opts)
	var mu sync.Mutex
	counts := map[string]int{}
	count := func(what string) {
		mu.Lock()
		defer mu.Unlock()
		counts[what]++
	}
	check := func(entry string) {
		name, qtype := entry, dns.TypeA
		if at := strings.IndexByte(entry, '/'); at >= 0 {
			name, qtype = entry[:at], dns.StringToType[entry[at+1:]]
		}
		name = dns.Fqdn(name)
		var got verdict
		var want secStatus
		// A difference is checked once more from nothing: servers answer differently from one minute to the next.
		for try := range 2 {
			audited := r
			if try > 0 {
				audited = New(opts)
			}
			q := new(dns.Msg)
			q.SetQuestion(name, qtype)
			audited.recurse(context.Background(), q) // an audit follows a lookup, and knows the servers from it
			got = audited.audit(context.Background(), name, qtype)
			if got.status == secUnchecked {
				if got.why == whyRootKey {
					t.Error("no key of the root matches an anchor: the anchors are out of date")
				}
				count("unchecked")
				t.Logf("unchecked %-44s %-6s why=%d", name, dns.TypeToString[qtype], got.why)
				return
			}
			var ok bool
			var m *dns.Msg
			for range 3 { // Unbound starts empty, and some servers are far away
				if want, m, ok = askUnbound(unbound, name, qtype); ok {
					break
				}
				time.Sleep(time.Second)
			}
			if !ok {
				count("unbound could not tell")
				t.Logf("no reference %-44s %-6s %s", name, dns.TypeToString[qtype], strings.ReplaceAll(fmt.Sprint(m), "\n", " "))
				return
			}
			if got.status == want {
				count(statusWords[want])
				return
			}
		}
		why, chains := leadsElsewhere(r, unbound, name, qtype, got.status)
		if why == "" && got.status == secInsecure {
			why = stricterThanUnbound(unbound, name)
		}
		if why != "" {
			count("explained")
			t.Logf("explained %-44s %-6s %s", name, dns.TypeToString[qtype], why)
			return
		}
		count("different")
		t.Logf("%s %s, chains seen:\n%s", name, dns.TypeToString[qtype], strings.Join(chains, "\n"))
		for _, about := range []uint16{qtype, dns.TypeDS, dns.TypeDNSKEY, dns.TypeSOA} {
			q := new(dns.Msg)
			q.SetQuestion(name, about)
			q.SetEdns0(1232, true)
			q.CheckingDisabled = true
			m, _, err := (&dns.Client{Net: "tcp", Timeout: 15 * time.Second}).Exchange(q, unbound)
			t.Log(m, err)
		}
		t.Errorf("%s %s: %s (reason %d), Unbound says %s", name, dns.TypeToString[qtype], statusWords[got.status], got.reason,
			statusWords[want])
	}
	queue := make(chan string)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for entry := range queue {
				check(entry)
			}
		})
	}
	start := time.Now()
	for _, name := range names {
		queue <- name
	}
	close(queue)
	wg.Wait()
	t.Logf("SUMMARY %d names in %v, %d queries: %v", len(names), time.Since(start).Round(time.Second), queries.Load(), counts)
	if counts["unchecked"] > len(names)/10 || counts["secure"] == 0 {
		t.Errorf("too little was checked: %v", counts)
	}
}
