package resolver

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
)

func listOf(t testing.TB, lines ...string) *Blocklist {
	t.Helper()
	l, err := ReadBlocklist(strings.NewReader(blocklistHeader + "\n" + strings.Join(lines, "\n") + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestReadBlocklistRefuses(t *testing.T) {
	for what, text := range map[string]string{
		"nothing":           "",
		"a web page":        "<!DOCTYPE html>\n",
		"another version":   "# mistgate blocklist 2\nads.example\n",
		"no names":          blocklistHeader + "\n# a comment\n@ok.example\n",
		"a whole TLD":       blocklistHeader + "\ncom\n",
		"an allowed TLD":    blocklistHeader + "\nads.example\n@com\n",
		"a rule":            blocklistHeader + "\n||ads.example^\n",
		"upper case":        blocklistHeader + "\nAds.example\n",
		"a last dot":        blocklistHeader + "\nads.example.\n",
		"an empty line":     blocklistHeader + "\nads.example\n\n",
		"a long label":      blocklistHeader + "\n" + strings.Repeat("a", 64) + ".example\n",
		"a long name":       blocklistHeader + "\n" + strings.Repeat("a.", 124) + "example\n",
		"an endless line":   blocklistHeader + "\nads.example\n" + strings.Repeat("a", 1<<17),
		"one name too many": blocklistHeader + "\n" + strings.Repeat("ads.example\n", maxBlocklist+1),
		"allowed too many":  blocklistHeader + "\nads.example\n" + strings.Repeat("@ok.example\n", maxBlocklist),
	} {
		if l, err := ReadBlocklist(strings.NewReader(text)); err == nil || l != nil {
			t.Errorf("%s: list %v, error %v", what, l != nil, err)
		}
	}
	if _, err := ReadBlocklist(strings.NewReader(blocklistHeader + "\r\nads.example\r\n" + strings.Repeat("a.", 123) + "example\n")); err != nil {
		t.Errorf("a good list: %v", err)
	}
}

func TestBlocklistNames(t *testing.T) {
	l := listOf(t, "# comment", "ads.example", "example.com", "deep.good.example", "a_b.xn--p1ai", "@cdn.example.com", "@good.example")
	for _, tc := range []struct {
		name             string
		blocked, allowed bool
	}{
		{"ads.example.", true, false},
		{"ADS.Example.", true, false},
		{"a.b.c.ads.example.", true, false},
		{"notads.example.", false, false},
		{"example.", false, false},
		{"ads.example.org.", false, false},
		{"example.com.", true, false},
		{"cdn.example.com.", false, true}, // an exception below a blocked name
		{"x.cdn.example.com.", false, true},
		{"deep.good.example.", false, true}, // and above one
		{"good.example.", false, true},
		{"a_b.xn--p1ai.", true, false},
		{"comment.", false, false},
		{`ads\.example.`, false, false}, // one label with a dot in it
		{".", false, false},
	} {
		if blocked, allowed := l.find(tc.name); blocked != tc.blocked || allowed != tc.allowed {
			t.Errorf("%s: blocked %v, allowed %v", tc.name, blocked, allowed)
		}
	}
	if blocked, allowed := (*Blocklist)(nil).find("ads.example."); blocked || allowed {
		t.Error("no list says something about a name")
	}
}

// blocking asks like a client of the blocking address.
func blocking(t *testing.T, r *Resolver, l *Blocklist, name string, qtype uint16) *dns.Msg {
	t.Helper()
	return unpack(t, r.ExchangeBlocking(context.Background(), query(name, qtype), "client", true, l))
}

func isBlocked(m *dns.Msg) bool {
	if len(m.Answer) != 1 {
		return false
	}
	a, ok := m.Answer[0].(*dns.A)
	return ok && a.A.String() == "0.0.0.0" && m.Rcode == dns.RcodeSuccess
}

func TestBlockedAnswer(t *testing.T) {
	var asked atomic.Int32
	addr := server(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		asked.Add(1)
		w.WriteMsg(answer(q, 60))
	}))
	r := New(Options{Upstreams: []string{addr}, CacheBytes: 1 << 20})
	l := listOf(t, "ads.example", "x.localhost")
	for qtype, want := range map[uint16]string{dns.TypeA: "0.0.0.0", dns.TypeAAAA: "::", dns.TypeHTTPS: "", dns.TypeTXT: "", dns.TypeCNAME: ""} {
		m := blocking(t, r, l, "Www.Ads.example.", qtype)
		if m.Rcode != dns.RcodeSuccess || m.Question[0].Name != "Www.Ads.example." {
			t.Errorf("type %d: %v", qtype, m)
		}
		if want == "" { // no such record, and the client may remember that
			if len(m.Answer) != 0 || len(m.Ns) != 1 {
				t.Errorf("type %d: %v", qtype, m)
			} else if soa, ok := m.Ns[0].(*dns.SOA); !ok || soa.Hdr.Ttl != 60 || soa.Minttl != 60 {
				t.Errorf("type %d: %v", qtype, m)
			}
			continue
		}
		if len(m.Answer) != 1 || m.Answer[0].Header().Rrtype != qtype || m.Answer[0].Header().Ttl != 60 || !strings.HasSuffix(m.Answer[0].String(), "\t"+want) {
			t.Errorf("type %d: %v", qtype, m)
		}
	}
	if n := asked.Load(); n != 0 {
		t.Errorf("a blocked name was asked for %d times", n)
	}
	if n := r.Stats().Blocked; n != 5 {
		t.Errorf("%d blocked, want 5", n)
	}
	// A name that never leaves the node is not the list's to answer.
	if m := blocking(t, r, l, "x.localhost.", dns.TypeA); !hasA(m, "x.localhost.", "127.0.0.1") {
		t.Errorf("localhost: %v", m)
	}
	if m := blocking(t, r, l, "www.example.", dns.TypeA); !hasA(m, "www.example.", "192.0.2.1") {
		t.Errorf("another name: %v", m)
	}
	if m := blocking(t, r, nil, "ads.example.", dns.TypeA); !hasA(m, "ads.example.", "192.0.2.1") {
		t.Errorf("without a list: %v", m)
	}
	if n := r.Stats().Blocked; n != 5 {
		t.Errorf("%d blocked in the end, want 5", n)
	}
}

// Clients with and without a list share the cache, and neither sees the other's answers.
func TestBlockingAndCache(t *testing.T) {
	addr := server(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := answer(q, 60)
		if name := strings.ToLower(q.Question[0].Name); name != "ads.example." {
			m.Answer[0].Header().Name = "track.ads.example."
			m.Answer = append([]dns.RR{&dns.CNAME{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: "Track.Ads.example."}}, m.Answer...)
		}
		w.WriteMsg(m)
	}))
	r := New(Options{Upstreams: []string{addr}, CacheBytes: 1 << 20})
	l := listOf(t, "ads.example", "@shop.example")
	for _, name := range []string{"ads.example.", "metrics.site.example."} {
		for step := range 2 {
			if m := blocking(t, r, l, name, dns.TypeA); !isBlocked(m) || m.Answer[0].Header().Name != name {
				t.Errorf("%s, step %d, with the list: %v", name, step, m)
			}
			if m := resolve(t, r, name, dns.TypeA); isBlocked(m) || len(m.Answer) == 0 {
				t.Errorf("%s, step %d, without: %v", name, step, m)
			}
		}
	}
	if m := blocking(t, r, l, "www.shop.example.", dns.TypeA); !hasA(m, "track.ads.example.", "192.0.2.1") {
		t.Errorf("an allowed name behind a blocked one: %v", m)
	}
	if n := r.Stats().Blocked; n != 4 {
		t.Errorf("%d blocked, want 4", n)
	}
}

func TestTooManyCNAMEs(t *testing.T) {
	l := listOf(t, "ads.example")
	m := new(dns.Msg)
	for range maxListCNAMEs {
		m.Answer = append(m.Answer, &dns.CNAME{Target: "www.example."})
	}
	if l.leadsToBlocked(m) {
		t.Error("a long chain is taken for a blocked one")
	}
	m.Answer = append(m.Answer, &dns.CNAME{Target: "www.example."})
	if !l.leadsToBlocked(m) {
		t.Errorf("%d CNAMEs are looked up", len(m.Answer))
	}
}

func TestBlockingOverUDPTruncates(t *testing.T) {
	addr := server(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		for range 8 {
			m.Answer = append(m.Answer, &dns.TXT{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60}, Txt: []string{strings.Repeat("x", 250)}})
		}
		w.WriteMsg(m)
	}))
	r := New(Options{Upstreams: []string{addr}})
	l := listOf(t, "ads.example")
	for _, tcp := range []bool{false, true} {
		b := r.ExchangeBlocking(context.Background(), query("www.example.", dns.TypeTXT), "client", tcp, l)
		if m := unpack(t, b); m.Truncated == tcp || tcp != (len(b) > 1232) {
			t.Errorf("TCP %v: %d bytes, truncated %v", tcp, len(b), m.Truncated)
		}
	}
}

func TestBlockedCNAMEInRecursion(t *testing.T) {
	l := newLab(t)
	rootIP, siteIP, adsIP := l.reserve(), l.reserve(), l.reserve()
	l.serveAt(siteIP, newZone("site.").cname("metrics.site.", "a.cdn.site.", 300).cname("a.cdn.site.", "track.ads.", 300).cname("news.site.", "hop.ads.", 300).a("www.site.", "192.0.2.2", 300))
	l.serveAt(adsIP, newZone("ads.").a("track.ads.", "192.0.2.3", 300).cname("hop.ads.", "www.site.", 300))
	r := New(l.options(l.serveAt(rootIP, newZone(".").
		delegate("site.", 300, nsGlue{"ns.site.", siteIP}).
		delegate("ads.", 300, nsGlue{"ns.ads.", adsIP}))))
	blocked := listOf(t, "track.ads", "hop.ads")
	for step := range 2 { // from the servers, then from the cache
		if m := blocking(t, r, blocked, "metrics.site.", dns.TypeA); !isBlocked(m) {
			t.Errorf("step %d, a chain to a blocked name: %v", step, m)
		}
	}
	if m := blocking(t, r, blocked, "news.site.", dns.TypeA); !isBlocked(m) {
		t.Errorf("a chain through a blocked name: %v", m)
	}
	if m := blocking(t, r, blocked, "metrics.site.", dns.TypeTXT); m.Rcode != dns.RcodeSuccess || len(m.Answer) != 0 || len(m.Ns) != 1 {
		t.Errorf("TXT of such a name: %v", m)
	}
	if m := blocking(t, r, blocked, "www.site.", dns.TypeA); !hasA(m, "www.site.", "192.0.2.2") {
		t.Errorf("its neighbour: %v", m)
	}
	if m := resolve(t, r, "metrics.site.", dns.TypeA); !hasA(m, "track.ads.", "192.0.2.3") {
		t.Errorf("without a list: %v", m)
	}
}

// Every target is looked up in the list for every client, with all names above it. Hundreds of them for one name would keep a
// core busy from the cache.
func TestOneCNAMEOfAName(t *testing.T) {
	l := newLab(t)
	rootIP, evilIP := l.reserve(), l.reserve()
	l.serveAt(evilIP, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetRcode(q, dns.RcodeNameError)
		m.Authoritative, m.Compress = true, true
		if w.LocalAddr().Network() == "udp" {
			m.Rcode, m.Truncated = dns.RcodeSuccess, true
			w.WriteMsg(m)
			return
		}
		m.Ns = []dns.RR{newZone("evil.").soa(60)}
		for i := range 300 {
			m.Answer = append(m.Answer, &dns.CNAME{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: fmt.Sprintf("t%d.evil.", i)})
		}
		w.WriteMsg(m)
	}))
	r := New(l.options(l.serveAt(rootIP, newZone(".").delegate("evil.", 300, nsGlue{"ns.evil.", evilIP}))))
	m := unpack(t, r.ExchangeTCP(context.Background(), query("x.evil.", dns.TypeA), "client"))
	if m.Rcode != dns.RcodeNameError || len(m.Answer) != 1 {
		t.Errorf("rcode %d with %d CNAMEs, want one", m.Rcode, len(m.Answer))
	}
}

func BenchmarkBlocklistFind(b *testing.B) {
	var text strings.Builder
	text.WriteString(blocklistHeader + "\n")
	for i := range 500_000 {
		fmt.Fprintf(&text, "ads%d.example\n", i)
	}
	l, err := ReadBlocklist(strings.NewReader(text.String()))
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		l.find("www.some.site.example.com.")
	}
}
