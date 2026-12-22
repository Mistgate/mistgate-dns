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
		"an endless line":   blocklistHeader + "\n" + strings.Repeat("a", 1<<17),
		"one name too many": blocklistHeader + "\n" + strings.Repeat("ads.example\n", maxBlocklist+1),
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
	if m := blocking(t, r, l, "x.localhost.", dns.TypeA); m.Rcode != dns.RcodeNameError {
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
}

func TestBlockedCNAMEInRecursion(t *testing.T) {
	l := newLab(t)
	rootIP, siteIP, adsIP := l.reserve(), l.reserve(), l.reserve()
	l.serveAt(siteIP, newZone("site.").cname("metrics.site.", "a.cdn.site.", 300).cname("a.cdn.site.", "track.ads.", 300).a("www.site.", "192.0.2.2", 300))
	l.serveAt(adsIP, newZone("ads.").a("track.ads.", "192.0.2.3", 300))
	r := New(l.options(l.serveAt(rootIP, newZone(".").
		delegate("site.", 300, nsGlue{"ns.site.", siteIP}).
		delegate("ads.", 300, nsGlue{"ns.ads.", adsIP}))))
	blocked := listOf(t, "track.ads")
	for step := range 2 { // from the servers, then from the cache
		if m := blocking(t, r, blocked, "metrics.site.", dns.TypeA); !isBlocked(m) {
			t.Errorf("step %d, a chain to a blocked name: %v", step, m)
		}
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
