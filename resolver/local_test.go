package resolver

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
)

func TestLocalNamesStayOnTheNode(t *testing.T) {
	var dials atomic.Int32
	dial := func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		return nil, errors.New("asked outside")
	}
	recursing := New(Options{Dial: dial})
	forwarding := New(Options{Upstreams: []string{"192.0.2.1"}, Dial: dial})
	for _, tc := range []struct {
		name     string
		zone     string // of the SOA; "" = an ordinary name
		forwards bool   // the owner's servers are asked
	}{
		{"Printer.LOCAL.", "local.", false},
		{"localhost.", "localhost.", false},
		{"x.onion.", "onion.", false},
		{"_dns.resolver.arpa.", "resolver.arpa.", false},
		{"wpad.lan.", "lan.", true},
		{"router.home.arpa.", "home.arpa.", true},
		{"db.internal.", "internal.", true},
		{"10.1.168.192.in-addr.arpa.", "168.192.in-addr.arpa.", true},
		{"1.0.16.172.in-addr.arpa.", "16.172.in-addr.arpa.", true},
		{"1.0.31.172.in-addr.arpa.", "31.172.in-addr.arpa.", true},
		{"1.0.127.100.in-addr.arpa.", "127.100.in-addr.arpa.", true},
		{dnsReverse(t, "::1"), dnsReverse(t, "::1"), true},
		{dnsReverse(t, "fd66::1"), "d.f.ip6.arpa.", true},
		{dnsReverse(t, "fe80::1"), "8.e.f.ip6.arpa.", true},
		{"1.0.32.172.in-addr.arpa.", "", true},
		{"1.0.15.172.in-addr.arpa.", "", true},
		{"1.0.128.100.in-addr.arpa.", "", true},
		{"8.8.8.8.in-addr.arpa.", "", true},
		{"mylocal.", "", true},
		{"local.example.", "", true},
		{"home.example.com.", "", true},
	} {
		for mode, r := range map[string]*Resolver{"recursion": recursing, "forward": forwarding} {
			dials.Store(0)
			q := new(dns.Msg)
			q.SetQuestion(tc.name, dns.TypeA)
			m := unpack(t, r.Exchange(context.Background(), pack(q), ""))
			outside := tc.zone == "" || (tc.forwards && mode == "forward")
			if outside != (dials.Load() > 0) {
				t.Errorf("%s, %s: asked outside %v, want %v", tc.name, mode, dials.Load() > 0, outside)
			}
			if outside {
				continue
			}
			want := dns.RcodeNameError
			if tc.zone == "resolver.arpa." {
				want = dns.RcodeSuccess
			}
			if m.Rcode != want || len(m.Answer) != 0 || len(m.Ns) != 1 || m.Ns[0].Header().Name != tc.zone || m.Question[0].Name != tc.name {
				t.Errorf("%s, %s: %v", tc.name, mode, m)
			}
		}
	}
}

func dnsReverse(t *testing.T, ip string) string {
	t.Helper()
	name, err := dns.ReverseAddr(ip)
	if err != nil {
		t.Fatal(err)
	}
	return name
}

// The root says there is no such TLD: the whole name is not sent after it.
func TestUnknownTLDIsAskedForOnce(t *testing.T) {
	l := newLab(t)
	var mu sync.Mutex
	var asked []string
	root := newZone(".")
	r := New(l.options(l.serve(dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		mu.Lock()
		asked = append(asked, strings.ToLower(q.Question[0].Name))
		mu.Unlock()
		root.ServeDNS(w, q)
	}))))
	m := resolve(t, r, "secret-host.office.corp.", dns.TypeA)
	mu.Lock()
	defer mu.Unlock()
	if m.Rcode != dns.RcodeNameError || len(asked) != 1 || asked[0] != "corp." {
		t.Errorf("the root was asked %q, answer %v", asked, m)
	}
}
