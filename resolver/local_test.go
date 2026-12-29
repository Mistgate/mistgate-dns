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
	for _, tc := range []struct {
		name     string
		zone     string // of the SOA; "" = an ordinary name
		forwards bool   // the owner's servers are asked
	}{
		{"Printer.LOCAL.", "local.", true},
		{"nothing.invalid.", "invalid.", false},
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
		for mode, opts := range map[string]Options{"recursion": {}, "forward": {Upstreams: []string{"192.0.2.1"}}} {
			var dials atomic.Int32
			opts.Dial = func(context.Context, string, string) (net.Conn, error) {
				dials.Add(1)
				return nil, errors.New("asked outside")
			}
			r := New(opts)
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

// localhost is the client's own device, whoever the upstreams are, and nobody else is asked.
func TestLocalhost(t *testing.T) {
	for _, opts := range []Options{{}, {Upstreams: []string{"192.0.2.1"}}} {
		opts.Dial = func(context.Context, string, string) (net.Conn, error) {
			t.Error("asked outside")
			return nil, errors.New("asked outside")
		}
		r := New(opts)
		for _, name := range []string{"localhost.", "LocalHost.", "app.dev.localhost."} {
			for qtype, want := range map[uint16]string{dns.TypeA: "127.0.0.1", dns.TypeAAAA: "::1", dns.TypeHTTPS: "", dns.TypeMX: "", dns.TypeCNAME: ""} {
				q := new(dns.Msg)
				q.SetQuestion(name, qtype)
				q.AuthenticatedData = true
				m := unpack(t, r.Exchange(context.Background(), pack(q), ""))
				if m.Rcode != dns.RcodeSuccess || m.AuthenticatedData {
					t.Errorf("%s, type %d: %v", name, qtype, m)
				} else if want == "" {
					if len(m.Answer) != 0 || len(m.Ns) != 1 || !hasSOA(m) || !strings.EqualFold(m.Ns[0].Header().Name, "localhost.") {
						t.Errorf("%s, type %d: %v", name, qtype, m)
					}
				} else if len(m.Answer) != 1 || len(m.Ns) != 0 || m.Answer[0].Header().Name != name || m.Answer[0].Header().Rrtype != qtype || m.Answer[0].Header().Ttl != 3600 || !strings.HasSuffix(m.Answer[0].String(), "\t"+want) {
					t.Errorf("%s, type %d: %v", name, qtype, m)
				}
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

// A public name may point into a local zone, with a CNAME or with the name of its name server. Nobody outside is asked.
func TestLocalNamesInChainsStayOnTheNode(t *testing.T) {
	l := newLab(t)
	var mu sync.Mutex
	var asked []string
	rootIP, testIP := l.reserve(), l.reserve()
	root := newZone(".").delegate("test.", 300, nsGlue{"ns.test.", testIP})
	l.serveAt(testIP, newZone("test.").
		cname("printer.test.", "Printer.LAN.", 300).
		cname("me.test.", "app.LocalHost.", 300).
		cname("ddr.test.", "_dns.resolver.arpa.", 300).
		delegate("child.test.", 300, nsGlue{"ns.home.arpa.", ""}))
	r := New(l.options(l.serveAt(rootIP, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		mu.Lock()
		asked = append(asked, strings.ToLower(q.Question[0].Name))
		mu.Unlock()
		root.ServeDNS(w, q)
	}))))
	for _, tc := range []struct {
		name, zone string
		rcode      int
	}{
		{"printer.test.", "lan.", dns.RcodeNameError},
		{"ddr.test.", "resolver.arpa.", dns.RcodeSuccess},
		{"me.test.", "localhost.", dns.RcodeSuccess}, // and no address: only a client that asks for localhost itself gets it
	} {
		for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
			m := resolve(t, r, tc.name, qtype)
			if m.Rcode != tc.rcode || len(m.Answer) != 1 || m.Answer[0].Header().Rrtype != dns.TypeCNAME || len(m.Ns) != 1 || m.Ns[0].Header().Name != tc.zone {
				t.Errorf("%s: %v", tc.name, m)
			}
		}
	}
	if m := resolve(t, r, "www.child.test.", dns.TypeA); m.Rcode != dns.RcodeServerFailure {
		t.Errorf("a zone whose only server has a local name: %v", m)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, name := range asked {
		if name != "test." && !strings.HasSuffix(name, ".test.") {
			t.Errorf("the root was asked for %s", name)
		}
	}
	if len(asked) == 0 {
		t.Error("the root was not asked at all")
	}
}
