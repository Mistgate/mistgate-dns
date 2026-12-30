// Command ipv6 is the stand of recursion over IPv6: "serve" plays the root, the zone test., the zones of the sites and a fallback
// server, "check" runs the resolver through nine cases. run.sh gives each of them a network namespace; nothing leaves the machine.
package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"github.com/mistgate/mistgate-dns/resolver"
)

const (
	site4, fallback4, fallback6 = "5.7.0.1", "5.5.5.99", "2a00:5::99"
	bigTXT, midTXT              = 3000, 960 // bytes: more than UDP takes, and what still fits into 1232
)

var (
	rootIPs = []string{"5.5.5.1", "5.5.5.3", "5.5.5.4", "2a00:5::1", "2a00:5::3", "2a00:5::4"}
	tldIPs  = []string{"5.5.5.2", "2a00:5::2", "5.5.5.5", "2a00:5::5"}
)

func hdr(name string, typ uint16) dns.RR_Header {
	return dns.RR_Header{Name: name, Rrtype: typ, Class: dns.ClassINET, Ttl: 300}
}

func soa(zone string) dns.RR {
	return &dns.SOA{Hdr: hdr(zone, dns.TypeSOA), Ns: "ns1." + zone, Mbox: "a." + zone, Serial: 1, Refresh: 60, Retry: 60, Expire: 60, Minttl: 60}
}

func addr(name, ip string) dns.RR {
	a := net.ParseIP(ip)
	if v4 := a.To4(); v4 != nil {
		return &dns.A{Hdr: hdr(name, dns.TypeA), A: v4}
	}
	return &dns.AAAA{Hdr: hdr(name, dns.TypeAAAA), AAAA: a}
}

// zoneOf splits www.z12.test. into its zone, the kind of the zone and its number.
// z: servers with both addresses; s: with IPv6 only; g: named in a zone h without addresses in the referral; h: like z.
func zoneOf(name string) (zone string, kind byte, n int) {
	l := dns.SplitDomainName(strings.ToLower(name))
	if len(l) < 2 {
		return "", 0, 0
	}
	z := l[len(l)-2]
	n, _ = strconv.Atoi(z[1:])
	return z + ".test.", z[0], n
}

// serverIP is the address of server i (0 or 1) of a zone; each zone has its own, so none is known from another zone.
func serverIP(kind byte, n, i int, v6 bool) string {
	k := (n + int(kind-'a')*1000) * 2
	if v6 {
		return fmt.Sprintf("2a00:6::%x", k+i+1)
	}
	return fmt.Sprintf("5.6.%d.%d", (k+i)/250, (k+i)%250+1)
}

func referral(m *dns.Msg, zone string, names []string, glue []dns.RR) {
	for _, n := range names {
		m.Ns = append(m.Ns, &dns.NS{Hdr: hdr(zone, dns.TypeNS), Ns: n})
	}
	m.Extra = append(m.Extra, glue...)
}

func root(m *dns.Msg, q dns.Question) {
	if l := dns.SplitDomainName(q.Name); len(l) == 0 || !strings.EqualFold(l[len(l)-1], "test") {
		m.Authoritative, m.Ns = true, []dns.RR{soa(".")}
		if len(l) > 0 {
			m.Rcode = dns.RcodeNameError
		}
		return
	}
	referral(m, "test.", []string{"a.nic.test.", "b.nic.test."}, []dns.RR{addr("a.nic.test.", tldIPs[0]), addr("a.nic.test.", tldIPs[1]),
		addr("b.nic.test.", tldIPs[2]), addr("b.nic.test.", tldIPs[3])})
}

func tld(m *dns.Msg, q dns.Question) {
	zone, kind, n := zoneOf(q.Name)
	if zone == "" {
		m.Authoritative, m.Ns = true, []dns.RR{soa("test.")}
		return
	}
	if kind == 'g' {
		h := fmt.Sprintf("h%d.test.", n)
		referral(m, zone, []string{"ns1." + h, "ns2." + h}, nil)
		return
	}
	names := []string{"ns1." + zone, "ns2." + zone}
	var glue []dns.RR
	for i, name := range names {
		pair := []dns.RR{addr(name, serverIP(kind, n, i, false)), addr(name, serverIP(kind, n, i, true))}
		if n%2 == 1 { // real zones have either first
			slices.Reverse(pair)
		}
		if kind == 's' {
			pair = []dns.RR{addr(name, serverIP(kind, n, i, true))}
		}
		glue = append(glue, pair...)
	}
	referral(m, zone, names, glue)
}

func txt(name string, size int) dns.RR {
	t := &dns.TXT{Hdr: hdr(name, dns.TypeTXT)}
	for range size / 240 {
		t.Txt = append(t.Txt, strings.Repeat("x", 239))
	}
	return t
}

func site(m *dns.Msg, q dns.Question) {
	m.Authoritative = true
	zone, kind, n := zoneOf(q.Name)
	host := strings.ToLower(strings.SplitN(q.Name, ".", 2)[0])
	switch {
	case host == "www" && q.Qtype == dns.TypeA:
		m.Answer = []dns.RR{addr(q.Name, site4)}
	case host == "big" && q.Qtype == dns.TypeTXT:
		m.Answer = []dns.RR{txt(q.Name, bigTXT)}
	case host == "mid" && q.Qtype == dns.TypeTXT:
		m.Answer = []dns.RR{txt(q.Name, midTXT)}
	case (host == "ns1" || host == "ns2") && (q.Qtype == dns.TypeA || q.Qtype == dns.TypeAAAA):
		m.Answer = []dns.RR{addr(q.Name, serverIP(kind, n, int(host[2]-'1'), q.Qtype == dns.TypeAAAA))}
	default:
		m.Ns = []dns.RR{soa(zone)}
	}
}

func fallback(m *dns.Msg, q dns.Question) {
	m.RecursionAvailable = true
	switch q.Qtype {
	case dns.TypeA:
		m.Answer = []dns.RR{addr(q.Name, fallback4)}
	case dns.TypeTXT:
		m.Answer = []dns.RR{&dns.TXT{Hdr: hdr(q.Name, dns.TypeTXT), Txt: []string{"fallback"}}}
	}
}

func serve() {
	start := func(ip string, answer func(*dns.Msg, dns.Question)) {
		family := "4"
		if strings.Contains(ip, ":") {
			family = "6"
		}
		for _, proto := range []string{"udp", "tcp"} {
			h := dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
				m := new(dns.Msg).SetReply(req)
				answer(m, req.Question[0])
				size := 65535
				if opt := req.IsEdns0(); proto == "udp" {
					size = 512
					if opt != nil {
						size = int(opt.UDPSize())
						m.SetEdns0(1232, false)
					}
				}
				m.Truncate(size)
				w.WriteMsg(m)
			})
			// ReusePort: the servers of all zones share a wildcard socket, the root and test. have more specific ones.
			s := &dns.Server{Addr: net.JoinHostPort(ip, "53"), Net: proto + family, Handler: h, ReusePort: true}
			go func() { panic(s.ListenAndServe()) }()
		}
	}
	for _, ip := range rootIPs {
		start(ip, root)
	}
	for _, ip := range tldIPs {
		start(ip, tld)
	}
	start(fallback4, fallback)
	start(fallback6, fallback)
	start("0.0.0.0", site)
	start("::", site)
	time.Sleep(time.Second)
	fmt.Println("ready")
	select {}
}

// ---- the cases

func sh(args ...string) {
	if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
		panic(fmt.Sprintf("%v: %v: %s", args, err, out))
	}
}

var ns = os.Getenv("SERVERS_NS")

func servers(args ...string) { sh(append([]string{"ip", "netns", "exec", ns}, args...)...) }

// lose drops in the servers' namespace what rule says, silently for the resolver; restore ends it.
func lose(hook, rule string) (restore func()) {
	servers("nft", "table ip6 loss { chain c { type filter hook "+hook+" priority 0; "+rule+" drop; }; }")
	return func() { servers("nft", "delete table ip6 loss") }
}

func allIPv6Lost() func() { return lose("prerouting", "meta l4proto { udp, tcp }") }

func noRoute4() func() {
	sh("ip", "route", "del", "5.0.0.0/8")
	return func() { sh("ip", "route", "add", "5.0.0.0/8", "via", "10.9.0.2") }
}

func noRoute6() func() {
	sh("ip", "-6", "route", "del", "2a00::/16")
	return func() { sh("ip", "-6", "route", "add", "2a00::/16", "via", "fd09::2") }
}

func options(v6 bool, fallbackIP string) resolver.Options {
	o := resolver.Options{IPv6: v6, CacheBytes: 8 << 20, Fallback: []string{fallbackIP}}
	for _, s := range rootIPs {
		if a := netip.MustParseAddr(s); a.Is4() || v6 {
			o.Roots = append(o.Roots, netip.AddrPortFrom(a, 53))
		}
	}
	return o
}

type result struct {
	from string // "recursion", "fallback" or what else came
	took time.Duration
}

func ask(r *resolver.Resolver, name string, typ uint16, client string) result {
	wire, err := new(dns.Msg).SetQuestion(name, typ).Pack()
	if err != nil {
		panic(err)
	}
	start := time.Now()
	out := r.ExchangeTCP(context.Background(), wire, client)
	res := result{took: time.Since(start)}
	var m dns.Msg
	if err := m.Unpack(out); err != nil {
		res.from = "no answer"
		return res
	}
	res.from = dns.RcodeToString[m.Rcode] + " without an answer"
	for _, rr := range m.Answer {
		switch a := rr.(type) {
		case *dns.A:
			res.from = map[string]string{site4: "recursion", fallback4: "fallback"}[a.A.String()]
		case *dns.TXT:
			res.from = "fallback"
			if n := len(strings.Join(a.Txt, "")); n > 8 {
				res.from = fmt.Sprintf("cut to %d", n)
				if want := map[bool]int{true: bigTXT, false: midTXT}[strings.HasPrefix(name, "big")]; n == want/240*239 {
					res.from = "recursion"
				}
			}
		}
	}
	return res
}

type sum struct {
	from               map[string]int
	first, median, max time.Duration
}

func (s sum) String() string {
	return fmt.Sprintf("%v, first %d ms, median %d ms, worst %d ms", s.from, s.first.Milliseconds(), s.median.Milliseconds(), s.max.Milliseconds())
}

func (s sum) all(n int) bool { return s.from["recursion"] == n }

func summarize(results []result) sum {
	s := sum{from: map[string]int{}, first: results[0].took}
	var took []time.Duration
	for _, r := range results {
		s.from[r.from]++
		took = append(took, r.took)
	}
	slices.Sort(took)
	s.median, s.max = took[len(took)/2], took[len(took)-1]
	return s
}

// names asks n names of n zones of a kind, four at once after the first; a new resolver knows nothing.
func names(r *resolver.Resolver, host string, kind byte, from, n int, typ uint16) []result {
	out := make([]result, n)
	one := func(i int) {
		out[i] = ask(r, fmt.Sprintf("%s.%c%d.test.", host, kind, from+i), typ, "c"+strconv.Itoa(i))
	}
	one(0)
	var wg sync.WaitGroup
	next := atomic.Int32{}
	for range 4 {
		wg.Go(func() {
			for i := int(next.Add(1)); i < n; i = int(next.Add(1)) {
				one(i)
			}
		})
	}
	wg.Wait()
	return out
}

func fresh(v6 bool, fb, host string, kind byte, n int, typ uint16) sum {
	return summarize(names(resolver.New(options(v6, fb)), host, kind, 0, n, typ))
}

var failed int

func verdict(ok bool, name, detail string) {
	word := "PASS"
	if !ok {
		word = "FAIL"
		failed++
	}
	fmt.Printf("%s  %s\n      %s\n", word, name, detail)
}

func check() {
	const ms = time.Millisecond
	a, www := dns.TypeA, "www"

	restore := noRoute4()
	s := fresh(true, fallback6, www, 'z', 100, a)
	verdict(s.all(100), "1 only IPv6, all well", s.String())
	restore()

	// Alternately, so that a slow minute of the machine hits both.
	pair := func(n int) (with, without sum) {
		var w, wo []result
		for range 2 {
			wo = append(wo, names(resolver.New(options(false, fallback4)), www, 'z', 0, n/2, a)...)
			w = append(w, names(resolver.New(options(true, fallback4)), www, 'z', 0, n/2, a)...)
		}
		return summarize(w), summarize(wo)
	}
	compare := func(w, wo sum) string { return "with IPv6:    " + w.String() + "\n      without IPv6: " + wo.String() }
	w, wo := pair(200)
	verdict(w.all(200) && w.median <= wo.median*11/10, "2 both networks well: at most 10% slower", compare(w, wo))

	restore = allIPv6Lost()
	w = fresh(true, fallback4, www, 'z', 200, a)
	wo = fresh(false, fallback4, www, 'z', 200, a)
	verdict(w.all(200) && w.median <= wo.median+50*ms && w.max <= wo.max+700*ms, "3 IPv6 is set up, its packets are lost: no name to the fallback, median +50 ms, worst +0.7 s", compare(w, wo))
	var fw, fwo []result
	for i := range 20 {
		name := fmt.Sprintf("www.z%d.test.", i)
		fw = append(fw, ask(resolver.New(options(true, fallback4)), name, a, "c"))
		fwo = append(fwo, ask(resolver.New(options(false, fallback4)), name, a, "c"))
	}
	w, wo = summarize(fw), summarize(fwo)
	verdict(w.all(20) && w.max <= wo.max+700*ms, "3a the same, the first name after a start, 20 starts", compare(w, wo))
	restore()

	restore = noRoute6()
	w, wo = pair(200)
	verdict(w.all(200) && w.median <= wo.median*11/10 && w.max <= wo.max+100*ms, "4 no route over IPv6: no difference", compare(w, wo))
	w = fresh(true, fallback4, www, 's', 15, a) // fewer than the breaker counts
	wo = fresh(false, fallback4, www, 's', 15, a)
	verdict(w.from["fallback"] == 15 && w.median <= wo.median+50*ms, "6b servers with IPv6 only, and no IPv6: the fallback, not later than now", compare(w, wo))
	restore()

	s = fresh(true, fallback4, www, 's', 50, a)
	verdict(s.all(50), "6a servers with IPv6 only", s.String())

	// 7: how many connections one name opens
	var dials atomic.Int32
	o := options(true, fallback4)
	o.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dials.Add(1)
		return new(net.Dialer).DialContext(ctx, network, addr)
	}
	r := resolver.New(o)
	var rs []result
	most := int32(0)
	for i := range 50 {
		dials.Store(0)
		rs = append(rs, ask(r, fmt.Sprintf("www.g%d.test.", i), a, "c"))
		most = max(most, dials.Load())
	}
	s = summarize(rs)
	verdict(s.all(50) && most < 32, "7 servers named without addresses", fmt.Sprintf("%v, at most %d queries for a name", s, most))

	restore = noRoute4()
	cut := fresh(true, fallback6, "big", 'z', 50, dns.TypeTXT)
	verdict(cut.all(50), "8 a cut answer, again over TCP over IPv6", cut.String())

	sh("ip", "link", "set", "eth0", "mtu", "1280")
	servers("ip", "link", "set", "eth0", "mtu", "1280")
	s = fresh(true, fallback6, "big", 'z', 50, dns.TypeTXT)
	m := fresh(true, fallback6, "mid", 'z', 50, dns.TypeTXT)
	verdict(s.all(50) && m.all(50) && s.median <= cut.median*11/10, "9a MTU 1280, the least IPv6 allows", "3000 bytes: "+s.String()+"\n      1000 bytes: "+m.String())
	sh("ip", "link", "set", "eth0", "mtu", "1500")
	servers("ip", "link", "set", "eth0", "mtu", "1500")

	restoreBig := lose("output", "udp length > 600")
	s = fresh(true, fallback6, "mid", 'z', 15, dns.TypeTXT)
	verdict(s.all(15), "9b UDP answers over 600 bytes are lost on the way", s.String())
	restoreBig()

	// 5: IPv6 goes away in the middle and comes back, one resolver all along
	r = resolver.New(options(true, fallback6))
	before := summarize(names(r, www, 'z', 0, 30, a))
	back := allIPv6Lost()
	var during []result
	for start, i := time.Now(), 0; time.Since(start) < 60*time.Second; i++ {
		during = append(during, ask(r, fmt.Sprintf("www.z%d.test.", 100+i), a, "c"))
		time.Sleep(500 * ms)
	}
	back()
	start, row, returned := time.Now(), 0, time.Duration(0)
	for i := 0; time.Since(start) < 150*time.Second && row < 10; i++ {
		if ask(r, fmt.Sprintf("www.z%d.test.", 500+i), a, "c").from == "recursion" {
			if row++; row == 1 {
				returned = time.Since(start)
			}
		} else {
			row = 0
		}
		time.Sleep(500 * ms)
	}
	verdict(before.all(30) && row == 10, "5 IPv6 lost for a minute, then back: recursion again without a restart",
		fmt.Sprintf("before: %v\n      while lost: %v\n      recursion again %.1f s after IPv6 came back", before, summarize(during), returned.Seconds()))
	restore()

	fmt.Printf("IPV6-STAND done, %d of the checks failed\n", failed)
	if failed > 0 {
		os.Exit(1)
	}
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "serve" {
		serve()
	}
	check()
}
