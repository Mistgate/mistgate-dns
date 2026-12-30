package resolver

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func testQuery(t *testing.T, id uint16) []byte {
	t.Helper()
	q := new(dns.Msg)
	q.SetQuestion("example.test.", dns.TypeA)
	q.Id = id
	b, e := q.Pack()
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func unpack(t *testing.T, b []byte) *dns.Msg {
	t.Helper()
	m := new(dns.Msg)
	if e := m.Unpack(b); e != nil {
		t.Fatal(e)
	}
	return m
}
func answer(q *dns.Msg, ttl uint32) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(q)
	m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl}, A: net.ParseIP("192.0.2.1")}}
	return m
}
func server(t *testing.T, handler dns.Handler) string {
	t.Helper()
	var l net.Listener
	var p net.PacketConn
	var e error
	// TCP first: Windows reserves TCP port ranges (Hyper-V) that the UDP ephemeral allocator does not avoid.
	for i := 0; i < 2000; i++ {
		l, e = net.Listen("tcp", "127.0.0.1:0")
		if e != nil {
			continue
		}
		p, e = net.ListenPacket("udp", l.Addr().String())
		if e == nil {
			break
		}
		l.Close()
	}
	if e != nil {
		t.Fatal(e)
	}
	a := &dns.Server{Listener: l, Handler: handler}
	b := &dns.Server{PacketConn: p, Handler: handler}
	go a.ActivateAndServe()
	go b.ActivateAndServe()
	t.Cleanup(func() { a.Shutdown(); b.Shutdown() })
	return l.Addr().String()
}
func TestCoalesceAndIDAndECS(t *testing.T) {
	var count atomic.Int32
	var observed atomic.Uint32
	var ecs atomic.Bool
	addr := server(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		count.Add(1)
		observed.Store(uint32(q.Id))
		if o := q.IsEdns0(); o != nil {
			for _, v := range o.Option {
				if v.Option() == dns.EDNS0SUBNET {
					ecs.Store(true)
				}
			}
		}
		time.Sleep(100 * time.Millisecond)
		w.WriteMsg(answer(q, 60))
	}))
	r := New(Options{Upstreams: []string{addr}, CacheBytes: 65536})
	q := unpack(t, testQuery(t, 123))
	q.SetEdns0(1232, false)
	q.IsEdns0().Option = append(q.IsEdns0().Option, &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.ParseIP("192.0.2.1")})
	b, _ := q.Pack()
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			m := unpack(t, r.Exchange(context.Background(), b, "client"))
			if m.Id != 123 || len(m.Answer) != 1 {
				t.Errorf("bad answer: %v", m)
			}
		}()
	}
	wg.Wait()
	if count.Load() != 1 || observed.Load() == 123 || ecs.Load() {
		t.Fatalf("count=%d id=%d ecs=%v", count.Load(), observed.Load(), ecs.Load())
	}
}
func TestSuspiciousUDP(t *testing.T) {
	var calls atomic.Int32
	addr := server(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		if _, ok := w.RemoteAddr().(*net.UDPAddr); ok {
			m := new(dns.Msg)
			m.SetRcode(q, dns.RcodeNameError)
			w.WriteMsg(m)
		} else {
			w.WriteMsg(answer(q, 60))
		}
	}))
	dial := func(ctx context.Context, n, a string) (net.Conn, error) {
		if n == "tcp" && calls.Add(1) == 1 {
			return nil, errors.New("first TCP fails")
		}
		return (&net.Dialer{}).DialContext(ctx, n, a)
	}
	r := New(Options{Upstreams: []string{addr}, Dial: dial})
	m := unpack(t, r.Exchange(context.Background(), testQuery(t, 1), "a"))
	if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 || calls.Load() < 2 { // the check of the forwarder dials too
		t.Fatalf("forged answer accepted: %v calls %d", m, calls.Load())
	}
}
func TestStaleAndTTL(t *testing.T) {
	var down atomic.Bool
	addr := server(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		if !down.Load() {
			w.WriteMsg(answer(q, 1))
		}
	}))
	r := New(Options{Upstreams: []string{addr}, CacheBytes: 65536})
	q := testQuery(t, 1)
	if m := unpack(t, r.Exchange(context.Background(), q, "a")); len(m.Answer) != 1 {
		t.Fatal(m)
	}
	down.Store(true)
	time.Sleep(1100 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	m := unpack(t, r.Exchange(ctx, q, "a"))
	if len(m.Answer) != 1 || m.Answer[0].Header().Ttl != 30 || r.Stats().StaleServed != 1 {
		t.Fatal(m)
	}
}
func TestCacheTTLAndBounds(t *testing.T) {
	r := New(Options{CacheBytes: 8192})
	q := unpack(t, testQuery(t, 1))
	k := cacheKey(q)
	m := answer(q, 999999)
	r.put(k, m)
	got, state := r.get(k)
	if state != 1 || got.Answer[0].Header().Ttl > 86400 {
		t.Fatal(got, state)
	}
	m.Answer[0].Header().Ttl = 0
	r.put(k, m)
	n := new(dns.Msg)
	n.SetRcode(q, dns.RcodeNameError)
	n.Ns = []dns.RR{&dns.SOA{Hdr: dns.RR_Header{Name: "test.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 100}, Ns: "ns.test.", Mbox: "host.test.", Minttl: 2}}
	r.put(k, n)
	got, state = r.get(k)
	if state != 1 || got.Ns[0].Header().Ttl > 2 {
		t.Fatal(got, state)
	}
	sh := &r.shards[int(k[0])%len(r.shards)]
	sh.Lock()
	stored := sh.items[k].Value.(*entry)
	stored.expires = time.Now().Add(-3 * time.Second)
	sh.Unlock()
	if _, state = r.get(k); state != 2 {
		t.Fatalf("negative entry did not expire: %d", state)
	}
	for i := 0; i < 1000; i++ {
		q.Question[0].Name = string(rune('a'+i%26)) + strings.Repeat("x", i%60) + ".test."
		r.put(cacheKey(q), answer(q, 100))
	}
	total := 0
	for i := range r.shards {
		total += r.shards[i].size
	}
	if total > 8192 {
		t.Fatal(total)
	}
}

// Most answers are shorter than what it takes to keep them: a limit that counted messages only let the heap grow six times
// past it.
func TestCacheMemoryStaysNearItsLimit(t *testing.T) {
	const limit = 8 << 20
	heap := func() int64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc)
	}
	q := unpack(t, testQuery(t, 1))
	before := heap()
	r := New(Options{CacheBytes: limit})
	for i := range 60000 {
		q.Question[0].Name = fmt.Sprintf("n%d.test.", i)
		r.put(cacheKey(q), answer(q, 100))
	}
	if grown := heap() - before; grown > limit*5/4 || grown < limit/2 {
		t.Errorf("the heap grew by %d bytes for a cache of %d", grown, limit)
	}
	// Whatever way an entry leaves, it gives back what it took.
	r.put(cacheKey(q), answer(q, 100)) // replaced
	for i := range r.shards {
		s := &r.shards[i]
		var keys [][32]byte
		for k, e := range s.items {
			e.Value.(*entry).expires = time.Now().Add(-25 * time.Hour)
			keys = append(keys, k)
		}
		for _, k := range keys {
			r.get(k)
		}
		if s.size != 0 || s.lru.Len() != 0 {
			t.Fatalf("shard %d: %d bytes and %d entries left", i, s.size, s.lru.Len())
		}
	}
}
func TestPanicAndRate(t *testing.T) {
	r := New(Options{Upstreams: []string{"127.0.0.1:53"}, Dial: func(context.Context, string, string) (net.Conn, error) { panic("test") }})
	q := testQuery(t, 1)
	m := unpack(t, r.Exchange(context.Background(), q, "a"))
	if m.Rcode != dns.RcodeServerFailure || r.Stats().Panics != 1 {
		t.Fatal(m, r.Stats())
	}
	// Empty upstreams now mean recursion; use a dial that fails at once so this
	// stays a test of the token bucket rather than of the network.
	r = New(Options{Upstreams: []string{"127.0.0.1:53"}, Dial: func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("down")
	}})
	for i := 0; i < 200; i++ {
		m = unpack(t, r.Exchange(context.Background(), q, "a"))
		if m.Rcode == dns.RcodeRefused {
			t.Fatal(i)
		}
	}
	for i := 0; i < 50 && m.Rcode != dns.RcodeRefused; i++ { // a slow machine refills a token or two meanwhile
		m = unpack(t, r.Exchange(context.Background(), q, "a"))
	}
	if m.Rcode != dns.RcodeRefused {
		t.Fatal(m)
	}
}
func TestTruncate(t *testing.T) {
	addr := server(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		for i := 0; i < 20; i++ {
			m.Answer = append(m.Answer, &dns.TXT{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60}, Txt: []string{strings.Repeat("x", 100)}})
		}
		w.WriteMsg(m)
	}))
	r := New(Options{Upstreams: []string{addr}})
	q := testQuery(t, 1)
	b := r.Exchange(context.Background(), q, "a")
	if len(b) > 512 || !unpack(t, b).Truncated {
		t.Fatal(len(b))
	}
	if unpack(t, r.ExchangeTCP(context.Background(), q, "a")).Truncated {
		t.Fatal("TCP truncated")
	}
}
func cert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IsCA: true, BasicConstraintsValid: true}
	der, e := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	c, e := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	if e != nil {
		t.Fatal(e)
	}
	pool := x509.NewCertPool()
	p, _ := x509.ParseCertificate(der)
	pool.AddCert(p)
	return c, pool
}
func TestEncrypted(t *testing.T) {
	c, pool := cert(t)
	h := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := answer(q, 60)
		m.AuthenticatedData = true
		w.WriteMsg(m)
	})
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	s := &dns.Server{Listener: tls.NewListener(l, &tls.Config{Certificates: []tls.Certificate{c}}), Net: "tcp-tls", Handler: h}
	go s.ActivateAndServe()
	defer s.Shutdown()
	dial := func(ctx context.Context, n, a string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, n, l.Addr().String())
	}
	r := New(Options{Upstreams: []string{"127.0.0.1:853"}, Dial: dial, RootCAs: pool})
	q := unpack(t, testQuery(t, 1))
	q.AuthenticatedData = true
	if m := unpack(t, r.Exchange(context.Background(), pack(q), "a")); len(m.Answer) != 1 || !m.AuthenticatedData {
		t.Fatal(m)
	}
	web := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != "POST" || req.Header.Get("Content-Type") != "application/dns-message" {
			t.Error("bad request")
		}
		q := new(dns.Msg)
		buf := make([]byte, 65535)
		n, _ := req.Body.Read(buf)
		if q.Unpack(buf[:n]) != nil {
			t.Error("bad query")
			return
		}
		b, _ := answer(q, 60).Pack()
		w.Write(b)
	}))
	web.TLS = &tls.Config{Certificates: []tls.Certificate{c}}
	web.EnableHTTP2 = true
	web.StartTLS()
	defer web.Close()
	r = New(Options{Upstreams: []string{web.URL + "/dns-query"}, RootCAs: pool})
	if m := unpack(t, r.Exchange(context.Background(), testQuery(t, 1), "a")); len(m.Answer) != 1 {
		t.Fatal(m)
	}
	// The same DoH server as the fallback of a recursion whose only root is dead.
	r = New(Options{Roots: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:1")}, Fallback: []string{web.URL + "/dns-запрос"}, RootCAs: pool, CacheBytes: 65536})
	if m := unpack(t, r.Exchange(context.Background(), testQuery(t, 2), "a")); len(m.Answer) != 1 || r.Stats().Fallbacks == 0 {
		t.Fatalf("DoH fallback: %v", m)
	}
}

func TestStaleAfterTimeoutRefreshes(t *testing.T) {
	old := staleAfter
	staleAfter = 200 * time.Millisecond
	t.Cleanup(func() { staleAfter = old })
	started := make(chan struct{}, 1)
	addr := server(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		started <- struct{}{}
		time.Sleep(time.Second)
		m := answer(q, 60)
		m.Answer[0].(*dns.A).A = net.ParseIP("192.0.2.2")
		w.WriteMsg(m)
	}))
	r := New(Options{Upstreams: []string{addr}, CacheBytes: 65536})
	q := unpack(t, testQuery(t, 1))
	k := cacheKey(q)
	r.put(k, answer(q, 60))
	s := &r.shards[int(k[0])%len(r.shards)]
	s.Lock()
	s.items[k].Value.(*entry).expires = time.Now().Add(-time.Second)
	s.Unlock()
	start := time.Now()
	m := unpack(t, r.Exchange(context.Background(), pack(q), "client"))
	if elapsed := time.Since(start); elapsed < 150*time.Millisecond || elapsed > time.Second {
		t.Fatalf("stale response took %v", elapsed)
	}
	if len(m.Answer) != 1 || m.Answer[0].Header().Ttl != 30 || !m.Answer[0].(*dns.A).A.Equal(net.ParseIP("192.0.2.1")) {
		t.Fatalf("wrong stale answer: %v", m)
	}
	<-started
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		m, state := r.get(k)
		if state == 1 && m.Answer[0].(*dns.A).A.Equal(net.ParseIP("192.0.2.2")) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("background resolve did not refresh cache")
}

func TestCancelledLeaderDoesNotCancelWaiter(t *testing.T) {
	started := make(chan struct{}, 1)
	addr := server(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		started <- struct{}{}
		time.Sleep(500 * time.Millisecond)
		w.WriteMsg(answer(q, 60))
	}))
	r := New(Options{Upstreams: []string{addr}})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); r.Exchange(ctx, testQuery(t, 1), "a") }()
	<-started
	time.AfterFunc(50*time.Millisecond, cancel)
	m := unpack(t, r.Exchange(context.Background(), testQuery(t, 2), "b"))
	<-done
	if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 {
		t.Fatalf("waiter failed: %v", m)
	}
}

func TestUDPInvalidIDSkipped(t *testing.T) {
	p, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	go func() {
		buf := make([]byte, 65535)
		n, peer, err := p.ReadFrom(buf)
		if err != nil {
			return
		}
		q := new(dns.Msg)
		if q.Unpack(buf[:n]) != nil {
			return
		}
		m := answer(q, 60)
		m.Id++
		p.WriteTo(pack(m), peer)
		m.Id = q.Id
		m.Answer[0].(*dns.A).A = net.ParseIP("192.0.2.2")
		p.WriteTo(pack(m), peer)
	}()
	r := New(Options{Upstreams: []string{p.LocalAddr().String()}, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		if network == "tcp" {
			return nil, errors.New("TCP refused")
		}
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}})
	m := unpack(t, r.Exchange(context.Background(), testQuery(t, 1), "client"))
	if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 || !m.Answer[0].(*dns.A).A.Equal(net.ParseIP("192.0.2.2")) {
		t.Fatalf("wrong UDP answer: %v", m)
	}
}

func TestClientOPT(t *testing.T) {
	addr := server(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := answer(q, 60)
		m.SetEdns0(4096, false)
		m.IsEdns0().Option = append(m.IsEdns0().Option, &dns.EDNS0_NSID{Code: dns.EDNS0NSID, Nsid: "abcd"})
		w.WriteMsg(m)
	}))
	r := New(Options{Upstreams: []string{addr}})
	for _, edns := range []bool{false, true} {
		q := unpack(t, testQuery(t, 1))
		if edns {
			q.SetEdns0(4096, true)
		}
		m := unpack(t, r.ExchangeTCP(context.Background(), pack(q), "client"))
		if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 {
			t.Fatalf("bad answer: %v", m)
		}
		count := 0
		for _, rr := range m.Extra {
			if o, ok := rr.(*dns.OPT); ok {
				count++
				if !edns || o.UDPSize() != 1232 || !o.Do() || len(o.Option) != 0 {
					t.Fatalf("bad OPT: %v", o)
				}
			}
		}
		if (edns && count != 1) || (!edns && count != 0) {
			t.Fatalf("edns=%v OPT count=%d", edns, count)
		}
	}
}

func TestInternalLookupsNotRateLimited(t *testing.T) {
	addr := server(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) { w.WriteMsg(answer(q, 60)) }))
	r := New(Options{Upstreams: []string{addr}, CacheBytes: 65536})
	for i := 0; i < 300; i++ {
		ips, err := r.LookupIP(context.Background(), "example.test")
		if err != nil || len(ips) == 0 {
			t.Fatalf("lookup %d: %v %v", i, ips, err)
		}
	}
}

func TestNotifyNotImplemented(t *testing.T) {
	q := unpack(t, testQuery(t, 1))
	q.Opcode = dns.OpcodeNotify
	m := unpack(t, New(Options{}).Exchange(context.Background(), pack(q), "client"))
	if m.Rcode != dns.RcodeNotImplemented {
		t.Fatalf("NOTIFY: %v", m)
	}
}

func TestAttemptTimeout(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, e := l.Accept()
		if e == nil {
			defer c.Close()
			b := make([]byte, 1024)
			for {
				if _, e = c.Read(b); e != nil {
					return
				}
			}
		}
	}()
	good := server(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) { w.WriteMsg(answer(q, 60)) }))
	r := New(Options{Upstreams: []string{l.Addr().String(), good}})
	start := time.Now()
	m := unpack(t, r.Exchange(context.Background(), testQuery(t, 1), ""))
	if len(m.Answer) != 1 || time.Since(start) > 4*time.Second {
		t.Fatalf("answer=%v elapsed=%v", m, time.Since(start))
	}
}

func TestUpstreamQueryShape(t *testing.T) {
	addr := server(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		if !q.RecursionDesired || q.IsEdns0() == nil || q.IsEdns0().UDPSize() != 1232 || !q.IsEdns0().Do() {
			t.Error("wrong upstream query", q)
		}
		w.WriteMsg(answer(q, 60))
	}))
	q := unpack(t, testQuery(t, 1))
	q.RecursionDesired = false
	q.SetEdns0(4096, true)
	m := unpack(t, New(Options{Upstreams: []string{addr}}).ExchangeTCP(context.Background(), pack(q), ""))
	if len(m.Answer) != 1 {
		t.Fatal(m)
	}
}

func TestLargeUDPAnswer(t *testing.T) {
	p, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &dns.Server{PacketConn: p, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		for i := 0; i < 4; i++ {
			m.Answer = append(m.Answer, &dns.TXT{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60}, Txt: []string{strings.Repeat("x", 210)}})
		}
		w.WriteMsg(m)
	})}
	go s.ActivateAndServe()
	defer s.Shutdown()
	q := unpack(t, testQuery(t, 1))
	q.SetEdns0(4096, false)
	m := unpack(t, New(Options{Upstreams: []string{p.LocalAddr().String()}}).ExchangeTCP(context.Background(), pack(q), ""))
	if len(m.Answer) != 4 || m.Truncated {
		t.Fatal(m)
	}
}

func TestDoHRedirect(t *testing.T) {
	c, pool := cert(t)
	var followed atomic.Bool
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/redirect" {
			http.Redirect(w, req, "/target", http.StatusTemporaryRedirect)
			return
		}
		followed.Store(true)
		q := new(dns.Msg)
		b := make([]byte, 65535)
		n, _ := req.Body.Read(b)
		if q.Unpack(b[:n]) == nil {
			w.Write(pack(answer(q, 60)))
		}
	}))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{c}}
	s.StartTLS()
	defer s.Close()
	m := unpack(t, New(Options{Upstreams: []string{s.URL + "/redirect"}, RootCAs: pool}).Exchange(context.Background(), testQuery(t, 1), ""))
	if m.Rcode != dns.RcodeServerFailure || followed.Load() {
		t.Fatal(m, followed.Load())
	}
}

func TestPrefetchOnce(t *testing.T) {
	var count atomic.Int32
	addr := server(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		if q.Question[0].Name == "example.test." { // not the check of the forwarder
			count.Add(1)
		}
		w.WriteMsg(response(q, dns.RcodeServerFailure))
	}))
	r := New(Options{Upstreams: []string{addr}, CacheBytes: 65536})
	q := unpack(t, testQuery(t, 1))
	k := cacheKey(q)
	r.put(k, answer(q, 1))
	sh := &r.shards[int(k[0])%len(r.shards)]
	sh.Lock()
	sh.items[k].Value.(*entry).expires = time.Now().Add(800 * time.Millisecond)
	sh.Unlock()
	for i := 0; i < 20; i++ {
		r.Exchange(context.Background(), pack(q), "")
		time.Sleep(2 * time.Millisecond)
	}
	if count.Load() != 1 {
		t.Fatal(count.Load())
	}
}

func TestFailedPrefetchKeepsAnswer(t *testing.T) {
	addr := server(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) { w.WriteMsg(response(q, dns.RcodeServerFailure)) }))
	r := New(Options{Upstreams: []string{addr}, CacheBytes: 65536})
	q := unpack(t, testQuery(t, 1))
	k := cacheKey(q)
	r.put(k, answer(q, 60))
	if _, _, err := r.resolve(context.Background(), k, q, true); err == nil {
		t.Fatal("prefetch against a failing upstream reported success")
	}
	if m, state := r.get(k); state != 1 || len(m.Answer) != 1 {
		t.Fatalf("state %d after a failed prefetch", state)
	}
}

func TestFailedRefreshKeepsStaleAnswer(t *testing.T) {
	addr := server(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) { w.WriteMsg(response(q, dns.RcodeServerFailure)) }))
	r := New(Options{Upstreams: []string{addr}, CacheBytes: 65536})
	q := unpack(t, testQuery(t, 1))
	k := cacheKey(q)
	r.put(k, answer(q, 60))
	s := &r.shards[int(k[0])%len(r.shards)]
	s.Lock()
	s.items[k].Value.(*entry).expires = time.Now().Add(-time.Second)
	s.Unlock()
	if _, _, err := r.resolve(context.Background(), k, q, false); err == nil {
		t.Fatal("refresh against a failing upstream reported success")
	}
	if m, state := r.get(k); state != 2 || len(m.Answer) != 1 {
		t.Fatalf("state %d after a failed refresh of a stale entry", state)
	}
}

func TestFailedPrefetchWithoutEntryCachesNothing(t *testing.T) {
	addr := server(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) { w.WriteMsg(response(q, dns.RcodeServerFailure)) }))
	r := New(Options{Upstreams: []string{addr}, CacheBytes: 65536})
	q := unpack(t, testQuery(t, 1))
	k := cacheKey(q)
	if _, _, err := r.resolve(context.Background(), k, q, true); err == nil {
		t.Fatal("prefetch against a failing upstream reported success")
	}
	if _, state := r.get(k); state != 0 {
		t.Fatalf("a failed prefetch cached SERVFAIL, state %d", state)
	}
}

func TestLeaderRechecksCache(t *testing.T) {
	r := New(Options{CacheBytes: 65536})
	q := unpack(t, testQuery(t, 1))
	k := cacheKey(q)
	r.put(k, answer(q, 60))
	b, _, err := r.resolve(context.Background(), k, q, false)
	if err != nil || len(unpack(t, b).Answer) != 1 {
		t.Fatal(err)
	}
}

func TestQuestionCaseFold(t *testing.T) {
	addr := server(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := answer(q, 60)
		m.Question[0].Name = strings.ToLower(m.Question[0].Name)
		w.WriteMsg(m)
	}))
	q := unpack(t, testQuery(t, 1))
	q.Question[0].Name = "ExAmPlE.test."
	m := unpack(t, New(Options{Upstreams: []string{addr}}).Exchange(context.Background(), pack(q), ""))
	if len(m.Answer) != 1 {
		t.Fatal(m)
	}
}

func TestClientFlags(t *testing.T) {
	addr := server(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := answer(q, 60)
		m.Authoritative = true
		m.RecursionAvailable = false
		m.AuthenticatedData = true
		w.WriteMsg(m)
	}))
	web := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		m := answer(unpack(t, b), 60)
		m.AuthenticatedData = true
		w.Write(pack(m))
	}))
	web.EnableHTTP2 = true
	web.StartTLS()
	defer web.Close()
	pool := x509.NewCertPool()
	pool.AddCert(web.Certificate())
	doh := web.URL + "/dns-query"
	for _, opts := range []Options{{Upstreams: []string{addr}}, {Upstreams: []string{doh}}, {Fallback: []string{addr}, NoRecursion: true}, {Fallback: []string{doh}, NoRecursion: true}} {
		opts.RootCAs = pool
		secret := slices.Contains(append(opts.Upstreams, opts.Fallback...), doh)
		for _, mode := range []string{"none", "do", "ad"} {
			q := unpack(t, testQuery(t, 1))
			if mode == "do" {
				q.SetEdns0(1232, true)
			}
			q.AuthenticatedData = mode == "ad"
			m := unpack(t, New(opts).Exchange(context.Background(), pack(q), ""))
			// "Validated" counts only from a server that nobody on the way can speak for.
			if len(m.Answer) != 1 || m.Authoritative || !m.RecursionAvailable || m.AuthenticatedData != (mode != "none" && secret) {
				t.Fatal(opts.Upstreams, opts.Fallback, mode, m)
			}
		}
	}
}

func TestErrorRepliesOPT(t *testing.T) {
	r := New(Options{})
	q := unpack(t, testQuery(t, 1))
	q.SetEdns0(4096, true)
	q.Opcode = dns.OpcodeNotify
	m := unpack(t, r.Exchange(context.Background(), pack(q), ""))
	if m.Rcode != dns.RcodeNotImplemented || m.IsEdns0() == nil || m.IsEdns0().UDPSize() != 1232 || !m.IsEdns0().Do() {
		t.Fatal(m)
	}
	for i := 0; i < 200; i++ {
		r.allow("client")
	}
	q.Opcode = dns.OpcodeQuery
	m = unpack(t, r.Exchange(context.Background(), pack(q), "client"))
	if m.Rcode != dns.RcodeRefused || m.IsEdns0() == nil || m.IsEdns0().UDPSize() != 1232 || !m.IsEdns0().Do() {
		t.Fatal(m)
	}
}

func TestNegativeCNAMETTL(t *testing.T) {
	r := New(Options{CacheBytes: 65536})
	q := unpack(t, testQuery(t, 1))
	m := new(dns.Msg)
	m.SetReply(q)
	m.Answer = []dns.RR{&dns.CNAME{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 86400}, Target: "other.test."}}
	m.Ns = []dns.RR{&dns.SOA{Hdr: dns.RR_Header{Name: "test.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 120}, Ns: "ns.test.", Mbox: "host.test.", Minttl: 60}}
	k := cacheKey(q)
	r.put(k, m)
	sh := &r.shards[int(k[0])%len(r.shards)]
	sh.Lock()
	defer sh.Unlock()
	e := sh.items[k]
	if e == nil || e.Value.(*entry).ttl != 60*time.Second {
		t.Fatal(e)
	}
}

func TestMalformedConsumesRateLimit(t *testing.T) {
	r := New(Options{})
	for i := 0; i < 300; i++ {
		r.Exchange(context.Background(), []byte{1, 2, 3}, "client")
	}
	m := unpack(t, r.Exchange(context.Background(), testQuery(t, 1), "client"))
	if m.Rcode != dns.RcodeRefused {
		t.Fatal(m)
	}
}

// bomb is a message whose additional section is n records owned by a pointer to the longest possible question name:
// small on the wire, about a kilobyte a record once unpacked.
func bomb(id uint16, response bool, n int) []byte {
	b := binary.BigEndian.AppendUint16(nil, id)
	flags := uint16(0x0100)
	if response {
		flags = 0x8180
	}
	for _, v := range []uint16{flags, 1, 0, 0, uint16(n)} {
		b = binary.BigEndian.AppendUint16(b, v)
	}
	for i := 0; i < 3; i++ {
		b = append(append(b, 63), bytes.Repeat([]byte{1}, 63)...)
	}
	b = append(append(b, 61), bytes.Repeat([]byte{1}, 61)...)
	b = append(b, 0, 0, 1, 0, 1)
	for i := 0; i < n; i++ {
		b = append(b, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0)
	}
	return b
}

// allocated is how many bytes f allocates.
func allocated(f func()) uint64 {
	var a, b runtime.MemStats
	runtime.ReadMemStats(&a)
	f()
	runtime.ReadMemStats(&b)
	return b.TotalAlloc - a.TotalAlloc
}

func TestCompressedNamesDoNotFillTheMemory(t *testing.T) {
	r := New(Options{})
	big := bomb(7, false, 5000)
	if n := allocated(func() { new(dns.Msg).Unpack(big) }); n < 4<<20 {
		t.Fatalf("the message is no bomb: %d bytes", n)
	}
	for name, b := range map[string][]byte{"64 KiB": big, "under the size limit": bomb(7, false, 300)} {
		var out []byte
		if n := allocated(func() { out = r.ExchangeTCP(context.Background(), b, "client") }); n > 64<<10 {
			t.Errorf("%s: a query allocated %d bytes", name, n)
		}
		if m := unpack(t, out); m.Rcode != dns.RcodeFormatError || m.Id != 7 {
			t.Errorf("%s: %v", name, m)
		}
	}
	reply := bomb(7, true, 5000)
	if n := allocated(func() {
		if _, err := unpackReply(reply); err == nil {
			t.Error("a bomb of an upstream was unpacked")
		}
	}); n > 64<<10 {
		t.Errorf("an answer allocated %d bytes", n)
	}
	if m, err := unpackReply(bomb(7, true, maxReplyRecords)); err != nil || len(m.Extra) != maxReplyRecords {
		t.Errorf("an answer at the limit: %v", err)
	}
}

func TestQueryShape(t *testing.T) {
	r := New(Options{})
	any := new(dns.Msg)
	any.SetQuestion("example.com.", dns.TypeANY) // answered without an upstream
	any.SetEdns0(1232, false)
	pad := &dns.EDNS0_PADDING{Padding: make([]byte, 1000)}
	any.IsEdns0().Option = append(any.IsEdns0().Option, pad)
	if m := unpack(t, r.Exchange(context.Background(), pack(any), "")); m.Rcode != dns.RcodeSuccess {
		t.Fatalf("a padded query: %v", m)
	}
	for i, off := range []int{4, 6, 8, 10} { // questions, answers, authority, additional
		b := pack(any)
		b[off+1] = 3
		if m := unpack(t, r.Exchange(context.Background(), b, "")); m.Rcode != dns.RcodeFormatError {
			t.Errorf("section %d with 3 records: %v", i, m)
		}
	}
	pad.Padding = make([]byte, maxQuery)
	if m := unpack(t, r.Exchange(context.Background(), pack(any), "")); m.Rcode != dns.RcodeFormatError {
		t.Errorf("a query over the size limit: %v", m.Rcode)
	}
	// Many questions with one long name: small on the wire, large unpacked.
	b := bomb(7, false, 0)
	for i := 0; i < 500; i++ {
		b = append(b, 0xc0, 12, 0, 1, 0, 1)
	}
	binary.BigEndian.PutUint16(b[4:], 501)
	if n := allocated(func() { r.Exchange(context.Background(), b, "") }); n > 64<<10 {
		t.Errorf("a query with 501 questions allocated %d bytes", n)
	}
	if n := allocated(func() { unpackReply(b) }); n > 64<<10 {
		t.Errorf("an answer with 501 questions allocated %d bytes", n)
	}
	if m := unpack(t, r.Exchange(context.Background(), nil, "")); m.Rcode != dns.RcodeFormatError {
		t.Errorf("an empty query: %v", m)
	}
}

// Answers that are too large to be honest are refused on every way in: plain DNS and DoH.
func TestUpstreamBombIsRefused(t *testing.T) {
	reply := func(q *dns.Msg) []byte {
		m := answer(q, 60)
		for i := 0; i < maxReplyRecords; i++ {
			m.Extra = append(m.Extra, m.Answer[0])
		}
		m.Compress = true
		b, err := m.Pack()
		if err != nil {
			t.Error(err)
		}
		return b
	}
	addr := server(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) { w.Write(reply(q)) }))
	l := newLab(t)
	root := l.serve(dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		m.Authoritative = true
		if w.LocalAddr().Network() == "udp" {
			m.Truncated = true
			w.WriteMsg(m)
			return
		}
		m.Answer = answer(q, 60).Answer
		for i := 0; i < maxReplyRecords; i++ {
			m.Extra = append(m.Extra, m.Answer[0])
		}
		m.Compress = true
		w.WriteMsg(m)
	}))
	if m := resolve(t, New(l.options(root)), "bomb.", dns.TypeA); m.Rcode != dns.RcodeServerFailure {
		t.Errorf("a name server: %v answers", len(m.Answer))
	}
	c, pool := cert(t)
	web := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		q := new(dns.Msg)
		if q.Unpack(b) == nil {
			w.Write(reply(q))
		}
	}))
	web.TLS = &tls.Config{Certificates: []tls.Certificate{c}}
	web.StartTLS()
	defer web.Close()
	for _, up := range []string{addr, web.URL + "/dns-query"} {
		r := New(Options{Upstreams: []string{up}, RootCAs: pool})
		if m := unpack(t, r.Exchange(context.Background(), testQuery(t, 1), "")); m.Rcode != dns.RcodeServerFailure {
			t.Errorf("%s: %v answers", up, len(m.Answer))
		}
	}
}

func TestOneClientCannotHoldEverySlot(t *testing.T) {
	release := make(chan struct{})
	r := New(Options{Upstreams: []string{"192.0.2.1"}, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		select {
		case <-release:
		case <-ctx.Done():
		}
		return nil, errors.New("dead")
	}})
	ask := func(i int, client string) *dns.Msg {
		q := new(dns.Msg)
		q.SetQuestion(fmt.Sprintf("n%d.example.", i), dns.TypeA)
		return unpack(t, r.Exchange(context.Background(), pack(q), client))
	}
	var wg sync.WaitGroup
	for i := 0; i < maxClientBusy; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); ask(i, "greedy") }()
	}
	for deadline := time.Now().Add(5 * time.Second); len(r.slots) < maxClientBusy; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d queries wait", len(r.slots))
		}
	}
	start := time.Now()
	if m := ask(1000, "greedy"); m.Rcode != dns.RcodeServerFailure || time.Since(start) < clientWait || time.Since(start) > clientWait+time.Second {
		t.Errorf("one query too many: %v after %v", m.Rcode, time.Since(start))
	}
	if len(r.slots) != maxClientBusy {
		t.Errorf("%d slots taken", len(r.slots))
	}
	if n := r.Stats().Busy; n != 1 {
		t.Errorf("%d refused for their client counted, want 1", n)
	}
	wg.Add(1)
	go func() { defer wg.Done(); ask(2000, "another") }()
	for deadline := time.Now().Add(5 * time.Second); len(r.slots) != maxClientBusy+1; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("another client gets no slot")
		}
	}
	close(release)
	wg.Wait()
	if len(r.busy) != 0 {
		t.Errorf("%d clients still counted", len(r.busy))
	}
}

// hip is a message with one HIP record whose list of rendezvous servers is n pointers to the longest question name.
func hip(response bool, n int) []byte {
	b := bomb(7, response, 0)
	binary.BigEndian.PutUint16(b[10:], 1)
	b = append(b, 0, 0, 55, 0, 1, 0, 0, 0, 0)
	b = binary.BigEndian.AppendUint16(b, uint16(8+2*n))
	b = append(b, 1, 2, 0, 3, 0, 0, 0, 0) // a tag and a key of one and three bytes
	for i := 0; i < n; i++ {
		b = append(b, 0xc0, 12)
	}
	return b
}

func TestHIPIsNotUnpacked(t *testing.T) {
	r := New(Options{})
	q, a := hip(false, 1800), hip(true, 7000)
	if n := allocated(func() { new(dns.Msg).Unpack(q) }); n < 1<<20 {
		t.Fatalf("the message is no bomb: %d bytes", n)
	}
	if n := allocated(func() { r.ExchangeTCP(context.Background(), q, "client") }); n > 64<<10 {
		t.Errorf("a query allocated %d bytes", n)
	}
	if n := allocated(func() { unpackReply(a) }); n > 64<<10 {
		t.Errorf("an answer allocated %d bytes", n)
	}
	// Behind other records, in any section, and with a compressed owner.
	m := new(dns.Msg)
	m.SetQuestion("example.com.", dns.TypeA)
	m = answer(m, 60)
	m.Compress = true
	b := pack(m)
	if _, err := unpackReply(b); err != nil {
		t.Fatal(err)
	}
	for _, off := range []int{8, 10} {
		x := append(append([]byte(nil), b...), 0xc0, 12, 0, 55, 0, 1, 0, 0, 0, 0, 0, 0)
		x[off+1]++
		if plausibleReply(x) {
			t.Errorf("a HIP record of section %d was not seen", off)
		}
	}
	for i := range b { // cut short anywhere, or with any byte broken: no panic
		unpackReply(b[:i])
		x := append([]byte(nil), b...)
		x[i] = 0xff
		unpackReply(x)
	}
	if plausibleReply(append(b, make([]byte, maxReply)...)) {
		t.Error("an answer over the size limit")
	}
}

// A prefetch and a refresh behind a stale answer hold a slot after the client got its answer: they count too.
func TestBackgroundQueriesCountForTheClient(t *testing.T) {
	old := staleAfter
	staleAfter = 20 * time.Millisecond
	defer func() { staleAfter = old }()
	release := make(chan struct{})
	r := New(Options{CacheBytes: 1 << 20, Upstreams: []string{"192.0.2.1"}, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		<-release
		return nil, errors.New("dead")
	}})
	busy := func() (n int) {
		r.bucketMu.Lock()
		defer r.bucketMu.Unlock()
		for _, v := range r.busy {
			n += len(v.slots)
		}
		return n
	}
	wait := func(want int) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); busy() != want; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%d queries counted, want %d", busy(), want)
			}
		}
	}
	fresh := new(dns.Msg)
	fresh.SetQuestion("fresh.example.", dns.TypeA)
	r.put(cacheKey(fresh), answer(fresh, 60))
	if r.Exchange(context.Background(), pack(fresh), "client"); busy() != 0 {
		t.Fatal("an answer from the cache is counted as waiting")
	}
	for i, left := range []time.Duration{500 * time.Millisecond, -time.Second} { // about to expire, and stale
		q := new(dns.Msg)
		q.SetQuestion(fmt.Sprintf("n%d.example.", i), dns.TypeA)
		k := cacheKey(q)
		r.put(k, answer(q, 60))
		s := &r.shards[int(k[0])%len(r.shards)]
		s.Lock()
		s.items[k].Value.(*entry).expires = time.Now().Add(left)
		s.Unlock()
		if m := unpack(t, r.Exchange(context.Background(), pack(q), "client")); len(m.Answer) != 1 {
			t.Fatalf("no cached answer: %v", m)
		}
		wait(i + 1)
	}
	close(release)
	wait(0)
}

// No type miekg/dns knows may turn one accepted message into megabytes, whatever fills its data.
func TestNoRecordTypeIsABomb(t *testing.T) {
	const size = maxReply - 300
	fills := map[string][]byte{"pointers": {0xc0, 12}, "zeros": {0}, "one-byte strings": {1, 0}, "ones": {1}, "options": {0, 9, 0, 0}, "keys": {0, 1, 0, 0}}
	for rrtype := range dns.TypeToRR {
		for name, fill := range fills {
			for lead := 0; lead <= 24; lead++ { // the fixed fields before a list
				b := bomb(7, true, 0)
				binary.BigEndian.PutUint16(b[6:], 1)
				b = append(b, 0)
				b = binary.BigEndian.AppendUint16(b, rrtype)
				b = append(b, 0, 1, 0, 0, 0, 0)
				b = binary.BigEndian.AppendUint16(b, size)
				b = append(append(b, make([]byte, lead)...), bytes.Repeat(fill, size)[:size-lead]...)
				if n := allocated(func() { unpackReply(b) }); n > 2<<20 {
					t.Errorf("%s filled with %s after %d bytes: %d bytes", dns.TypeToString[rrtype], name, lead, n)
				}
			}
		}
	}
}

// What a client adds to its question must not reach the forwarder, whose refusal everyone would get from the cache.
func TestForwarderGetsOnlyTheQuestion(t *testing.T) {
	var got []*dns.Msg
	var mu sync.Mutex
	addr := server(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		mu.Lock()
		got = append(got, q)
		mu.Unlock()
		w.WriteMsg(answer(q, 60))
	}))
	r := New(Options{Upstreams: []string{addr}, CacheBytes: 1 << 20})
	opt := func(version uint8, do bool) *dns.OPT {
		o := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
		o.SetVersion(version)
		o.SetUDPSize(4096)
		if do {
			o.SetDo()
		}
		o.Option = []dns.EDNS0{&dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "0011223344556677"}}
		return o
	}
	tsig := &dns.TSIG{Hdr: dns.RR_Header{Name: "key.", Rrtype: dns.TypeTSIG, Class: dns.ClassANY}, Algorithm: dns.HmacSHA256, MACSize: 2, MAC: "abcd"}
	for i, extra := range [][]dns.RR{{opt(0, false), tsig}, {opt(1, true)}, nil} {
		q := new(dns.Msg)
		q.SetQuestion(fmt.Sprintf("n%d.example.", i), dns.TypeA)
		q.CheckingDisabled, q.AuthenticatedData = i == 0, i == 1
		q.Extra = extra
		if m := unpack(t, r.Exchange(context.Background(), pack(q), "client")); m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 {
			t.Fatalf("query %d: %v", i, m)
		}
		mu.Lock()
		up := got[len(got)-1]
		mu.Unlock()
		o := up.IsEdns0()
		if len(up.Extra) != 1 || o == nil || o.Version() != 0 || len(o.Option) != 0 || o.UDPSize() != 1232 || o.Do() != (i == 1) ||
			up.CheckingDisabled != (i == 0) || up.AuthenticatedData != (i == 1) || !up.RecursionDesired {
			t.Errorf("query %d went out as %v", i, up)
		}
	}
}

func TestDeadForwarderIsAskedLast(t *testing.T) {
	good := server(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) { w.WriteMsg(answer(q, 60)) }))
	for _, mode := range []string{"upstreams", "fallback"} {
		var dials atomic.Int32
		opts := Options{Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr == "192.0.2.1:53" {
				dials.Add(1)
			}
			if addr != good {
				return nil, errors.New("no route")
			}
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}}
		if list := []string{"192.0.2.1", good}; mode == "upstreams" {
			opts.Upstreams = list
		} else {
			opts.Fallback = list
		}
		r := New(opts)
		ask := func(i int) {
			q := new(dns.Msg)
			q.SetQuestion(fmt.Sprintf("n%d.example.", i), dns.TypeA)
			if m := unpack(t, r.Exchange(context.Background(), pack(q), "")); len(m.Answer) != 1 {
				t.Fatalf("%s: %v", mode, m)
			}
		}
		ask(0)
		for end := time.Now().Add(5 * time.Second); !r.isDead("192.0.2.1"); time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%s: the dead one was not noticed", mode)
			}
		}
		before := dials.Load()
		ask(1)
		if n := dials.Load(); n != before {
			t.Errorf("%s: %d more tries of the dead one", mode, n-before)
		}
		// The time is over: it is checked, but the query does not wait for that and it stays last.
		r.deadMu.Lock()
		r.dead["192.0.2.1"] = time.Now().Add(-time.Second)
		r.deadMu.Unlock()
		if got := r.forwarders([]string{"192.0.2.1", good}); got[0] != good {
			t.Errorf("%s: a dead one is first again before it answered", mode)
		}
		for end := time.Now().Add(5 * time.Second); dials.Load() == before; time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%s: not checked again", mode)
			}
		}
	}
}

// A client whose own domain never answers makes a forwarder fail its queries. That must not move the forwarder.
func TestClientCannotMakeAForwarderDead(t *testing.T) {
	probed := make(chan struct{}, 8)
	first := server(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		if strings.HasSuffix(q.Question[0].Name, ".com.") {
			w.WriteMsg(answer(q, 60))
			probed <- struct{}{}
			return
		}
		w.Close() // over TCP; over UDP there is no answer either
	}))
	second := server(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) { w.WriteMsg(answer(q, 60)) }))
	r := New(Options{Upstreams: []string{first, second}})
	r.Exchange(context.Background(), testQuery(t, 1), "client")
	select {
	case <-probed:
	case <-time.After(5 * time.Second):
		t.Fatal("the forwarder was not checked")
	}
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		if _, busy := r.probing.Load(first); !busy {
			break
		}
		if time.Now().After(end) {
			t.Fatal("the check does not end")
		}
	}
	if got := r.forwarders([]string{first, second}); got[0] != first {
		t.Error("the client moved the first forwarder")
	}
}

func TestOneCheckOfAForwarderAtATime(t *testing.T) {
	var dials atomic.Int32
	release := make(chan struct{})
	r := New(Options{Upstreams: []string{"192.0.2.1"}, Dial: func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		<-release
		return nil, errors.New("dead")
	}})
	for i := 0; i < 20; i++ {
		r.check("192.0.2.1")
	}
	time.Sleep(50 * time.Millisecond)
	if n := dials.Load(); n != 1 {
		t.Errorf("%d checks at once", n)
	}
	close(release)
}

// checked waits until no check of key runs.
func checked(t *testing.T, r *Resolver, key string) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
		if _, busy := r.probing.Load(key); !busy {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("the check of %s does not end", key)
		}
	}
}

func TestForwarderComesBackAfterACheck(t *testing.T) {
	good := server(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) { w.WriteMsg(answer(q, 60)) }))
	r := New(Options{Upstreams: []string{good}})
	r.dead[good] = time.Now().Add(-time.Second)
	if !r.isDead(good) {
		t.Fatal("alive before the check")
	}
	checked(t, r, good)
	if r.isDead(good) {
		t.Error("it answered the check and is still dead")
	}
}

// A forwarder that answers the check with SERVFAIL has lost its own network.
func TestForwarderThatOnlyFailsIsDead(t *testing.T) {
	broken := server(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) { w.WriteMsg(response(q, dns.RcodeServerFailure)) }))
	good := server(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) { w.WriteMsg(answer(q, 60)) }))
	r := New(Options{Upstreams: []string{broken, good}})
	if m := unpack(t, r.Exchange(context.Background(), testQuery(t, 1), "")); len(m.Answer) != 1 {
		t.Fatal(m)
	}
	checked(t, r, broken)
	if !r.isDead(broken) {
		t.Error("not noticed")
	}
}

// Where TCP to the forwarder is cut and UDP works, only the first name waits for TCP.
func TestForwarderWithoutTCP(t *testing.T) {
	good := server(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) { w.WriteMsg(answer(q, 60)) }))
	var tcp atomic.Int32
	r := New(Options{Upstreams: []string{good}, Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network == "tcp" {
			tcp.Add(1)
			return nil, errors.New("cut")
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}})
	ask := func(name string) {
		q := new(dns.Msg)
		q.SetQuestion(name, dns.TypeA)
		if m := unpack(t, r.Exchange(context.Background(), pack(q), "")); len(m.Answer) != 1 {
			t.Fatalf("%s: %v", name, m)
		}
	}
	ask("one.example.")
	checked(t, r, tcpOnly+good)
	before := tcp.Load()
	ask("two.example.")
	if n := tcp.Load(); before != 2 || n != before {
		t.Errorf("%d TCP tries for the first name and its check, %d for the second", before, n-before)
	}
	if r.isDead(good) {
		t.Error("the forwarder itself is called dead")
	}
}

// FORMERR and the like are about the forwarder, not about the name: the next one is asked.
func TestForwarderRcodeIsNotAnAnswer(t *testing.T) {
	odd := server(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) { w.WriteMsg(response(q, dns.RcodeFormatError)) }))
	good := server(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) { w.WriteMsg(answer(q, 60)) }))
	for _, opts := range []Options{{Upstreams: []string{odd, good}}, {Fallback: []string{odd, good}, Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
		if strings.HasSuffix(addr, ":53") {
			return nil, errors.New("no roots here")
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}}} {
		if m := unpack(t, New(opts).Exchange(context.Background(), testQuery(t, 1), "")); len(m.Answer) != 1 {
			t.Errorf("%v", m)
		}
	}
}

// A query over the client's number gets its turn when another of them finishes.
func TestClientWaitsForItsTurn(t *testing.T) {
	release := make(chan struct{})
	addr := server(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		if q.Question[0].Name == "last.example." {
			w.WriteMsg(answer(q, 60))
			return
		}
		<-release
		w.WriteMsg(answer(q, 60))
	}))
	r := New(Options{Upstreams: []string{addr}})
	ask := func(name string) *dns.Msg {
		q := new(dns.Msg)
		q.SetQuestion(name, dns.TypeA)
		return unpack(t, r.Exchange(context.Background(), pack(q), "page"))
	}
	var wg sync.WaitGroup
	for i := 0; i < maxClientBusy; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); ask(fmt.Sprintf("n%d.example.", i)) }()
	}
	for deadline := time.Now().Add(5 * time.Second); len(r.slots) < maxClientBusy; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d queries wait", len(r.slots))
		}
	}
	time.AfterFunc(100*time.Millisecond, func() { close(release) })
	if m := ask("last.example."); len(m.Answer) != 1 {
		t.Errorf("refused: %v", m)
	}
	wg.Wait()
	if len(r.busy) != 0 {
		t.Errorf("%d shares left", len(r.busy))
	}
}

// Encrypted forwarders that a network drops without a word leave time for the last one, on the very first query.
func TestSilentForwardersLeaveTimeForTheLast(t *testing.T) {
	good := server(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) { w.WriteMsg(answer(q, 60)) }))
	list := []string{"https://9.9.9.9/dns-query", "https://1.1.1.1/dns-query", good}
	for name, opts := range map[string]Options{"fallback": {Fallback: list}, "upstreams": {Upstreams: list}} {
		opts.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			switch {
			case addr == good:
				return (&net.Dialer{}).DialContext(ctx, network, addr)
			case strings.HasSuffix(addr, ":443"):
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return nil, errors.New("no roots here")
		}
		if m := unpack(t, New(opts).Exchange(context.Background(), testQuery(t, 1), "")); len(m.Answer) != 1 {
			t.Errorf("%s: the last one was not asked: %v", name, m)
		}
	}
}

// A forwarder whose TCP is dropped without a word is still reached over UDP within its part of the time.
func TestSilentTCPLeavesTimeForUDP(t *testing.T) {
	good := server(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) { w.WriteMsg(answer(q, 60)) }))
	r := New(Options{Upstreams: []string{good, "192.0.2.1", "192.0.2.2", "192.0.2.3"}, Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network == "udp" && addr == good {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}})
	start := time.Now()
	if m := unpack(t, r.Exchange(context.Background(), testQuery(t, 1), "")); len(m.Answer) != 1 || time.Since(start) > 1200*time.Millisecond {
		t.Errorf("%v after %v", m, time.Since(start))
	}
}
