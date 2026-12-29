package resolver

import (
	"context"
	"crypto/tls"
	"net"
	"os"
	"strings"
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
