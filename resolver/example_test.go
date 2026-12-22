package resolver_test

import (
	"context"
	"fmt"
	"log"
	"strings"

	"github.com/miekg/dns"
	"github.com/mistgate/mistgate-dns/resolver"
)

// Without an Output comment it is compiled but not run: it needs the internet.
func ExampleNew() {
	r := resolver.New(resolver.Options{
		CacheBytes: 16 << 20,
		Fallback:   []string{"https://9.9.9.9/dns-query", "https://1.1.1.1/dns-query"},
	})

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	query, err := q.Pack()
	if err != nil {
		log.Fatal(err)
	}

	// The last argument names the client whose limits the query counts towards.
	var answer dns.Msg
	if err := answer.Unpack(r.ExchangeTCP(context.Background(), query, "alice")); err != nil {
		log.Fatal(err)
	}
	for _, rr := range answer.Answer {
		fmt.Println(rr)
	}
}

func ExampleResolver_ExchangeBlocking() {
	list, err := resolver.ReadBlocklist(strings.NewReader(`# mistgate blocklist 1
ads.example.com
@good.ads.example.com
`))
	if err != nil {
		log.Fatal(err)
	}
	r := resolver.New(resolver.Options{CacheBytes: 16 << 20})

	q := new(dns.Msg)
	q.SetQuestion("banner.ads.example.com.", dns.TypeA)
	query, err := q.Pack()
	if err != nil {
		log.Fatal(err)
	}
	var answer dns.Msg
	if err := answer.Unpack(r.ExchangeBlocking(context.Background(), query, "alice", false, list)); err != nil {
		log.Fatal(err)
	}
	fmt.Println(answer.Answer[0].(*dns.A).A)
	// Output: 0.0.0.0
}
