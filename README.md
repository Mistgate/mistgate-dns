# mistgate-dns

The DNS resolver of the [Mistgate](https://github.com/Mistgate/mistgate) node agent: the node answers its users' DNS itself.

- **Recursion from the root:** QNAME minimisation, 0x20 case randomisation, a fresh ID and socket for every query, glue accepted only inside the bailiwick, CNAME and DNAME chains, a per-query budget.
- **Forged answers do not get through:** a negative answer without SOA (the signature of the forged NXDOMAINs injected in some networks) is asked again over TCP. Fallback forwarders go over TCP, DoT or DoH.
- **Fast:** a sharded byte-bounded cache, negative caching (RFC 2308), serve-stale (RFC 8767), prefetch, singleflight.
- **Blocking, if the caller wants it:** `ExchangeBlocking` takes a list of names with each query and also looks at the targets of CNAMEs. 8 bytes of memory a name.
- **Robust:** fallback forwarding after 1.5 s, a circuit breaker, per-client rate limits, a self check (`Check`). `NoRecursion` leaves only the forwarding.

```go
import "github.com/mistgate/mistgate-dns/resolver"
```

Tests run against a loopback lab of fake root, TLD and zone servers: `go test ./...`. `RESOLVER_LIVE=1 go test -run TestLiveRecursion ./resolver` resolves real names from the real roots.

Status: used inside the Mistgate node agent; the API may change before v1.

License: AGPL-3.0.