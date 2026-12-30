<div align="center">

<img src="docs/brand/mistgate-dns.svg" width="96" height="96" alt="mistgate-dns logo">

<h1>mistgate-dns</h1>

<p>The DNS resolver of <a href="https://github.com/Mistgate/mistgate">Mistgate</a>: a Go library that lets a VPN node answer its people's DNS itself.</p>

<p>
<a href="https://github.com/Mistgate/mistgate-dns/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/Mistgate/mistgate-dns/actions/workflows/ci.yml/badge.svg?branch=main"></a>
<a href="LICENSE"><img alt="Licence: AGPL-3.0" src="https://img.shields.io/badge/licence-AGPL--3.0-b8acf2"></a>
<a href="go.mod"><img alt="Go 1.26 or newer" src="https://img.shields.io/badge/go-1.26%2B-00ADD8"></a>
<a href="#status"><img alt="Status: before v1" src="https://img.shields.io/badge/status-before%20v1-f2c46b"></a>
</p>

<p><a href="#what-it-is"><b>What it is</b></a> · <a href="#the-path-of-a-query"><b>Path of a query</b></a> · <a href="#what-it-does"><b>Features</b></a> · <a href="#quick-start"><b>Quick start</b></a> · <a href="#what-it-does-not-do"><b>What is missing</b></a> · <a href="#tests"><b>Tests</b></a> · <a href="#in-mistgate"><b>In Mistgate</b></a></p>

<p><b>English</b> · <a href="README.ru.md">Русский</a> · <a href="README.zh.md">简体中文</a> · <a href="README.fa.md">فارسی</a> · <a href="README.tr.md">Türkçe</a></p>

</div>

## Status

Young, and before v1: the API may change with any version.

- **In Mistgate releases:** only the trial builds have it, since v0.2.4-dev.3. It is off on every node until the owner of the panel switches it on. Stable releases, up to v0.2.4, do not have it.
- **Checked:** automated tests on every change, and lookups of real names from a GitHub runner. See [Tests](#tests).
- **Not checked:** see [What it does not do](#what-it-does-not-do). There has been no independent security review.

## What it is

- **A Go library.** You hand it a DNS query as bytes and get the answer as bytes.
- **Made for the Mistgate node agent**, where people's queries are to reach it through the VPN tunnel.
- **Not a program.** There is no command to install and no configuration file.
- **Not a server.** It opens no port. Whoever calls it decides where queries come from.

## Why

Otherwise the DNS of people in a VPN usually goes to a public resolver, and whoever runs it sees every name they open. With this library the node looks the names up itself, starting from the root servers.

That moves trust, it does not remove it. This is who still sees what:

| Who | What they see |
|---|---|
| The root servers | The node's address and, for most names, only the last label: `com`, not `www.example.com` |
| The servers of a zone | The node's address and, for most names, one label more than their own zone: those of `com` see `example.com`, those of `example.com` see `www.example.com`. Not the person's address: it is not sent, and EDNS Client Subnet is removed from queries |
| The node's hosting provider and the networks on the way | Queries to root and zone servers in the clear, on port 53. The same for a server you set as plain DNS |
| Servers in `Fallback` and `Upstreams` | The node's address and the full name, for the queries that go to them |
| Other people on the node | Not who asked, but that somebody asked for a name recently: the cache is shared, and an answer from it is faster and has a shorter TTL |
| Whoever runs the node | Everything: the library writes no log, but it runs in their process |

**A query goes to a fallback server**, if you have set any, when:

- recursion fails, or gives no answer in 1.5 seconds;
- the [circuit breaker](#when-something-breaks) has switched recursion off for a minute;
- recursion is switched off with `NoRecursion`;
- recursion ends with "no such name" without an SOA record, over TCP as well: injected blocking answers look like that. Only servers over HTTPS or TLS are asked then.

With `Upstreams` set there is no recursion at all: those servers get every query that is not answered locally.

## The path of a query

```mermaid
flowchart TD
    Q["Query of a client"] --> R{"Too many queries<br/>from this client?"}
    R -- yes --> REF["REFUSED"]
    R -- no --> L{"Local name?<br/>localhost, .lan, .onion, ..."}
    L -- yes --> LA["Answered here"]
    L -- no --> B{"On the block list?"}
    B -- yes --> BA["0.0.0.0, :: or no such record"]
    B -- no --> C{"In the cache?"}
    C -- fresh --> OUT["CNAME targets checked against<br/>the block list, then the answer"]
    C -- "no, or expired" --> W["Recursion: root, then TLD, then zone"]
    W --> D{"Looks forged?"}
    D -- no --> S["Stored in the cache"]
    D -- yes --> T["Asked again over TCP"]
    T -- "answer over TCP" --> S
    T -- "no answer over TCP, from this<br/>or another server" --> F["Fallback servers"]
    W -- "failed, or over 1.5 s" --> F
    F -- answer --> S
    F -- "no answer" --> E["Expired answer if there is one,<br/>else SERVFAIL"]
    S --> OUT
    E --> OUT
```

The block list step is there only when the caller passes a list. The diagram leaves out:

- **The second opinion** on a suspicious "no such name", see [Protection against forged answers](#protection-against-forged-answers).
- **`Upstreams`:** with them set, those servers take the place of everything between "In the cache?" and "Stored in the cache".
- **The circuit breaker and `NoRecursion`:** they skip recursion.
- **The 1.8 seconds** after which an expired answer is given without waiting for a new one.

## What it does

### Recursion

- **From the root:** 13 root server addresses are built in, 26 with `IPv6`. Which servers are responsible for a zone is remembered for an hour at most, even without a cache.
- **Shortened names** (QNAME minimisation, [RFC 9156](https://www.rfc-editor.org/rfc/rfc9156)): each server is asked for one label more than its own zone. A server that answers such a question oddly gets the full name. After 10 shortened queries in one lookup only full names are sent.
- **CNAME and DNAME chains** ([RFC 6672](https://www.rfc-editor.org/rfc/rfc6672)): followed up to 8 CNAMEs. The target is always looked up again from its own zone.
- **Choice of a server:** the one that has been answering fastest. About one query in 20 goes to the second fastest, to notice changes. A server that timed out goes to the end of the queue for 30 seconds, one that refused a zone for 5 minutes.
- **A budget:** one lookup may send 32 queries and take 5 seconds, 0.7 seconds for each exchange. A hostile zone cannot send the node around forever.

### Protection against forged answers

- **Hard to guess** ([RFC 5452](https://www.rfc-editor.org/rfc/rfc5452)): a random ID and a new socket for every query to a root or zone server, and random upper and lower case in the name (0x20), which the answer has to repeat. A server that does not repeat it over TCP either is asked without it for an hour.
- **Asked again over TCP:** a UDP answer in the wrong case, without the authoritative flag, or saying "no such name" or "no such record" without an SOA record. The last kind is common among injected blocking answers. The TCP answer is used instead; if there is none, the UDP answer is thrown away.
- **A second opinion:** if recursion still ends with "no such name" without an SOA record, the servers in `Fallback` that are reached over HTTPS or TLS are asked, and their answer is used. If none of them answers, "no such name" stands.
- **Only what a server is responsible for:** records outside its zone are ignored, addresses of name servers included.
- **No name servers in private networks:** a zone cannot point the node at private, loopback and other special addresses.
- **Fallback servers too:** a "no such name" without SOA from one of them counts only when no other knows better.

**These checks catch blind guesses and crude forgeries only.** Someone on the way who sees the query can forge a UDP answer that passes all of them, or a referral to name servers of their own. Someone who can change TCP connections passes the TCP check too. Recursion could catch that only with DNSSEC, for signed zones, and it is [not validated](#what-it-does-not-do). A fallback server over HTTPS or TLS checks only a suspicious "no such name", never an address.

### Cache

- **Limited by memory:** `CacheBytes` covers the messages and about 350 bytes of overhead for each. The least recently used answers go first. The table of zone servers, up to 2048 zones, comes on top. Nothing is written to disk.
- **Lifetimes:** the TTL of the answer, a day at most. "No such name" is kept as [RFC 2308](https://www.rfc-editor.org/rfc/rfc2308) says, but 15 minutes at most. A failure is kept for 5 seconds.
- **Expired answers** ([RFC 8767](https://www.rfc-editor.org/rfc/rfc8767)): if there is no fresh answer in 1.8 seconds, or none at all, an answer that expired less than a day ago is given with a TTL of 30 seconds.
- **Renewal in advance:** an answer that is asked for in the last tenth of its life is renewed in the background.
- **One lookup for everybody:** clients that ask the same thing at the same time wait for the same lookup.

### Blocking by a list

- **The caller brings the list** with each query to `ExchangeBlocking`. Clients with and without a list share one cache.
- **A listed name** is blocked with everything below it. An exception (`@name`) covers everything below it too and is stronger than any block. Where its CNAMEs lead is not checked.
- **CNAMEs are checked too:** an answer that leads to a listed name is blocked, so a tracker cannot hide behind a CNAME of the site. More than 16 CNAMEs in one answer count as blocked.
- **The answer:** `0.0.0.0` for A, `::` for AAAA, "no such record" for everything else, for 60 seconds.
- **Memory:** 8 bytes a name, up to a million names. Only a part of a hash is kept; in a full list the chance that an innocent name is taken for a listed one is under 1 in 10¹².

The library has no list of its own. The format is one name per line, after a header line. Names are lower case, in punycode, with at least one dot and none at the end. One wrong or empty line, and the whole list is refused:

```text
# mistgate blocklist 1
ads.example.com
@good.ads.example.com
```

### Limits for each client

A client is whatever name the caller passes; in Mistgate it is a person, with AmneziaWG an address in the tunnel. The empty name has no limits of its own: it is for the program's own lookups.

- **Rate:** 50 queries a second on average, 200 at once. Above that the answer is REFUSED.
- **Waiting queries:** 64 at a time may wait for other servers. One more gets an expired answer at once if there is one. If not, it waits up to a second for its turn, then gets SERVFAIL.
- **All clients together:** 512 lookups at a time. Above that SERVFAIL or an expired answer, at once.
- **Message size:** 4096 bytes for a query, 16384 for an answer from a server. Messages built to take a lot of memory when unpacked are refused before that.

### When something breaks

- **Circuit breaker:** when more than half of at least 20 lookups in 30 seconds have failed, the resolver looks up a random name under `com` itself. If that fails too, recursion is skipped for a minute and the fallback servers answer. So one client asking for broken names does not switch it off for everyone. Without fallback servers it changes nothing.
- **Dead servers are asked last,** and not at all for a second opinion. A server you set that failed a query is checked in the background with a question of the library's own, so no client can make it look dead. While it is dead, it is checked again after 30 seconds.
- **Transports to a server you set:** DNS over HTTPS ([RFC 8484](https://www.rfc-editor.org/rfc/rfc8484)), DNS over TLS ([RFC 7858](https://www.rfc-editor.org/rfc/rfc7858)), or plain DNS: TCP first, UDP when TCP does not work.
- **Self check:** `Check` looks up a random name under `com`, past the cache. It says whether anybody answered, how long it took and whether recursion had to give way to a fallback server.

### Local names

Names that mean something only in a home network, or nowhere, are answered at once without asking anyone, mostly with "no such name". The root servers do not hear about `printer.lan`. A name outside this list, such as a bare `printer`, does reach them.

- **Always:** `invalid`, `onion`.
- **Unless `Upstreams` is set** (a company's own servers may know them): `local`, `lan`, `home`, `home.arpa`, `internal`, `localdomain` and the reverse zones of private and reserved addresses ([RFC 6303](https://www.rfc-editor.org/rfc/rfc6303), [RFC 7793](https://www.rfc-editor.org/rfc/rfc7793)).
- **`localhost`** and the names below it ([RFC 6761](https://www.rfc-editor.org/rfc/rfc6761)): `127.0.0.1` and `::1`, the person's own device; "no such record" for other types. A public name whose CNAME leads there gets no address from recursion.
- **`resolver.arpa`** ([RFC 9462](https://www.rfc-editor.org/rfc/rfc9462)): "no such record", because there is no encrypted address to offer.

## Quick start

You need Go 1.26 or newer.

```sh
go get github.com/mistgate/mistgate-dns@latest
```

```go
import "github.com/mistgate/mistgate-dns/resolver"
```

```go
r := resolver.New(resolver.Options{
	CacheBytes: 16 << 20,
	Fallback:   []string{"https://9.9.9.9/dns-query", "https://1.1.1.1/dns-query"},
})

q := new(dns.Msg) // github.com/miekg/dns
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
```

The whole file, with an example of blocking, is [`resolver/example_test.go`](resolver/example_test.go). CI compiles it.

One `Resolver` serves any number of goroutines. It needs no closing.

### Calls

| Call | What it does |
|---|---|
| `New(Options)` | Makes a resolver. Nothing is sent yet |
| `Exchange(ctx, query, client)` | Answers a query that came over UDP: an answer that does not fit (512 bytes, or what the client allows up to 1232) is cut and marked as cut |
| `ExchangeTCP(ctx, query, client)` | The same without cutting |
| `ExchangeBlocking(ctx, query, client, tcp, list)` | Either of the two, with a block list; `nil` blocks nothing |
| `ReadBlocklist(reader)` | Reads a block list |
| `LookupIP(ctx, host)` | The IPv4 and IPv6 addresses of a name, for the program itself |
| `Check(ctx)` | The self check |
| `Stats()` | The counters |

Good to know:

- **No errors from the three `Exchange` calls.** A failed lookup is an answer with SERVFAIL, so check `Rcode`.
- **Names in an answer other than the one you asked for keep the case their zone uses,** for example the target of a CNAME. Compare DNS names without regard to case.
- **Cancelling `ctx` does not stop a lookup that has started:** others may be waiting for it. The call that started it can take up to 5 seconds, whatever its deadline. Calls that only wait return at once.

### Options

| Field | Default | What it is |
|---|---|---|
| `CacheBytes` | `0`: no cache | The memory the cache may take |
| `Fallback` | none: a failed recursion is a failed query | Servers for when recursion does not work, in order. Those over HTTPS or TLS also check a suspicious "no such name" |
| `Upstreams` | none: recursion | Servers that get every query instead of recursion, in order. `Fallback` is not used then |
| `NoRecursion` | `false` | Never ask the root servers. Without `Upstreams` every query goes to `Fallback` |
| `IPv6` | `false` | Also ask root and zone servers over IPv6. AAAA records are answered either way |
| `Roots` | the built-in addresses | Other root servers |
| `Dial` | Go's `net.Dialer` | How connections are opened, for example through a certain interface. For `udp` it has to return a `net.PacketConn` too, as Go's own dialer does |
| `RootCAs` | those of the system | Certificates trusted for DNS over HTTPS and TLS |
| `AuditDNSSEC` | `0`: off | Check with DNSSEC one in this many lookups that recursion answered for a client, but at most 5 a second and 2 at once, in the background, and count the result. A check sends up to 32 queries. Answers are not changed |

A server in `Fallback` and `Upstreams` is an IP address, never a name. `New` does not check them: one that is written wrong never answers.

| Form | Transport |
|---|---|
| `https://9.9.9.9/dns-query` | DNS over HTTPS; the certificate has to be valid for the address |
| `9.9.9.9:853` | DNS over TLS, only on port 853; the certificate has to be valid for the address |
| `9.9.9.9` or `9.9.9.9:53` | Plain DNS, TCP first, then UDP |

### Counters

`Stats` returns totals since `New`. They hold no names and no clients.

<details>
<summary>All counters</summary>

| Field | What it counts |
|---|---|
| `Queries` | All queries, broken ones included |
| `Hits` | Answered from the cache with a fresh answer |
| `StaleServed` | Answered with an expired answer |
| `NXDOMAIN` | Answers "no such name", local names included |
| `SERVFAIL` | Answers "failed" |
| `Refused` | Refused because the client asks too often |
| `Busy` | Not looked up because too many queries of the client were waiting. Also counted in `SERVFAIL` or `StaleServed` |
| `Blocked` | Answers replaced because of a block list |
| `Forged` | Lookups where recursion said "no such name" without an SOA record and a server over HTTPS or TLS knew the name |
| `Recursions` | Lookups that started at the root or a known zone, renewals in the background included |
| `Fallbacks` | Lookups handed to `Fallback`, those with `NoRecursion` included. A second opinion is not counted |
| `UpstreamErrors` | Failures of servers in `Upstreams`. Those in `Fallback` are not counted |
| `BreakerTrips` | How often the circuit breaker switched on |
| `Panics` | Errors in the code that were caught. Should be 0 |
| `DNSSECSecure`, `DNSSECInsecure` | Checks of `AuditDNSSEC` that found the answer signed and right; not signed |
| `DNSSECNoSignature`, `DNSSECBadSignature`, `DNSSECExpired`, `DNSSECNoProof` | Checks that found the answer wrong: signatures missing; a key or a signature that does not fit; signatures not valid at this time; no proof that there is no such name or record |
| `DNSSECUnchecked` | Checks that could not be done, for example because a server did not answer |
| `DNSSECRootKey` | Checks where no key of the root fits: this version of the library is probably too old |
| `DNSSECClock` | Checks not done because the clock of the server is set before December 2026 |

</details>

## What it does not do

**Not in the code:**

- **Answers are not validated with DNSSEC.** A forged or broken answer goes to the client as it is. Recursion for a client does not ask for signatures, so a client that validates by itself gets none from it. With `AuditDNSSEC` set, the resolver repeats at most one in that many lookups in the background, with signatures, and checks what comes back, not the answer the client got. It only counts how many were right, not signed or wrong. This protects nobody. The "validated" flag of a server in `Upstreams` or `Fallback` is passed on only when it was asked over HTTPS or TLS, and is not checked.
- **No listener:** no UDP or TCP server, no DNS over HTTPS or TLS for clients.
- **No encryption to root and zone servers.**
- **No protection against DNS rebinding:** a public name that points at a private address is answered as it is.
- **ANY queries** get a short stub ([RFC 8482](https://www.rfc-editor.org/rfc/rfc8482)), and zone transfers are not supported.
- **No zones of your own** and no fixed answers for chosen names, apart from blocking.
- **The cache is lost** on a restart.

**Not checked in live networks:**

- everyday use by real people on a node;
- a network that forges DNS answers: that is only imitated in the tests;
- recursion over IPv6: the check with real names uses IPv4.

## Tests

```sh
go test ./...
```

The tests need no internet and no special rights. They start small root, TLD and zone servers on loopback addresses (`127.0.0.x`) and make them fail, lie or stay silent. CI runs them on Linux with the race detector and on Windows; macOS has not been tried.

| What | Where |
|---|---|
| Recursion, forged answers, choice of servers, budget, circuit breaker | [`recursion_test.go`](resolver/recursion_test.go) |
| Cache, limits, transports, dead servers | [`resolver_test.go`](resolver/resolver_test.go) |
| Answers built to take memory | [`hostile_test.go`](resolver/hostile_test.go), [`resolver_test.go`](resolver/resolver_test.go) |
| Block lists | [`blocklist_test.go`](resolver/blocklist_test.go) |
| Local names | [`local_test.go`](resolver/local_test.go) |
| Self check, `NoRecursion` | [`check_test.go`](resolver/check_test.go) |

**Real names from the real root servers** are a separate test. It makes sense only in a network that does not intercept DNS:

```sh
RESOLVER_LIVE=1 go test -count=1 -run TestLiveRecursion -v ./resolver
```

CI runs it on every change. [One run](https://github.com/Mistgate/mistgate-dns/actions/runs/51096728746) on a GitHub runner in the eastern US, 22 December 2026, 60 popular names with an A, an AAAA and an HTTPS query for each:

| Queries | Result |
|---|---|
| 180 | asked, all answered without an error |
| 2 | went to a fallback server |
| 2 | needed TCP |
| 14 | took over half a second |

In the same run 11 other queries took from 20 ms to 1.06 s the first time and under 20 µs from the cache. On another server the numbers will differ.

## In Mistgate

**Only in trial builds so far.** This is how the code on Mistgate's `main` branch uses it. The owner of a panel switches it on for each node.

- **Where it answers:** `192.0.2.53` inside the VPN tunnel, and `192.0.2.54` for those who also want ads blocked. Until the node has received its list, the second one blocks nothing. These addresses are reserved for documentation and lead nowhere on the internet.
- **Who gets it, while it is on:** as the DNS of their apps, people whose DNS preset hands out that address, who type it in by hand, or who use the experimental DNS tunnel. For everybody on the node it also looks up the names that apps pass to the node instead of an address.
- **Fallback servers:** Quad9 and Cloudflare over HTTPS, then the same two in the clear, then the DNS of the server itself. That last one is asked in the clear too and may forge answers.
- **DNS servers set for the node in the panel** replace recursion and the fallback servers (`Upstreams`): they get every query the node does not answer itself. They are asked in the clear, unless the address has port 853 (DNS over TLS).
- **Switched off later:** if the resolver's address may already be in people's subscriptions, the node goes on answering, but blocks nothing and only forwards. Names then go to the servers set in the panel or, if there are none, to Quad9 and Cloudflare: over HTTPS, and in the clear if that does not work. The server's own DNS comes last, always in the clear.
- **Cache:** 1/32 of the server's memory, from 8 to 64 MiB.
- **Block list:** the panel builds one from HaGeZi Multi NORMAL, the AdGuard DNS filter and the owner's rules, and hands it to the nodes.

| Project | What it is |
|---|---|
| [Mistgate/mistgate](https://github.com/Mistgate/mistgate) | The panel and the node agent |
| [Mistgate/mistgate-client](https://github.com/Mistgate/mistgate-client) | The Windows client |
| [Mistgate/mist](https://github.com/Mistgate/mist) | Experimental: open connections survive a change of the network path |
| [mistgate.app](https://mistgate.app) | Site and documentation |

## Licence

[GNU Affero General Public License v3.0](LICENSE). DNS messages are packed and unpacked by [miekg/dns](https://github.com/miekg/dns).
