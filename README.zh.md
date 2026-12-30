<div align="center">

<img src="docs/brand/mistgate-dns.svg" width="96" height="96" alt="mistgate-dns 徽标">

<h1>mistgate-dns</h1>

<p><a href="https://github.com/Mistgate/mistgate">Mistgate</a> 的 DNS 解析器：一个 Go 库，让 VPN 节点自己应答其用户的 DNS 查询。</p>

<p>
<a href="https://github.com/Mistgate/mistgate-dns/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/Mistgate/mistgate-dns/actions/workflows/ci.yml/badge.svg?branch=main"></a>
<a href="LICENSE"><img alt="许可证：AGPL-3.0" src="https://img.shields.io/badge/licence-AGPL--3.0-b8acf2"></a>
<a href="go.mod"><img alt="Go 1.26 或更新版本" src="https://img.shields.io/badge/go-1.26%2B-00ADD8"></a>
<a href="#状态"><img alt="状态：v1 之前" src="https://img.shields.io/badge/status-before%20v1-f2c46b"></a>
</p>

<p><a href="#这是什么"><b>这是什么</b></a> · <a href="#查询的路径"><b>查询的路径</b></a> · <a href="#功能"><b>功能</b></a> · <a href="#快速开始"><b>快速开始</b></a> · <a href="#它不做什么"><b>缺少什么</b></a> · <a href="#测试"><b>测试</b></a> · <a href="#在-mistgate-中"><b>在 Mistgate 中</b></a></p>

<p><a href="README.md">English</a> · <a href="README.ru.md">Русский</a> · <b>简体中文</b> · <a href="README.fa.md">فارسی</a> · <a href="README.tr.md">Türkçe</a></p>

</div>

## 状态

项目还很新，尚未到 v1：API 可能在任何版本中改变。

- **在 Mistgate 发布版本中**：只有试用版本包含它，从 v0.2.4-dev.3 开始。在面板所有者开启之前，它在每个节点上都是关闭的。稳定版本（包括 v0.2.4）没有它。
- **已检查**：每次更改都运行自动化测试，并从 GitHub runner 查询真实域名。见[测试](#测试)。
- **未检查**：见[它不做什么](#它不做什么)。没有做过独立的安全审查。

## 这是什么

- **一个 Go 库**。你把一个 DNS 查询以字节形式交给它，拿回字节形式的应答。
- **为 Mistgate 节点 Agent 而做**，按设计，用户的查询将经 VPN 隧道到达它。
- **不是程序**。没有可安装的命令，也没有配置文件。
- **不是服务器**。它不打开任何端口。查询从哪里来，由调用它的代码决定。

## 为什么需要它

如果没有这个库，VPN 用户的 DNS 通常会发给某个公共解析器，运营它的人能看到他们打开的每一个域名。有了它，节点从根服务器开始自己查询域名。

这只是转移了信任，并没有消除信任。下面是谁仍然能看到什么：

| 谁 | 能看到什么 |
|---|---|
| 根服务器 | 节点的地址，以及对大多数域名而言只有最后一个标签：看到的是 `com`，而不是 `www.example.com` |
| 区域的服务器 | 节点的地址，以及对大多数域名而言比自己的区域多一个标签：`com` 的服务器看到 `example.com`，`example.com` 的服务器看到 `www.example.com`。看不到用户的地址：它不会被发送，查询中的 EDNS Client Subnet 会被移除 |
| 节点的主机商和沿途网络 | 发往根服务器和区域服务器的明文查询（53 端口）。你设置为普通 DNS 的服务器也一样 |
| `Fallback` 和 `Upstreams` 中的服务器 | 节点的地址，以及发给它们的那些查询中的完整域名 |
| 节点上的其他用户 | 看不到是谁问的，但能看出最近有人问过某个域名：缓存是共享的，来自缓存的应答更快，TTL 更短 |
| 节点的运营者 | 一切：这个库不写日志，但它运行在运营者的进程中 |

**在以下情况下，查询会发给备用服务器**（前提是你设置了备用服务器）：

- 递归失败，或 1.5 秒内没有应答；
- [熔断器](#出故障时)已把递归关闭一分钟；
- 递归已用 `NoRecursion` 关闭；
- 递归通过 TCP 也返回不带 SOA 记录的“无此域名”：注入的拦截应答就是这样。此时只询问经 HTTPS 或 TLS 的服务器。

设置了 `Upstreams` 时完全没有递归：所有不能在本地应答的查询都发给这些服务器。

## 查询的路径

```mermaid
flowchart TD
    Q["客户端的查询"] --> R{"这个客户端的<br/>查询太多？"}
    R -- 是 --> REF["REFUSED"]
    R -- 否 --> L{"本地域名？<br/>localhost, .lan, .onion, ..."}
    L -- 是 --> LA["在本地直接应答"]
    L -- 否 --> B{"在拦截列表中？"}
    B -- 是 --> BA["0.0.0.0、:: 或「无此记录」"]
    B -- 否 --> C{"在缓存中？"}
    C -- 新鲜 --> OUT["对照拦截列表检查 CNAME 目标，<br/>然后返回应答"]
    C -- "没有，或已过期" --> W["递归：根，然后 TLD，然后区域"]
    W --> D{"像是伪造的？"}
    D -- 否 --> S["存入缓存"]
    D -- 是 --> T["通过 TCP 再问一次"]
    T -- "收到 TCP 应答" --> S
    T -- "该服务器和其他服务器<br/>都没有 TCP 应答" --> F["备用服务器"]
    W -- "失败，或超过 1.5 秒" --> F
    F -- 有应答 --> S
    F -- "无应答" --> E["有过期应答就返回它，<br/>否则 SERVFAIL"]
    S --> OUT
    E --> OUT
```

只有调用方传入列表时，才有拦截列表这一步。图中省略了：

- **对可疑的“无此域名”征求第二意见**，见[防范伪造应答](#防范伪造应答)。
- **`Upstreams`**：设置后，这些服务器取代“在缓存中？”和“存入缓存”之间的全部步骤。
- **熔断器和 `NoRecursion`**：它们会跳过递归。
- **1.8 秒**：过了这个时间就直接返回过期应答，不再等新的应答。

## 功能

### 递归

- **从根开始**：内置 13 个根服务器地址，开启 `IPv6` 时为 26 个。哪些服务器负责某个区域，最多记一小时，即使没有缓存也是如此。
- **缩短的域名**（QNAME minimisation，[RFC 9156](https://www.rfc-editor.org/rfc/rfc9156)）：向每台服务器询问的域名只比它自己的区域多一个标签。对这种问题回答异常的服务器会收到完整域名。一次解析中发出 10 个缩短查询后，此后只发送完整域名。
- **CNAME 和 DNAME 链**（[RFC 6672](https://www.rfc-editor.org/rfc/rfc6672)）：最多跟随 8 个 CNAME。目标总是从它自己的区域重新查询。
- **服务器的选择**：选用最近应答最快的那台。大约每 20 个查询有 1 个发给第二快的，以便发现变化。超时的服务器会排到队尾 30 秒，拒绝某个区域的服务器则排到队尾 5 分钟。
- **预算**：一次解析最多发送 32 个查询、耗时 5 秒，每次交换最多 0.7 秒。恶意区域无法让节点无休止地兜圈子。

### 防范伪造应答

- **难以猜中**（[RFC 5452](https://www.rfc-editor.org/rfc/rfc5452)）：发给根服务器或区域服务器的每个查询都使用随机 ID 和新的套接字，域名中的字母大小写也是随机的（0x20），应答必须原样重复。如果服务器通过 TCP 也不能原样重复，则接下来一小时内向它查询时不再使用随机大小写。
- **通过 TCP 再问一次**：针对大小写不对、没有权威标志，或声称“无此域名”“无此记录”却不带 SOA 记录的 UDP 应答。最后一种情况常见于注入的拦截应答。改用 TCP 应答；如果没有 TCP 应答，就丢弃 UDP 应答。
- **第二意见**：如果递归仍返回不带 SOA 记录的“无此域名”，就询问 `Fallback` 中经 HTTPS 或 TLS 访问的服务器，并使用其应答。如果没有服务器应答，则保留“无此域名”。
- **只接受服务器负责的内容**：忽略其区域之外的记录，名称服务器的地址也包括在内。
- **不接受私有网络中的名称服务器**：区域不能把节点指向私有地址、环回地址和其他特殊地址。
- **备用服务器也一样**：其中某台返回的不带 SOA 的“无此域名”，只有在其他服务器没有更好的信息时才算数。

**这些检查只能挡住盲猜和粗糙的伪造**。路径上能看到查询的人，可以伪造出通过全部检查的 UDP 应答，或者伪造指向他自己名称服务器的转介（referral）。能篡改 TCP 连接的人也能通过 TCP 检查。递归只有借助 DNSSEC 才可能发现这种情况，而且仅限已签名的区域，而本库[并不验证 DNSSEC](#它不做什么)。经 HTTPS 或 TLS 的备用服务器只核对可疑的“无此域名”，绝不核对地址。

### 缓存

- **按内存限制**：`CacheBytes` 涵盖消息本身以及每条约 350 字节的开销。最久未使用的应答最先淘汰。区域服务器表（最多 2048 个区域）另算。不向磁盘写任何内容。
- **保存时间**：按应答的 TTL，最长一天。“无此域名”按 [RFC 2308](https://www.rfc-editor.org/rfc/rfc2308) 的规定保存，但最长 15 分钟。失败结果保存 5 秒。
- **过期应答**（[RFC 8767](https://www.rfc-editor.org/rfc/rfc8767)）：如果 1.8 秒内没有新鲜应答，或者根本没有应答，就返回过期不到一天的应答，TTL 为 30 秒。
- **提前续期**：在生存期最后十分之一内被请求的应答，会在后台续期。
- **所有人共用一次解析**：同一时间问同一个问题的客户端，等待同一次解析。

### 按列表拦截

- **列表由调用方提供**，随每个查询传给 `ExchangeBlocking`。带列表和不带列表的客户端共用一个缓存。
- **列表中的域名**连同其下的所有域名一起被拦截。例外项（`@name`）同样覆盖其下的所有域名，且优先于任何拦截。例外项的 CNAME 指向何处不做检查。
- **CNAME 也要检查**：指向列表中域名的应答会被拦截，因此跟踪器无法藏在站点的 CNAME 后面。一个应答中超过 16 个 CNAME 即视为被拦截。
- **返回的应答**：A 返回 `0.0.0.0`，AAAA 返回 `::`，其他类型返回“无此记录”，有效期 60 秒。
- **内存**：每个域名 8 字节，最多一百万个域名。只保存哈希的一部分；在装满的列表中，无关域名被误认为列表中域名的概率低于 1/10¹²。

本库自身不带任何列表。格式：第一行是文件头，之后每行一个域名。域名为小写、punycode 形式，至少包含一个点，末尾不带点。只要有一行错误或为空，整个列表就会被拒绝：

```text
# mistgate blocklist 1
ads.example.com
@good.ads.example.com
```

### 每个客户端的限制

客户端就是调用方传入的任意名称；在 Mistgate 中它代表一个用户，使用 AmneziaWG 时则是隧道中的一个地址。空名称没有单独的限制：它用于程序自身的查询。

- **速率**：平均每秒 50 个查询，瞬时最多 200 个。超过则应答 REFUSED。
- **等待中的查询**：同一时间最多 64 个查询可以等待其他服务器。再多一个时，如果有过期应答就立即返回；否则最多等一秒轮到自己，之后返回 SERVFAIL。
- **所有客户端合计**：同时最多 512 次解析。超过时立即返回 SERVFAIL 或过期应答。
- **消息大小**：查询 4096 字节，服务器应答 16384 字节。专门构造成解包时占用大量内存的消息，在解包前就会被拒绝。

### 出故障时

- **熔断器**：如果 30 秒内解析不少于 20 次，且其中超过一半失败，解析器会自己查询 `com` 下的一个随机域名。如果这次也失败，就跳过递归一分钟，由备用服务器应答。因此，单个客户端查询无法解析的域名，不会让所有人的递归被关闭。没有备用服务器时，熔断器不改变任何行为。
- **失效的服务器最后才问**，征求第二意见时则完全不问。你设置的服务器如果某次查询失败，会在后台用本库自己的问题检查它，因此任何客户端都无法让它看起来已失效。在它失效期间，30 秒后再次检查。
- **与你设置的服务器之间的传输方式**：DNS over HTTPS（[RFC 8484](https://www.rfc-editor.org/rfc/rfc8484)）、DNS over TLS（[RFC 7858](https://www.rfc-editor.org/rfc/rfc7858)），或普通 DNS：先用 TCP，TCP 不通时用 UDP。
- **自检**：`Check` 绕过缓存查询 `com` 下的一个随机域名。它报告是否有服务器应答、耗时多久，以及递归是否不得不让位于备用服务器。

### 本地域名

只在家庭网络中有意义、或在任何地方都没有意义的域名，会立即在本地应答，多数为“无此域名”。根服务器不会收到关于 `printer.lan` 的查询。不在此列表中的名称，例如单独的 `printer`，仍会到达根服务器。

- **始终**：`invalid`、`onion`。
- **除非设置了 `Upstreams`**（公司自己的服务器可能认识这些名称）：`local`、`lan`、`home`、`home.arpa`、`internal`、`localdomain`，以及私有地址和保留地址的反向区域（[RFC 6303](https://www.rfc-editor.org/rfc/rfc6303)、[RFC 7793](https://www.rfc-editor.org/rfc/rfc7793)）。
- **`localhost`** 及其下的名称（[RFC 6761](https://www.rfc-editor.org/rfc/rfc6761)）：`127.0.0.1` 和 `::1`，即用户自己的设备；其他类型返回“无此记录”。如果公共域名的 CNAME 指向它，递归不会给出地址。
- **`resolver.arpa`**（[RFC 9462](https://www.rfc-editor.org/rfc/rfc9462)）：“无此记录”，因为没有可提供的加密地址。

## 快速开始

需要 Go 1.26 或更新版本。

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

// 最后一个参数是客户端名称，本次查询计入它的限额。
var answer dns.Msg
if err := answer.Unpack(r.ExchangeTCP(context.Background(), query, "alice")); err != nil {
	log.Fatal(err)
}
for _, rr := range answer.Answer {
	fmt.Println(rr)
}
```

完整文件（含一个拦截示例）见 [`resolver/example_test.go`](resolver/example_test.go)。CI 会编译它。

一个 `Resolver` 可供任意数量的 goroutine 使用。它不需要关闭。

### 调用

| 调用 | 作用 |
|---|---|
| `New(Options)` | 创建解析器。此时不发送任何内容 |
| `Exchange(ctx, query, client)` | 应答经 UDP 收到的查询：放不下的应答（512 字节，或客户端允许的大小，最多 1232）会被截断并标记为已截断 |
| `ExchangeTCP(ctx, query, client)` | 同上，但不截断 |
| `ExchangeBlocking(ctx, query, client, tcp, list)` | 上述两者之一，并带拦截列表；`nil` 表示什么都不拦截 |
| `ReadBlocklist(reader)` | 读取拦截列表 |
| `LookupIP(ctx, host)` | 某个域名的 IPv4 和 IPv6 地址，供程序自身使用 |
| `Check(ctx)` | 自检 |
| `Stats()` | 计数器 |

值得了解：

- **三个 `Exchange` 调用都不返回错误**。解析失败就是一个 SERVFAIL 应答，所以请检查 `Rcode`。
- **应答中除你查询的那个域名以外，其他域名保留其区域使用的大小写**，例如 CNAME 的目标。比较 DNS 域名时请忽略大小写。
- **取消 `ctx` 不会停止已经开始的解析**：其他调用可能在等它。发起解析的那个调用最长可能耗时 5 秒，无论其截止时间如何。只是在等待的调用会立即返回。

### 选项

| 字段 | 默认值 | 说明 |
|---|---|---|
| `CacheBytes` | `0`：无缓存 | 缓存可占用的内存 |
| `Fallback` | 无：递归失败即查询失败 | 递归不可用时使用的服务器，按顺序。经 HTTPS 或 TLS 的服务器也会核对可疑的“无此域名”应答 |
| `Upstreams` | 无：使用递归 | 代替递归、接收所有查询的服务器，按顺序。此时不使用 `Fallback` |
| `NoRecursion` | `false` | 从不询问根服务器。没有 `Upstreams` 时，所有查询都发给 `Fallback` |
| `IPv6` | `false` | 同时通过 IPv6 询问根服务器和区域服务器。无论哪种设置，AAAA 记录都会应答 |
| `Roots` | 内置地址 | 其他根服务器 |
| `Dial` | Go 的 `net.Dialer` | 连接的打开方式，例如经由某个网络接口。对于 `udp`，它返回的值还必须实现 `net.PacketConn`，Go 自带的 dialer 就是如此 |
| `RootCAs` | 系统的证书 | DNS over HTTPS 和 TLS 所信任的证书 |
| `AuditDNSSEC` | `0`：关闭 | 由递归为客户端得到应答的解析，每这么多次在后台用 DNSSEC 检查其中一次，但每秒最多 5 次、同时最多 2 次，并对结果计数。一次检查最多发出 32 个查询。应答不会改变 |

`Fallback` 和 `Upstreams` 中的服务器是 IP 地址，绝不能是域名。`New` 不检查它们：写错的服务器永远不会应答。

| 写法 | 传输方式 |
|---|---|
| `https://9.9.9.9/dns-query` | DNS over HTTPS；证书必须对该地址有效 |
| `9.9.9.9:853` | DNS over TLS，仅限 853 端口；证书必须对该地址有效 |
| `9.9.9.9` 或 `9.9.9.9:53` | 普通 DNS，先 TCP，后 UDP |

### 计数器

`Stats` 返回自 `New` 以来的累计值。其中不含任何域名和客户端信息。

<details>
<summary>全部计数器</summary>

| 字段 | 统计内容 |
|---|---|
| `Queries` | 所有查询，包括损坏的 |
| `Hits` | 用缓存中的新鲜应答作答的次数 |
| `StaleServed` | 用过期应答作答的次数 |
| `NXDOMAIN` | “无此域名”应答数，包括本地域名 |
| `SERVFAIL` | “失败”应答数 |
| `Refused` | 因客户端查询过于频繁而拒绝的次数 |
| `Busy` | 因该客户端等待中的查询过多而没有解析的次数。同时计入 `SERVFAIL` 或 `StaleServed` |
| `Blocked` | 因拦截列表而被替换的应答数 |
| `Forged` | 递归返回不带 SOA 记录的“无此域名”，而经 HTTPS 或 TLS 的服务器知道该域名的解析次数 |
| `Recursions` | 从根或某个已知区域开始的解析次数，包括后台续期 |
| `Fallbacks` | 交给 `Fallback` 的解析次数，包括因 `NoRecursion` 而交给它的。第二意见不计入 |
| `UpstreamErrors` | `Upstreams` 中服务器的失败次数。`Fallback` 中服务器的失败不计入 |
| `BreakerTrips` | 熔断器触发的次数 |
| `Panics` | 代码中被捕获的错误。应为 0 |
| `DNSSECSecure`、`DNSSECInsecure` | `AuditDNSSEC` 检查中，应答已签名且正确的次数；应答未签名的次数 |
| `DNSSECNoSignature`、`DNSSECBadSignature`、`DNSSECExpired`、`DNSSECNoProof` | 发现应答错误的检查：缺少签名；密钥或签名不匹配；签名不在有效期内；没有证据表明该域名或记录不存在 |
| `DNSSECUnchecked` | 未能完成的检查，例如因为服务器没有应答 |
| `DNSSECRootKey` | 根的密钥一个都不匹配的检查：很可能是本库的版本太旧 |
| `DNSSECClock` | 因服务器时钟早于 2026 年 12 月而没有做的检查 |

</details>

## 它不做什么

**代码中没有的**：

- **应答不经 DNSSEC 验证**。伪造或损坏的应答会原样交给客户端。为客户端做递归时不请求签名，因此自行验证的客户端从它那里拿不到签名。设置 `AuditDNSSEC` 后，每这么多次解析，解析器会在后台带签名重做其中最多一次，检查的是新得到的应答，而不是客户端收到的那个。它只统计正确、未签名和错误的次数，不为任何人提供保护。`Upstreams` 或 `Fallback` 中服务器的“已验证”标志只有在通过 HTTPS 或 TLS 查询时才会传递，且不经核查。
- **没有监听器**：没有 UDP 或 TCP 服务器，也不向客户端提供 DNS over HTTPS 或 TLS。
- **到根服务器和区域服务器的查询不加密**。
- **没有针对 DNS rebinding 的防护**：指向私有地址的公共域名会原样应答。
- **ANY 查询**得到一个简短的占位应答（[RFC 8482](https://www.rfc-editor.org/rfc/rfc8482)），不支持区域传送。
- **没有自定义区域**，除拦截外，也不能为指定域名设置固定应答。
- **重启后缓存丢失**。

**未在真实网络中检查过**：

- 节点上真实用户的日常使用；
- 伪造 DNS 应答的网络：这只在测试中模拟过；
- 通过 IPv6 递归：真实域名检查使用的是 IPv4。

## 测试

```sh
go test ./...
```

测试不需要互联网，也不需要特殊权限。它们在环回地址（`127.0.0.x`）上启动小型的根、TLD 和区域服务器，让这些服务器出错、撒谎或不应答。CI 在 Linux（带竞态检测器）和 Windows 上运行测试；macOS 尚未试过。

| 内容 | 位置 |
|---|---|
| 递归、伪造应答、服务器选择、预算、熔断器 | [`recursion_test.go`](resolver/recursion_test.go) |
| 缓存、限制、传输方式、失效服务器 | [`resolver_test.go`](resolver/resolver_test.go) |
| 专为占用内存而构造的应答 | [`hostile_test.go`](resolver/hostile_test.go)、[`resolver_test.go`](resolver/resolver_test.go) |
| 拦截列表 | [`blocklist_test.go`](resolver/blocklist_test.go) |
| 本地域名 | [`local_test.go`](resolver/local_test.go) |
| 自检、`NoRecursion` | [`check_test.go`](resolver/check_test.go) |

**用真实根服务器查询真实域名**是单独的测试。只有在不劫持 DNS 的网络中运行才有意义：

```sh
RESOLVER_LIVE=1 go test -count=1 -run TestLiveRecursion -v ./resolver
```

CI 在每次更改时运行它。以下是在美国东部的一台 GitHub runner 上的[一次运行](https://github.com/Mistgate/mistgate-dns/actions/runs/51096728746)（2026 年 12 月 22 日，60 个热门域名，每个域名发出 A、AAAA 和 HTTPS 查询）：

| 查询数 | 结果 |
|---|---|
| 180 | 已发出，全部得到无错误的应答 |
| 2 | 发给了备用服务器 |
| 2 | 需要 TCP |
| 14 | 耗时超过半秒 |

同一次运行中，另外 11 个查询第一次耗时 20 毫秒到 1.06 秒，从缓存返回时不到 20 微秒。在别的服务器上数字会不同。

## 在 Mistgate 中

**目前只在试用版本中**。下面是 Mistgate 的 `main` 分支上的代码使用它的方式。面板所有者按节点逐个开启它。

- **在哪里应答**：VPN 隧道内的 `192.0.2.53`；想同时屏蔽广告的人用 `192.0.2.54`。节点收到列表之前，第二个地址什么都不拦截。这些地址是保留给文档使用的，在互联网上不通向任何地方。
- **开启时谁会用到它**：作为应用的 DNS，是 DNS 预设下发该地址的用户、手动填写该地址的用户，以及使用实验性 DNS 隧道的用户。如果应用传给节点的是域名而不是地址，它还会为节点上的所有用户解析这些域名。
- **备用服务器**：经 HTTPS 的 Quad9 和 Cloudflare，然后是以明文询问的同样两个，最后是服务器自身的 DNS。最后这个也以明文询问，可能伪造应答。
- **面板中为节点设置的 DNS 服务器**会取代递归和备用服务器（`Upstreams`）：节点自己不应答的查询全部发给它们。查询以明文发送，除非地址带 853 端口（DNS over TLS）。
- **之后又关闭时**：如果解析器的地址可能已经在用户的订阅中，节点会继续应答，但不拦截任何内容，只做转发。域名随后发给面板中设置的服务器；如果没有设置，则发给 Quad9 和 Cloudflare：经 HTTPS，不通则以明文发送。服务器自身的 DNS 排在最后，始终是明文。
- **缓存**：服务器内存的 1/32，最少 8 MiB，最多 64 MiB。
- **拦截列表**：面板用 HaGeZi Multi NORMAL、AdGuard DNS filter 和所有者的规则生成列表，并下发给节点。

| 项目 | 说明 |
|---|---|
| [Mistgate/mistgate](https://github.com/Mistgate/mistgate) | 面板和节点 Agent |
| [Mistgate/mistgate-client](https://github.com/Mistgate/mistgate-client) | Windows 客户端 |
| [Mistgate/mist](https://github.com/Mistgate/mist) | 实验性：网络路径改变时，已打开的连接不中断 |
| [mistgate.app](https://mistgate.app) | 网站和文档 |

## 许可证

[GNU Affero General Public License v3.0](LICENSE)。DNS 消息的打包和解包由 [miekg/dns](https://github.com/miekg/dns) 完成。
