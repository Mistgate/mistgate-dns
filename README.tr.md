<div align="center">

<img src="docs/brand/mistgate-dns.svg" width="96" height="96" alt="mistgate-dns logosu">

<h1>mistgate-dns</h1>

<p><a href="https://github.com/Mistgate/mistgate">Mistgate</a>'in DNS çözümleyicisi: bir VPN düğümünün, kullanıcılarının DNS sorgularını kendisinin yanıtlamasını sağlayan bir Go kütüphanesi.</p>

<p>
<a href="https://github.com/Mistgate/mistgate-dns/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/Mistgate/mistgate-dns/actions/workflows/ci.yml/badge.svg?branch=main"></a>
<a href="LICENSE"><img alt="Lisans: AGPL-3.0" src="https://img.shields.io/badge/licence-AGPL--3.0-b8acf2"></a>
<a href="go.mod"><img alt="Go 1.26 veya üstü" src="https://img.shields.io/badge/go-1.26%2B-00ADD8"></a>
<a href="#durum"><img alt="Durum: v1 öncesi" src="https://img.shields.io/badge/status-before%20v1-f2c46b"></a>
</p>

<p><a href="#bu-nedir"><b>Bu nedir</b></a> · <a href="#bir-sorgunun-yolu"><b>Sorgunun yolu</b></a> · <a href="#neler-yapar"><b>Özellikler</b></a> · <a href="#hızlı-başlangıç"><b>Hızlı başlangıç</b></a> · <a href="#neler-yapmaz"><b>Eksikler</b></a> · <a href="#testler"><b>Testler</b></a> · <a href="#mistgate-içinde"><b>Mistgate içinde</b></a></p>

<p><a href="README.md">English</a> · <a href="README.ru.md">Русский</a> · <a href="README.zh.md">简体中文</a> · <a href="README.fa.md">فارسی</a> · <b>Türkçe</b></p>

</div>

## Durum

Proje genç ve henüz v1 öncesinde: API her sürümde değişebilir.

- **Mistgate sürümlerinde:** yalnızca deneme sürümlerinde var, v0.2.4-dev.3'ten itibaren. Panelin sahibi açana kadar her düğümde kapalıdır. v0.2.4 dahil kararlı sürümlerde yoktur.
- **Kontrol edilenler:** her değişiklikte çalışan otomatik testler ve bir GitHub runner'ından gerçek adların sorgulanması. Bkz. [Testler](#testler).
- **Kontrol edilmeyenler:** bkz. [Neler yapmaz](#neler-yapmaz). Bağımsız bir güvenlik incelemesi yapılmadı.

## Bu nedir

- **Bir Go kütüphanesi.** DNS sorgusunu bayt olarak verirsiniz, yanıtı bayt olarak alırsınız.
- **Mistgate düğüm ajanı için yapıldı**; insanların sorgularının ona VPN tünelinden ulaşması amaçlanıyor.
- **Bir program değil.** Kurulacak bir komut ya da yapılandırma dosyası yok.
- **Bir sunucu değil.** Hiçbir port açmaz. Sorguların nereden geleceğine onu çağıran karar verir.

## Neden

Aksi hâlde VPN'deki insanların DNS'i genellikle herkese açık bir çözümleyiciye gider ve onu işleten, açtıkları her adı görür. Bu kütüphaneyle düğüm, adları kök sunuculardan başlayarak kendisi arar.

Bu, güveni ortadan kaldırmaz, yalnızca başka yere taşır. Kimin hâlâ neyi gördüğü şöyle:

| Kim | Ne görür |
|---|---|
| Kök sunucular | Düğümün adresini ve çoğu ad için yalnızca son etiketi: `www.example.com` değil, `com` |
| Bir bölgenin sunucuları | Düğümün adresini ve çoğu ad için kendi bölgelerinden bir etiket fazlasını: `com` sunucuları `example.com` adını, `example.com` sunucuları `www.example.com` adını görür. Kişinin adresini görmezler: o gönderilmez ve EDNS Client Subnet sorgulardan çıkarılır |
| Düğümün barındırma sağlayıcısı ve yol üstündeki ağlar | Kök ve bölge sunucularına 53 numaralı porttan şifresiz giden sorguları. Düz DNS olarak ayarladığınız sunucu için de aynısı geçerli |
| `Fallback` ve `Upstreams` içindeki sunucular | Kendilerine giden sorgularda düğümün adresini ve tam adı |
| Düğümdeki diğer kişiler | Kimin sorduğunu değil, birinin bir adı yakın zamanda sorduğunu: önbellek ortaktır ve oradan gelen yanıt daha hızlıdır, TTL'si de daha kısadır |
| Düğümü işleten | Her şeyi: kütüphane günlük tutmaz, ama onun sürecinde çalışır |

**Bir sorgu yedek sunucuya** (ayarladıysanız) şu durumlarda gider:

- özyineleme başarısız olursa ya da 1,5 saniyede yanıt vermezse;
- [devre kesici](#bir-şeyler-bozulduğunda) özyinelemeyi bir dakikalığına kapatmışsa;
- özyineleme `NoRecursion` ile kapatılmışsa;
- özyineleme TCP üzerinden de SOA kaydı olmadan "böyle bir ad yok" yanıtıyla biterse: araya sokulan engelleme yanıtları böyledir. Bu durumda yalnızca HTTPS veya TLS üzerinden erişilen sunuculara sorulur.

`Upstreams` ayarlıysa özyineleme hiç yoktur: yerinde yanıtlanmayan her sorgu o sunuculara gider.

## Bir sorgunun yolu

```mermaid
flowchart TD
    Q["Bir istemcinin sorgusu"] --> R{"Bu istemciden çok<br/>fazla sorgu mu var?"}
    R -- evet --> REF["REFUSED"]
    R -- hayır --> L{"Yerel ad mı?<br/>localhost, .lan, .onion, ..."}
    L -- evet --> LA["Burada yanıtlanır"]
    L -- hayır --> B{"Engelleme listesinde mi?"}
    B -- evet --> BA["0.0.0.0, :: ya da “böyle bir kayıt yok”"]
    B -- hayır --> C{"Önbellekte var mı?"}
    C -- taze --> OUT["CNAME hedefleri engelleme listesinde<br/>kontrol edilir, sonra yanıt"]
    C -- "yok ya da süresi dolmuş" --> W["Özyineleme: kök, sonra TLD, sonra bölge"]
    W --> D{"Sahte gibi mi?"}
    D -- hayır --> S["Önbelleğe yazılır"]
    D -- evet --> T["TCP üzerinden yeniden sorulur"]
    T -- "TCP ile yanıt geldi" --> S
    T -- "bu sunucudan da başkasından da<br/>TCP ile yanıt yok" --> F["Yedek sunucular"]
    W -- "başarısız ya da 1,5 s'den uzun" --> F
    F -- yanıt --> S
    F -- "yanıt yok" --> E["Varsa süresi dolmuş yanıt,<br/>yoksa SERVFAIL"]
    S --> OUT
    E --> OUT
```

Engelleme listesi adımı yalnızca çağıran taraf bir liste verdiğinde vardır. Şemada şunlar yok:

- Şüpheli bir "böyle bir ad yok" yanıtı için **ikinci görüş**; bkz. [Sahte yanıtlara karşı koruma](#sahte-yanıtlara-karşı-koruma).
- **`Upstreams`:** ayarlıysa o sunucular, "Önbellekte var mı?" ile "Önbelleğe yazılır" arasındaki her şeyin yerini alır.
- **Devre kesici ve `NoRecursion`:** bunlarla özyineleme atlanır.
- **1,8 saniye:** bu süreden sonra, yenisi beklenmeden süresi dolmuş yanıt verilir.

## Neler yapar

### Özyineleme

- **Kökten başlar:** 13 kök sunucu adresi yerleşiktir, `IPv6` ile 26. Bir bölgeden hangi sunucuların sorumlu olduğu, önbellek olmasa bile en fazla bir saat hatırlanır.
- **Kısaltılmış adlar** (QNAME minimisation, [RFC 9156](https://www.rfc-editor.org/rfc/rfc9156)): her sunucuya kendi bölgesinden bir etiket fazlası sorulur. Böyle bir soruya tuhaf yanıt veren sunucuya tam ad gönderilir. Tek bir aramada 10 kısaltılmış sorgudan sonra yalnızca tam adlar gönderilir.
- **CNAME ve DNAME zincirleri** ([RFC 6672](https://www.rfc-editor.org/rfc/rfc6672)): en fazla 8 CNAME izlenir. Hedef her zaman kendi bölgesinden yeniden aranır.
- **Sunucu seçimi:** en hızlı yanıt vermekte olan seçilir. Değişiklikleri fark etmek için yaklaşık her 20 sorgudan biri ikinci en hızlıya gider. Zaman aşımına uğrayan sunucu 30 saniyeliğine, bir bölgeyi reddeden sunucu 5 dakikalığına sıranın sonuna geçer.
- **Bütçe:** tek bir arama en fazla 32 sorgu gönderebilir ve en fazla 5 saniye sürebilir; her alışveriş en fazla 0,7 saniye. Kötü niyetli bir bölge, düğümü sonsuza kadar dolaştıramaz.

### Sahte yanıtlara karşı koruma

- **Tahmin etmesi zor** ([RFC 5452](https://www.rfc-editor.org/rfc/rfc5452)): kök ya da bölge sunucusuna giden her sorgu için rastgele bir kimlik ve yeni bir soket kullanılır; addaki harfler de rastgele büyük ya da küçük yazılır (0x20) ve yanıtın bunu aynen tekrarlaması gerekir. Bunu TCP üzerinden de tekrarlamayan sunucuya bir saat boyunca rastgele büyük-küçük harf kullanılmadan sorulur.
- **TCP üzerinden yeniden sorulur:** büyük-küçük harfleri yanlış olan, yetkili yanıt (authoritative) bayrağı taşımayan ya da SOA kaydı olmadan "böyle bir ad yok" veya "böyle bir kayıt yok" diyen UDP yanıtları için. Sonuncusu, araya sokulan engelleme yanıtlarında yaygındır. Yerine TCP yanıtı kullanılır; TCP yanıtı yoksa UDP yanıtı atılır.
- **İkinci görüş:** özyineleme hâlâ SOA kaydı olmadan "böyle bir ad yok" diyorsa `Fallback` içindeki HTTPS veya TLS üzerinden erişilen sunuculara sorulur ve yanıtları kullanılır. Hiçbiri yanıt vermezse "böyle bir ad yok" yanıtı kalır.
- **Yalnızca sunucunun sorumlu olduğu şeyler:** bölgesinin dışındaki kayıtlar, ad sunucularının adresleri dahil, yok sayılır.
- **Özel ağlardaki ad sunucuları kabul edilmez:** bir bölge, düğümü özel, geri döngü ve diğer özel amaçlı adreslere yönlendiremez.
- **Yedek sunucular için de:** birinden gelen SOA'sız bir "böyle bir ad yok" yanıtı yalnızca başka hiçbiri daha iyisini bilmiyorsa geçerlidir.

**Bu denetimler yalnızca kör tahminleri ve kaba sahtecilikleri yakalar.** Yol üzerinde olup sorguyu gören biri, hepsinden geçen sahte bir UDP yanıtı ya da kendi ad sunucularına bir yönlendirme (referral) üretebilir. TCP bağlantılarını değiştirebilen biri TCP denetiminden de geçer. Özyineleme bunu ancak DNSSEC ile, o da imzalı bölgeler için yakalayabilirdi; DNSSEC ise [doğrulanmıyor](#neler-yapmaz). HTTPS veya TLS üzerinden erişilen bir yedek sunucu yalnızca şüpheli bir "böyle bir ad yok" yanıtını denetler, adresleri asla denetlemez.

### Önbellek

- **Bellekle sınırlı:** `CacheBytes`, iletileri ve her biri için yaklaşık 350 baytlık ek yükü kapsar. En uzun süredir kullanılmayan yanıtlar önce gider. En fazla 2048 bölgelik bölge sunucusu tablosu bunun üstüne eklenir. Diske hiçbir şey yazılmaz.
- **Ömür:** yanıtın TTL'si, en fazla bir gün. "Böyle bir ad yok" [RFC 2308](https://www.rfc-editor.org/rfc/rfc2308) uyarınca saklanır, ama en fazla 15 dakika. Bir başarısızlık 5 saniye saklanır.
- **Süresi dolmuş yanıtlar** ([RFC 8767](https://www.rfc-editor.org/rfc/rfc8767)): 1,8 saniyede taze yanıt yoksa ya da hiç yanıt yoksa, süresi bir günden kısa süre önce dolmuş bir yanıt 30 saniyelik TTL ile verilir.
- **Önceden yenileme:** ömrünün son onda birinde sorulan yanıt arka planda yenilenir.
- **Herkes için tek arama:** aynı anda aynı şeyi soran istemciler aynı aramayı bekler.

### Listeye göre engelleme

- **Listeyi çağıran taraf getirir:** her sorguyla birlikte `ExchangeBlocking` çağrısına verir. Listesi olan ve olmayan istemciler aynı önbelleği paylaşır.
- **Listedeki bir ad**, altındaki her şeyle birlikte engellenir. Bir istisna (`@name`) de altındaki her şeyi kapsar ve her engelden güçlüdür. İstisnanın CNAME'lerinin nereye gittiği denetlenmez.
- **CNAME'ler de denetlenir:** listedeki bir ada giden yanıt engellenir; böylece bir izleyici sitenin CNAME'inin arkasına saklanamaz. Bir yanıtta 16'dan fazla CNAME varsa yanıt engellenmiş sayılır.
- **Yanıt:** A için `0.0.0.0`, AAAA için `::`, diğer her şey için "böyle bir kayıt yok", 60 saniyeliğine.
- **Bellek:** ad başına 8 bayt, en fazla bir milyon ad. Bir özetin (hash) yalnızca bir parçası tutulur; dolu bir listede ilgisiz bir adın listedeki bir ad sanılma olasılığı 10¹²'de 1'den küçüktür.

Kütüphanenin kendi listesi yoktur. Biçim: bir başlık satırı, ardından her satırda bir ad. Adlar küçük harflidir, punycode biçimindedir, en az bir nokta içerir ve sonunda nokta yoktur. Tek bir hatalı ya da boş satır yüzünden tüm liste reddedilir:

```text
# mistgate blocklist 1
ads.example.com
@good.ads.example.com
```

### Her istemci için sınırlar

İstemci, çağıranın verdiği herhangi bir addır; Mistgate'te bu bir kişidir, AmneziaWG'de ise tüneldeki bir adres. Boş adın kendine ait sınırı yoktur: programın kendi aramaları içindir.

- **Hız:** saniyede ortalama 50 sorgu, bir anda en fazla 200. Bunun üstünde yanıt REFUSED olur.
- **Bekleyen sorgular:** aynı anda 64 tanesi başka sunucuları bekleyebilir. Bir fazlası, varsa süresi dolmuş bir yanıtı hemen alır. Yoksa sırasını en fazla bir saniye bekler, sonra SERVFAIL alır.
- **Tüm istemciler birlikte:** aynı anda 512 arama. Bunun üstünde hemen SERVFAIL ya da süresi dolmuş yanıt döner.
- **İleti boyutu:** sorgu için 4096 bayt, sunucudan gelen yanıt için 16384. Açıldığında çok bellek tutacak şekilde hazırlanmış iletiler daha açılmadan reddedilir.

### Bir şeyler bozulduğunda

- **Devre kesici:** 30 saniyede en az 20 aramanın yarısından fazlası başarısız olursa çözümleyici `com` altında rastgele bir adı kendisi arar. O da başarısız olursa özyineleme bir dakika atlanır ve yedek sunucular yanıt verir. Böylece bozuk adlar soran tek bir istemci özyinelemeyi herkes için kapatamaz. Yedek sunucu yoksa devre kesici hiçbir şeyi değiştirmez.
- **Ölü sunuculara en son sorulur,** ikinci görüş için ise hiç sorulmaz. Sizin ayarladığınız ve bir sorguda başarısız olan sunucu, kütüphanenin kendi sorusuyla arka planda denetlenir; böylece hiçbir istemci onu ölü gösteremez. Ölü olduğu sürece 30 saniye sonra yeniden denetlenir.
- **Ayarladığınız bir sunucuya erişim yöntemleri:** DNS over HTTPS ([RFC 8484](https://www.rfc-editor.org/rfc/rfc8484)), DNS over TLS ([RFC 7858](https://www.rfc-editor.org/rfc/rfc7858)) ya da düz DNS: önce TCP, TCP çalışmazsa UDP.
- **Öz denetim:** `Check`, önbelleği atlayarak `com` altında rastgele bir ad arar. Herhangi birinin yanıt verip vermediğini, bunun ne kadar sürdüğünü ve özyinelemenin yerini yedek sunucuya bırakmak zorunda kalıp kalmadığını söyler.

### Yerel adlar

Yalnızca ev ağında anlamı olan ya da hiçbir yerde anlamı olmayan adlar kimseye sorulmadan hemen, çoğunlukla "böyle bir ad yok" diye yanıtlanır. Kök sunucular `printer.lan` adını duymaz. Bu listenin dışındaki bir ad, örneğin tek başına `printer`, onlara ulaşır.

- **Her zaman:** `invalid`, `onion`.
- **`Upstreams` ayarlı değilse** (bir şirketin kendi sunucuları bunları biliyor olabilir): `local`, `lan`, `home`, `home.arpa`, `internal`, `localdomain` ile özel ve ayrılmış adreslerin ters bölgeleri ([RFC 6303](https://www.rfc-editor.org/rfc/rfc6303), [RFC 7793](https://www.rfc-editor.org/rfc/rfc7793)).
- **`localhost`** ve altındaki adlar ([RFC 6761](https://www.rfc-editor.org/rfc/rfc6761)): `127.0.0.1` ve `::1`, yani kişinin kendi cihazı; diğer türler için "böyle bir kayıt yok". CNAME'i oraya giden herkese açık bir ad için özyineleme adres vermez.
- **`resolver.arpa`** ([RFC 9462](https://www.rfc-editor.org/rfc/rfc9462)): "böyle bir kayıt yok", çünkü sunulacak şifreli bir adres yok.

## Hızlı başlangıç

Go 1.26 veya üstü gerekir.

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

// Son argüman, sorgunun hangi istemcinin sınırlarından sayılacağını belirtir.
var answer dns.Msg
if err := answer.Unpack(r.ExchangeTCP(context.Background(), query, "alice")); err != nil {
	log.Fatal(err)
}
for _, rr := range answer.Answer {
	fmt.Println(rr)
}
```

Bir engelleme örneği de içeren dosyanın tamamı [`resolver/example_test.go`](resolver/example_test.go) içindedir. CI onu derler.

Tek bir `Resolver` istenen sayıda goroutine'e hizmet eder. Kapatılması gerekmez.

### Çağrılar

| Çağrı | Ne yapar |
|---|---|
| `New(Options)` | Bir çözümleyici oluşturur. Henüz hiçbir şey gönderilmez |
| `Exchange(ctx, query, client)` | UDP ile gelen sorguyu yanıtlar: sığmayan yanıt (512 bayt ya da istemcinin izin verdiği boyut, en fazla 1232) kesilir ve kesildiği işaretlenir |
| `ExchangeTCP(ctx, query, client)` | Aynısı, kesmeden |
| `ExchangeBlocking(ctx, query, client, tcp, list)` | İkisinden biri, engelleme listesiyle; `nil` hiçbir şeyi engellemez |
| `ReadBlocklist(reader)` | Bir engelleme listesi okur |
| `LookupIP(ctx, host)` | Programın kendisi için bir adın IPv4 ve IPv6 adresleri |
| `Check(ctx)` | Öz denetim |
| `Stats()` | Sayaçlar |

Bilmekte fayda var:

- **Üç `Exchange` çağrısı hata döndürmez.** Başarısız bir arama SERVFAIL yanıtıdır; bu yüzden `Rcode` değerini kontrol edin.
- **Yanıtta, sorduğunuz dışındaki adlar bölgelerinin kullandığı büyük-küçük harfleri korur,** örneğin bir CNAME'in hedefi. DNS adlarını büyük-küçük harf ayrımı yapmadan karşılaştırın.
- **`ctx` iptal edilince başlamış bir arama durmaz:** başkaları onu bekliyor olabilir. Aramayı başlatan çağrı, süre sınırı (deadline) ne olursa olsun 5 saniyeye kadar sürebilir. Yalnızca bekleyen çağrılar hemen döner.

### Seçenekler

| Alan | Varsayılan | Nedir |
|---|---|---|
| `CacheBytes` | `0`: önbellek yok | Önbelleğin kullanabileceği bellek |
| `Fallback` | yok: başarısız özyineleme başarısız sorgudur | Özyineleme çalışmadığında sırayla kullanılan sunucular. HTTPS veya TLS üzerinden erişilenler şüpheli "böyle bir ad yok" yanıtını da denetler |
| `Upstreams` | yok: özyineleme | Özyineleme yerine her sorguyu alan sunucular, sırayla. Bu durumda `Fallback` kullanılmaz |
| `NoRecursion` | `false` | Kök sunuculara hiç sorulmaz. `Upstreams` yoksa her sorgu `Fallback` sunucularına gider |
| `IPv6` | `false` | Kök ve bölge sunucularına IPv6 üzerinden de sorulur. AAAA kayıtları her iki durumda da yanıtlanır |
| `Roots` | yerleşik adresler | Başka kök sunucular |
| `Dial` | Go'nun `net.Dialer` türü | Bağlantıların nasıl açılacağı, örneğin belirli bir arayüz üzerinden. `udp` için, Go'nun kendi dialer'ı gibi, aynı zamanda `net.PacketConn` olan bir sonuç döndürmelidir |
| `RootCAs` | sistemin sertifikaları | DNS over HTTPS ve TLS için güvenilen sertifikalar |
| `AuditDNSSEC` | `0`: kapalı | Özyinelemenin istemciye yanıtladığı bu sayıdaki her aramadan biri arka planda DNSSEC ile denetlenir ve sonuç sayılır; ama saniyede en çok 5, aynı anda en çok 2 denetim yapılır. Bir denetim en çok 32 sorgu gönderir. Yanıtlar değişmez |

`Fallback` ve `Upstreams` içindeki bir sunucu IP adresidir, asla ad değildir. `New` bunları denetlemez: yanlış yazılmış olan hiçbir zaman yanıt vermez.

| Biçim | Erişim yöntemi |
|---|---|
| `https://9.9.9.9/dns-query` | DNS over HTTPS; sertifika bu adres için geçerli olmalı |
| `9.9.9.9:853` | DNS over TLS, yalnızca 853 numaralı portta; sertifika bu adres için geçerli olmalı |
| `9.9.9.9` ya da `9.9.9.9:53` | Düz DNS, önce TCP, sonra UDP |

### Sayaçlar

`Stats`, `New` çağrısından beri biriken toplamları döndürür. İçlerinde ne ad ne de istemci vardır.

<details>
<summary>Tüm sayaçlar</summary>

| Alan | Neyi sayar |
|---|---|
| `Queries` | Bozuk olanlar dahil tüm sorgular |
| `Hits` | Önbellekten taze yanıtla karşılananlar |
| `StaleServed` | Süresi dolmuş yanıtla karşılananlar |
| `NXDOMAIN` | Yerel adlar dahil "böyle bir ad yok" yanıtları |
| `SERVFAIL` | "Başarısız" yanıtları |
| `Refused` | İstemci çok sık sorduğu için reddedilenler |
| `Busy` | İstemcinin çok fazla sorgusu beklemede olduğu için aranmayanlar. `SERVFAIL` ya da `StaleServed` içinde de sayılır |
| `Blocked` | Engelleme listesi yüzünden değiştirilen yanıtlar |
| `Forged` | Özyinelemenin SOA kaydı olmadan "böyle bir ad yok" dediği ve HTTPS veya TLS üzerinden erişilen bir sunucunun adı bildiği aramalar |
| `Recursions` | Kökten ya da bilinen bir bölgeden başlayan aramalar, arka plandaki yenilemeler dahil |
| `Fallbacks` | `Fallback` sunucularına devredilen aramalar, `NoRecursion` ile devredilenler dahil. İkinci görüş sayılmaz |
| `UpstreamErrors` | `Upstreams` içindeki sunucuların hataları. `Fallback` içindekilerin hataları sayılmaz |
| `BreakerTrips` | Devre kesicinin kaç kez devreye girdiği |
| `Panics` | Kodda yakalanan hatalar. 0 olmalı |
| `DNSSECSecure`, `DNSSECInsecure` | `AuditDNSSEC` denetimlerinden yanıtı imzalı ve doğru bulanlar; imzasız bulanlar |
| `DNSSECNoSignature`, `DNSSECBadSignature`, `DNSSECExpired`, `DNSSECNoProof` | Yanıtı yanlış bulan denetimler: imzalar yok; anahtar ya da imza uymuyor; imzaların tarihi geçerli değil; adın ya da kaydın olmadığına dair kanıt yok |
| `DNSSECUnchecked` | Yapılamayan denetimler, örneğin bir sunucu yanıt vermediği için |
| `DNSSECRootKey` | Hiçbir kök anahtarının uymadığı denetimler: büyük olasılıkla kütüphanenin bu sürümü eski |
| `DNSSECClock` | Sunucunun saati Aralık 2026 öncesine ayarlı olduğu için yapılmayan denetimler |

</details>

## Neler yapmaz

**Kodda olmayanlar:**

- **Yanıtlar DNSSEC ile doğrulanmaz.** Sahte ya da bozuk bir yanıt istemciye olduğu gibi gider. İstemci için yapılan özyineleme imzaları istemez; bu yüzden kendisi doğrulayan bir istemci ondan imza alamaz. `AuditDNSSEC` ayarlıysa çözücü, bu sayıdaki her aramadan en çok birini arka planda, bu kez imzalarla yineler ve istemcinin aldığı yanıtı değil, yeni geleni denetler. Yalnızca kaçının doğru, imzasız ya da yanlış olduğunu sayar. Bu kimseyi korumaz. `Upstreams` ya da `Fallback` içindeki bir sunucunun "doğrulandı" bayrağı yalnızca sunucuya HTTPS ya da TLS ile sorulduysa aktarılır ve denetlenmez.
- **Dinleyici yok:** UDP ya da TCP sunucusu yok, istemciler için DNS over HTTPS ya da TLS de yok.
- **Kök ve bölge sunucularına giden trafikte şifreleme yok.**
- **DNS rebinding'e karşı koruma yok:** özel bir adrese işaret eden herkese açık bir ad olduğu gibi yanıtlanır.
- **ANY sorguları** kısa bir yer tutucu yanıt alır ([RFC 8482](https://www.rfc-editor.org/rfc/rfc8482)); bölge aktarımı desteklenmez.
- **Kendi bölgelerinizi tanımlayamazsınız;** engelleme dışında, seçilen adlar için sabit yanıt da belirleyemezsiniz.
- **Önbellek yeniden başlatmada kaybolur.**

**Canlı ağlarda kontrol edilmeyenler:**

- bir düğümde gerçek insanların günlük kullanımı;
- sahte DNS yanıtları veren bir ağ: bu yalnızca testlerde taklit ediliyor;
- IPv6 üzerinden özyineleme: gerçek adlarla yapılan kontrol IPv4 kullanıyor.

## Testler

```sh
go test ./...
```

Testler internet ya da özel yetki gerektirmez. Geri döngü adreslerinde (`127.0.0.x`) küçük kök, TLD ve bölge sunucuları başlatır; onları hata verdirir, yalan söyletir ya da susturur. CI testleri Linux'ta veri yarışı dedektörüyle ve Windows'ta çalıştırır; macOS denenmedi.

| Ne | Nerede |
|---|---|
| Özyineleme, sahte yanıtlar, sunucu seçimi, bütçe, devre kesici | [`recursion_test.go`](resolver/recursion_test.go) |
| Önbellek, sınırlar, erişim yöntemleri, ölü sunucular | [`resolver_test.go`](resolver/resolver_test.go) |
| Bellek tüketmek için hazırlanmış yanıtlar | [`hostile_test.go`](resolver/hostile_test.go), [`resolver_test.go`](resolver/resolver_test.go) |
| Engelleme listeleri | [`blocklist_test.go`](resolver/blocklist_test.go) |
| Yerel adlar | [`local_test.go`](resolver/local_test.go) |
| Öz denetim, `NoRecursion` | [`check_test.go`](resolver/check_test.go) |

**Gerçek kök sunuculardan gerçek adların sorgulanması** ayrı bir testtir. DNS trafiğine müdahale eden bir ağda anlamı yoktur:

```sh
RESOLVER_LIVE=1 go test -count=1 -run TestLiveRecursion -v ./resolver
```

CI bunu her değişiklikte çalıştırır. ABD'nin doğusundaki bir GitHub runner'ında yapılan [bir çalıştırma](https://github.com/Mistgate/mistgate-dns/actions/runs/51096728746) (22 Aralık 2026; her biri için A, AAAA ve HTTPS sorgusuyla 60 popüler ad):

| Sorgu | Sonuç |
|---|---|
| 180 | soruldu, hepsi hatasız yanıtlandı |
| 2 | yedek sunucuya gitti |
| 2 | TCP gerektirdi |
| 14 | yarım saniyeden uzun sürdü |

Aynı çalıştırmada başka 11 sorgu ilk seferde 20 ms ile 1,06 s arasında, önbellekten ise 20 µs'den kısa sürdü. Başka bir sunucuda sayılar farklı olacaktır.

## Mistgate içinde

**Şimdilik yalnızca deneme sürümlerinde.** Mistgate'in `main` dalındaki kod onu şöyle kullanıyor. Panelin sahibi onu her düğüm için ayrı ayrı açar.

- **Nerede yanıt verir:** VPN tünelinin içinde `192.0.2.53`, reklamların da engellenmesini isteyenler için `192.0.2.54`. Engelleme listesi düğüme ulaşana kadar ikinci adres hiçbir şeyi engellemez. Bu adresler belgeler için ayrılmıştır ve internette hiçbir yere çıkmaz.
- **Açıkken onu kim alır:** uygulamalarının DNS'i olarak, DNS ön ayarı bu adresi verenler, adresi elle girenler ve deneysel DNS tünelini kullananlar. Uygulamaların düğüme adres yerine ilettiği adları da düğümdeki herkes için çözer.
- **Yedek sunucular:** HTTPS üzerinden Quad9 ve Cloudflare, sonra aynı ikisi şifresiz, sonra sunucunun kendi DNS'i. Bu sonuncuya da şifresiz sorulur ve o, sahte yanıt verebilir.
- **Panelde düğüm için ayarlanan DNS sunucuları** özyinelemenin ve yedek sunucuların yerini alır (`Upstreams`): düğümün kendisinin yanıtlamadığı her sorgu onlara gider. Adreste 853 numaralı port (DNS over TLS) yoksa onlara şifresiz sorulur.
- **Sonradan kapatılırsa:** çözümleyicinin adresinin insanların aboneliklerinde zaten yer alma olasılığı varsa, düğüm yanıt vermeyi sürdürür, ama hiçbir şeyi engellemez ve yalnızca iletir. Adlar o zaman panelde ayarlanan sunuculara, yoksa Quad9 ve Cloudflare'a gider: HTTPS üzerinden, o çalışmazsa şifresiz. Sunucunun kendi DNS'i en sonda gelir ve ona her zaman şifresiz sorulur.
- **Önbellek:** sunucu belleğinin 1/32'si, 8 ile 64 MiB arası.
- **Engelleme listesi:** panel, HaGeZi Multi NORMAL, AdGuard DNS filter ve sahibin kurallarından bir liste oluşturur ve düğümlere dağıtır.

| Proje | Nedir |
|---|---|
| [Mistgate/mistgate](https://github.com/Mistgate/mistgate) | Panel ve düğüm ajanı |
| [Mistgate/mistgate-client](https://github.com/Mistgate/mistgate-client) | Windows istemcisi |
| [Mistgate/mist](https://github.com/Mistgate/mist) | Deneysel: ağ yolu değişince açık bağlantılar kopmaz |
| [mistgate.app](https://mistgate.app) | Site ve belgeler |

## Lisans

[GNU Affero General Public License v3.0](LICENSE). DNS iletileri [miekg/dns](https://github.com/miekg/dns) ile paketlenip açılır.
