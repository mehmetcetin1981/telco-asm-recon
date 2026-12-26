# telco-asm-recon

![telco-asm-recon](cover.png)

Telekom operatörleri için **pasif OSINT / saldırı yüzeyi yönetimi (ASM)** keşif araç seti.
PeeringDB ve RIPE üzerinden operatör/ASN eşlemesi yapar, sertifika şeffaflığı ve
pasif DNS kaynaklarından alt alan adı toplar, varlıkları ASN sahipliğine göre
sınıflandırır, HTTP/HTTPS canlılığını ve TLS durumunu ölçer ve dışarıdan
gözlemlenebilen sinyallerden **inceleme önceliği** skoru üretir.

> 📝 **Metodoloji yazısı:** [Telekom Operatörlerinde Saldırı Yüzeyi: Pasif OSINT ile Dışarıdan Görünüm](https://www.linkedin.com/pulse/telekom-operat%C3%B6rlerinde-sald%C4%B1r%C4%B1-y%C3%BCzeyi-pasif-osint-ile-%C3%A7etin-8vqwf/) (LinkedIn)

> ⚠️ **Yasal/etik kullanım.** Bu araç yalnızca keşif ve sınıflandırma yapar;
> hiçbir istismar (exploit), kaba kuvvet veya DoS içermez. Yalnızca **yetkili
> olduğunuz** (sahibi olduğunuz ya da yazılı pentest kapsamındaki) varlıklarda
> kullanın. Bulguları **sorumlu ifşa (responsible disclosure)** ile ilgili
> kuruma iletin. Üretilen çıktı dosyaları gerçek hedef bilgisi içerebileceğinden
> `.gitignore` ile versiyon kontrolünün dışında tutulur.

## Özellikler

- **Operatör/ASN keşfi** — PeeringDB (`name__contains` veya ülke koduyla), RIPEstat duyurulan prefix'ler.
- **4 pasif subdomain kaynağı paralel** — crt.sh, HackerTarget, Anubis (jldc), RapidDNS. Her kaynak hata-izole: biri düşerse diğerleri çalışır.
- **Wildcard DNS eleme** — rastgele host çözümlemesiyle wildcard tespit edilip sahte-pozitifler ayıklanır.
- **ASN sınıflandırma** — her varlık `ANA-ASN` / `GRUP-ASN` / `DIŞ-CDN` olarak etiketlenir (grup ASN'leri `--related-asns` ile verilir).
- **Eşzamanlı canlılık + TLS** — HTTP/HTTPS durum kodu, `Server`, sayfa başlığı, sertifika (CN, issuer, bitiş, doğrulama hatası).
- **Pasif risk skorlama** — non-prod ortam açıkta, cleartext HTTP, TLS doğrulama hatası, açık auth portalı, gölge-BT gibi sinyallerden 0–100 skor ve YÜKSEK/ORTA/DÜŞÜK önceliklendirme.
- **Teknoloji parmak izi** (pasif) — yanıttaki `Server`/`X-Powered-By`, `<title>`, ilk gövde ve çerez adlarından çalışan yazılımları tanır (nginx/IIS/WordPress… ve özellikle **yönetim panelleri**: GLPI, Grafana, phpMyAdmin, Jenkins, Zabbix, Webmin, pfSense, Mikrotik, Odoo ERP…). Açıkta bir yönetim paneli skoru yükseltir. `--api-docs` (opt-in) ayrıca Odoo'ya özgü `/web/database/manager` (açık DB yöneticisi = ciddi) ve `/web/login` yollarını da yoklar.
- **Shodan InternetDB zenginleştirmesi** (pasif, anahtarsız) — çözülen her IP için Shodan'ın **zaten taradığı** açık portlar, etiketler ve bilinen CVE'ler okunur (biz port taraması **yapmayız**). Açık riskli port (RDP/SMB/DB/VNC…) ve bilinen CVE skoru yükseltir. `--no-shodan` ile kapatılır.
- **Well-known dosya keşfi** (`--wellknown`) — her canlı host için `security.txt`, `robots.txt`, `sitemap.xml`, `llms.txt` okunur; **yeni host/alt alan adları**, ilginç yollar (robots `Disallow`) ve **sorumlu ifşa iletişim noktası** (security.txt) çıkarılır. (Crawler-amaçlı dosyalar; opt-in, Tor'dan da geçer.)
- **Yönetici özeti raporu** (`report.py` / `--summary`) — paydaşa sunulabilir, yazdırılabilir (PDF) tek sayfalık özet: risk duruşu anlatısı, KPI'lar, öne çıkan sinyaller (API/doküman/panel/CVE) ve en öncelikli bulgular. Açık temalı, baskıya uygun; tarayıcıdan "Yazdır → PDF".
- **Kalıcı envanter + zamanlı izleme** (`monitor.py` / `inventory.py`) — SQLite envanter her host'un **ilk/son görülme** zamanını ve bir **değişiklik günlüğünü** (yeni varlık, önem artışı, yeni canlı, yeni TLS hatası) tutar; `monitor.py` hedefi periyodik tarar ve **değişiklik çıkınca** otomatik bildirir. Tek seferlik taramayı **sürekli izleme platformuna** çevirir.
- **Çıktı** — JSON + CSV (Excel-uyumlu) + bağımsız HTML dashboard. HTML raporlarda
  bulunan host ve endpoint'ler **tıklanabilir** (yeni sekmede açılır) ve her raporun
  üstünde **gelişmiş filtre/arama paneli** vardır (metin arama + select kutuları:
  önem/sınıf/durum, API tipi, doküman-only vb.; tamamı tarayıcıda, canlı süzme).

## Kurulum

```bash
pip install -r requirements.txt
```

Python 3.10+ gerekir. Temel keşif yalnızca `requests` ile çalışır; hızlı async
varyant (`recon_fast.py`) `httpx` ve `dnspython` kullanır.

### Paket olarak kurulum (konsol komutları)

```bash
pip install .            # ya da: pip install telco-asm-recon (yayımlanınca)
telco-asm-recon "Türkiye" --max-ops 3     # = python recon.py ...
telco-asm-panel                            # web panel
telco-asm-apidiscover example.com          # pasif API keşfi
# ayrıca: telco-asm-fast, telco-asm-live, telco-asm-diff, telco-asm-probe
```

### Docker

```bash
docker build -t telco-asm-recon .
docker run --rm telco-asm-recon telco-asm-recon "Türkiye" --max-ops 3
# Web panel (127.0.0.1'e bağlanır; host ağı gerekir):
docker run --rm --network host telco-asm-recon telco-asm-panel
```

## Kullanım

### Web panel (tarayıcıdan)

Tek komutla, ek bağımlılık olmadan (yalnız stdlib) yerel bir panel açılır:

```bash
python webpanel.py          # http://127.0.0.1:8765
```

Tarayıcıda: ülke gir → operatörleri getir → listeden seç → **Taramayı başlat**.
Canlı log akışı, bitince KPI'lı dashboard ve JSON/CSV/HTML indirme bağlantıları.
Sonuç panelinde **"Sonuçları sil"** butonu, o taramanın çıktı dosyalarını (yalnız
`recon_*.{json,csv,html}`, çalışma dizini içinde; path-traversal engelli) diskten
kaldırır — hassas bulgular geride kalmasın.

> **Güvenlik:** Sunucu varsayılan olarak yalnızca `127.0.0.1`'e bağlanır (ağa açık
> değildir) ve yalnız `recon_*.{json,csv,html}` dosyalarını sunar (path-traversal
> engellenir). Bir keşif aracıdır; paylaşılan/erişime açık bir makinede token'sız
> çalıştırmayın.

### Güvenlik bulguları ve bildirim

**Bulgular** sekmesi, taramada toplanan yanıtlardan bulgu çıkarır (açık dizin listesi, şifresiz
giriş formu, sertifika sorunları, eski sürüm, açık panel/API dokümanı…). Açıklar **denenmez**;
"olası" bulgular doğrulanmalıdır. Seçilen bulgular için **Bildirim hazırla**, kurum başına bir
taslak üretir: nerede, nasıl kötüye kullanılabileceği (kısa açıklama), zararsız kontrol komutu, nasıl kapatılır. Alıcı `security.txt`'ten ya da
IP'nin RIPE abuse kaydından önerilir. **Mail gönder** yalnız doldurulmuş pencereyi açar; panel
hiçbir zaman kendisi e-posta göndermez.

### API mikroservisi modu (ss7-monitor entegrasyonu)

Aynı süreç bir **JSON API mikroservisi** olarak da çalışır — başka bir sistemin
(ör. `ss7-monitor`) tüketmesi için. Ağa açık bind + **Bearer token** + hız sınırı:

```bash
# Token üret ve ağa açık başlat (token olmadan localhost dışı bind REDDEDİLİR)
export TELCO_ASM_TOKEN=$(openssl rand -hex 32)
telco-asm-panel --host 0.0.0.0 --port 8765          # ya da: docker compose up -d
```

| Uç | Auth | Açıklama |
|----|------|----------|
| `GET /api/health` | **hayır** | `{status, service, api_version, auth}` — sağlık kontrolü |
| `GET /api/operators?country=..` | evet | Operatör/ASN keşfi (Tor: `&tor=1`) |
| `GET /api/network[?tor=1]` | evet | Anonimlik durumu (Tor doğrulaması, çıkış IP'si) |
| `POST /api/scan` · `GET /api/job?id=..` · `POST /api/cancel` | evet | Tarama başlat/durum/iptal |
| `GET /api/inventory[?label=..]` | evet | Kalıcı envanter + değişiklikler + CAMARA |
| `GET /api/findings[?label=..]` | evet | Güvenlik bulguları (kanıt, güven düzeyi, kontrol komutu, çözüm) |
| `POST /api/notice/draft` | evet | Seçili bulgulardan kurum başına bildirim **taslağı** — e-posta göndermez |
| `POST /api/notice/abuse` | evet | IP'nin resmi abuse adresi (RIPEstat) |
| `POST /api/inventory/delete` | evet | `{"assets":[{"label","host"}]}` ya da `{"label":".."}` — önce DB yedeği alınır (son 3 yedek tutulur) |
| `GET /api/files` · `POST /api/delete` | evet | Çıktı dosyaları |

- **Kimlik:** `Authorization: Bearer <TELCO_ASM_TOKEN>` (`--token` ya da `TELCO_ASM_TOKEN`; **config'e/gite yazılmaz**). Token yoksa `/api/*` → `401`.
- **Fail-closed bind:** `--host` localhost dışında + token yok → sunucu **başlamaz**.
- **Hız sınırı:** IP başına `--rate-limit` (varsayılan 120/dk) → aşımda `429`.
- **Sürüm:** her yanıtta `X-API-Version` başlığı (şu an `1.0`).

> `ss7-monitor` tarafı bu API'yi Go client ile çağırır; **SIM Swap / Number
> Verification** gibi CAMARA yüzey bulguları orada SS7/sinyalleşme olaylarıyla
> korele edilir. Ayrıntılı entegrasyon kararı: `ss7-monitor/docs/entegrasyon/`.

### CLI

**İnteraktif mod** — ülke seç, çıkan operatör listesinden seç, tara:

```bash
python recon.py -i
# Ülke adı veya 2-harf ISO kodu (TR, FR, KW, DE, GB...): <ülke>
# N operatör bulundu:
#   [  1] AS<xxxxx>   <Operatör Adı>   (<website>)
#   [  2] AS<xxxxx>   <Operatör Adı>   (<website>)
#   ...
# Taranacak numara(lar) [örn: 1,3,5  veya 'all']: 1,2
```

> Ülke bazlı keşif PeeringDB'de `/org?country=XX` → `/net?org_id__in=...` yoluyla
> yapılır (ülke adı COUNTRY_MAP'ten ya da doğrudan 2-harf ISO kodu olarak).

Tek komutluk pipeline (doğrudan sorgu):

```bash
python recon.py "<operatör veya ülke>" --max-ops 1 --max-subs 500
```

Yönetici özeti (yazdırılabilir PDF) ile birlikte:

```bash
python recon.py "<sorgu>" --summary          # + recon_<sorgu>_ozet.html
python report.py recon_<sorgu>.json          # mevcut çıktıdan özet üret
```

Hızlı async varyant (büyük hedeflerde belirgin hızlanma, interaktif mod `-i` de destekler):

```bash
python recon_fast.py -i
python recon_fast.py "<operatör veya ülke>" --dns-conc 100 --http-conc 80
```

Yalnız keşif (HTTP yoklaması olmadan):

```bash
python recon.py "<operatör veya ülke>" --no-probe
```

Grup/iştirak ASN'lerini ilişkilendirme:

```bash
python recon.py "<operatör>" --related-asns 65001 65002
```

Modülleri tek tek de çalıştırabilirsiniz:

```bash
python auto_probe.py "<sorgu>" --max-subs 500      # keşif -> auto_probe_v3_<sorgu>.json
python check_http_live.py auto_probe_v3_<sorgu>.json --workers 30
```

### Dışa açılan API'leri bulma

İki tamamlayıcı yöntem, ikisi de **istismarsız**:

**1. Yanıt tabanlı API parmak izi** (`check_http_live.py` içinde, ek trafik yok) —
canlılık yoklamasında zaten dönen yanıttan okunur: `Content-Type` (JSON/SOAP/XML),
`WWW-Authenticate: Bearer`, CORS header'ı, ilk gövde parçası ve API gateway
izleri (Kong, Apigee, AWS API Gateway, Azure APIM, WSO2, Tyk, 3scale…). Her
canlı host **API (kesin) / API (olası) / Web** olarak etiketlenir; sinyaller
JSON ve CSV çıktısına yazılır, konsolda `[API:kesin/Kong]` biçiminde gösterilir.

**2. Pasif API endpoint keşfi** (`api_discovery.py`) — hedefe **tek paket
göndermeden**, yalnız web arşivinden (Internet Archive / Wayback CDX). Arşivde
geçmiş URL'ler arasından `/api/`, `/v1/`, `/graphql`, `swagger`, `openapi`,
`.wsdl`, `/oauth` gibi desenleri süzer; endpoint'leri tipe göre sınıflandırır
(rest/api, sürümlü-rest, graphql, soap, auth/oauth, **doküman ifşası**) ve
host'larını çıkarır (subdomain enum'un kaçırdığı host'lar burada görünebilir).

```bash
python api_discovery.py example.com                 # tek alan adı
python api_discovery.py --from-json auto_probe_v3_<sorgu>.json   # keşiften kök alan adları
# -> api_discovery_<ad>.json / .csv / .html
```

> Keşfedilen uçlar yalnızca arşivde **görüldüğü** için listelenir; canlı olup
> olmadıkları doğrulanmaz. Yetkili kapsamda canlılığı doğrulamak için bulunan
> host'ları `check_http_live.py`'ye verebilirsiniz. Hiçbir endpoint çağrılmaz,
> kimlik doğrulaması denenmez, yol kaba kuvveti yapılmaz.

**GSMA Open Gateway / CAMARA tespiti** — `api_discovery.py`, telekoma özel
standart ağ API'lerini (SIM Swap, Number Verification, Device Location, Quality
on Demand, KYC Match, OTP SMS…) yol segmentinden tanır; geliştirici portallarını
(`developer.*`, `apiportal.*`, `apigee.*`…) işaretler. Bir operatörde bunlar
görülürse çıktıda **"Open Gateway / CAMARA tespit edildi"** özeti, HTML'de ayrı
**CAMARA API** sütunu + "Yalnız CAMARA" filtresi üretilir. Operatör saldırı
yüzeyinin en kritik ve en az incelenen katmanıdır.

> **Güven düzeyi (false-positive azaltma):** Bulgular Wayback **arşivinden** gelir
> → hiçbiri "canlı/çağrılabilir API" kanıtı değildir. Her CAMARA eşleşmesi
> `camara_confidence` ile **olası-endpoint** (gerçek endpoint deseni) veya
> **portal/doküman** (geliştirici portalı ya da `openapi` dokümanı — düşük güven)
> olarak ayrılır; JSON özette `camara_likely_endpoint` ve `camara_portal_only`
> kırılımı verilir. CAMARA uçları OIDC/CIBA + token + çoğu zaman mTLS arkasındadır.

> **Canlı ↔ arşiv birleştirme (PR6):** Ana pipeline artık CAMARA'yı **canlı
> sinyallerden** de çıkarır (ek trafik YOK): host'un final URL'i, portal etiketi
> (`developer.*`/`apiportal.*`) ve `--wellknown` çıktısındaki yollar. `--camara-archive`
> (opt-in, pasif Wayback) verildiğinde canlı gözlem arşivle **host bazında**
> eşleştirilir ve kaynak üç düzeyde etiketlenir:
> - **`corroborated`** — hem canlı hem arşiv (en yüksek güven, skorda +)
> - **`live_observed`** — yalnız canlı gözlem (skorda küçük +)
> - **`archive_only`** — yalnız arşiv (geçmişte görülmüş; inceleme adayı, **skor eklemez**)
>
> `401/403` ya da gateway/mTLS arkası yanıtlar **"doğrulanmış açık sızıntı" sayılmaz**
> (CAMARA ucu çağrılmaz). Kaynak; CSV'de `camara_source`/`camara_families`, JSON'da
> `assets[].camara`, panelde CAMARA rozeti ve yönetici özetinde chip olarak görünür.

> **Telekom skorlaması:** operatörde bir **API gateway** ya da **auth portalı**
> beklenen bir şeydir; canlı API'nin **401/403** vermesi *doğru duruştur* (auth
> çalışıyor). `score.telco` bu durumlarda skoru makul ölçüde **düşürür** (yalnız
> `live.api` sinyali varken) — gürültüyü azaltır, gerçek anomaliyi öne çıkarır.

**3. API dokümanı ifşa kontrolü** (`--api-docs`, AKTİF, varsayılan **kapalı**) —
tek aktif adımdır: her **canlı** host'ta yalnız bilinen birkaç dokümantasyon
yoluna **tek GET** atar (`/swagger.json`, `/openapi.json`, `/v2|v3/api-docs`,
`/swagger-ui/`, `/.well-known/openid-configuration`, `/graphql`...). **Yol kaba
kuvveti, kimlik doğrulama denemesi ve parametre fuzzing YOKTUR.** Yalnız gerçekten
şema/doküman dönen yollar (katı eşleşme) raporlanır; açıkta bir OpenAPI/Swagger
tüm endpoint haritasını ifşa ettiği için risk skorunu da yükseltir.

```bash
python check_http_live.py <girdi>.json --api-docs
python recon.py "<sorgu>" --api-docs --tor      # --tor ile birlikte: bu istekler de Tor'dan
```

> ⚠ Bu adım hedefe **doğrudan istek gönderir**. Yalnız **sahibi olduğunuz ya da
> yazılı pentest kapsamındaki** varlıklarda kullanın. Varsayılan kapalıdır ve
> açıkça `--api-docs` vermeden çalışmaz.

### Sürekli izleme (diff)

Aynı hedefi düzenli aralıklarla tara (ör. haftalık, cron/Zamanlayıcı ile), sonra
eski ve yeni çıktıları karşılaştır — iki tarama arasında **yeni açılan uçlar**,
önem artışları ve yeni TLS hataları raporlanır:

```bash
python recon_diff.py recon_<sorgu>_hafta1.json recon_<sorgu>_hafta2.json --html diff.html
```

### Uyarı / bildirim (nöbetçi mod)

Tarama ya da diff sonrası **YÜKSEK/ORTA** bulgu (veya yeni varlık / önem artışı /
yeni TLS hatası) çıkınca **Slack** veya genel bir **webhook'a** (SIEM, Teams,
kendi servisin) otomatik bildirim gider. Hedef URL verilmezse hiçbir şey
gönderilmez. Bildirim kullanıcının **kendi sink'ine** gider (hedefe değil).

```bash
# Tarama sonrası YÜKSEK/ORTA bulguları Slack'e
python recon.py "<sorgu>" --alert-slack https://hooks.slack.com/services/XXX --alert-min ORTA
# İki tarama arası değişikliği webhook'a
python recon_diff.py eski.json yeni.json --alert-webhook https://siem.example/ingest --label "<sorgu>"
```

Varsayılanlar `config.yaml → alerts` altından da verilebilir (`slack_webhook`,
`webhook`, `min_severity`).

**Zamanlama (sürekli izleme):** periyodik tarama + diff + bildirim zincirini
cron (Linux/macOS) ya da Görev Zamanlayıcı (Windows) ile kurabilirsin; örn.
haftalık `recon.py … --alert-slack …` veya baseline'a karşı `recon_diff.py … --alert-slack …`.

### Kalıcı envanter + izleme platformu (`monitor.py` + `inventory.py`)

Düz-dosya diff'in ötesinde, **SQLite tabanlı kalıcı envanter** her host'un
**ilk/son görülme** zamanını, son önem/skor durumunu ve bir **değişiklik günlüğünü**
(yeni varlık, önem artışı, yeni canlı, yeni TLS hatası, kaybolan varlık) tutar.
`monitor.py` bir hedefi periyodik tarar, envantere işler ve **değişiklik çıkınca**
otomatik bildirim gönderir — projeyi "tarama aracı"ndan **izleme platformuna** taşır.

```bash
# Tek tur (Windows Görev Zamanlayıcı / cron için ideal)
python monitor.py --country TR --once --alert-slack https://hooks.slack.com/services/XXX

# Kendi döngüsünde, her 24 saatte bir, Turkcell operatörleri, Tor üzerinden
python monitor.py --country TR --operator turkcell --interval 86400 --tor --alert-slack ...
```

İlk turda tam tarama özeti, sonraki turlarda **yalnız değişiklik** bildirilir.
Envanter hedef (`--label`, varsayılan ülke) bazında ayrı tutulur; DB yolu
`--db` ya da `config.yaml → monitor.db`. (DB gerçek bulgu içerir → `.gitignore`'da.)

**Churn önleme (grace period):** pasif kaynaklar (crt.sh timeout, anubis 403)
ara sıra host düşürür. Bir host hemen "kayboldu" sayılmaz; ardışık
`--grace-misses` tur (varsayılan 2) görülmezse öyle işaretlenir — arada `stale`
kalır. Böylece **sahte "yeni/kaybolan varlık" alarmları** oluşmaz.

> **Eşik rehberi:** Günlük/haftalık cron taramasında `2` makuldür. **Saatlik**
> ya da kararsız pasif kaynaklarla çalışıyorsan `--grace-misses 3` churn'ü daha
> da azaltır (bir host "kayboldu" sayılmadan önce 3 ardışık kesinti gerekir).

**Retention (değişiklik günlüğü budama):** varsayılan **kapalıdır**
(`retention_days=0` → sınırsız, güvenli varsayılan). Uzun süreli izlemede olay
günlüğünü sınırlamak istersen:

```bash
# Günlük tur; 90 günden eski değişiklik olaylarını buda
python monitor.py --country TR --once --retention-days 90
```

> **DB yedek/temizlik notu:** Envanter tek bir SQLite dosyasıdır (`--db`,
> varsayılan `asm_inventory.db`); gerçek bulgu içerir ve `.gitignore`'dadır.
> Retention yalnız **olay günlüğünü** (`events`) budar — varlık kayıtları
> (`assets`: ilk/son görülme, durum) korunur. Yedek için dosyayı kopyalaman
> yeterli; WAL modunda `-wal`/`-shm` yan dosyaları da varsa birlikte kopyala
> (ya da kopyalamadan önce bağlantıları kapat).

| Bayrak | Açıklama |
|--------|----------|
| `--country` | Ülke adı veya ISO-2 (zorunlu) |
| `--operator <kelime>` | Operatör adı filtresi (ad içinde geçen kelime) |
| `--label` | Envanter etiketi (varsayılan: ülke) |
| `--db` | SQLite envanter dosyası (`config.yaml → monitor.db`) |
| `--interval <sn>` / `--once` | Döngü aralığı / tek tur (zamanlayıcı için) |
| `--grace-misses <n>` | Churn eşiği (varsayılan 2) |
| `--retention-days <n>` | Değişiklik günlüğü budama (0 = sınırsız) |
| `--tor` / `--proxy` | Anonimlik (fail-closed doğrulama) |
| `--api-docs` / `--wellknown` / `--no-shodan` | Opsiyonel adımlar |
| `--alert-slack` / `--alert-webhook` | Değişiklik bildirimi hedefi |
| `--write` | Her turda JSON/CSV/HTML çıktı da yaz |

## Anonimlik (Tor / proxy)

Kaynak IP'yi gizlemek için **tüm trafiği Tor'dan** (ya da kendi proxy'nizden)
geçirebilirsiniz. Her giriş noktası `--tor` ve `--proxy` bayraklarını destekler:

```bash
python recon.py "<sorgu>" --tor              # socks5h://127.0.0.1:9050
python auto_probe.py "<sorgu>" --tor
python check_http_live.py <girdi>.json --tor
python api_discovery.py example.com --tor
python recon_fast.py "<sorgu>" --tor
python recon.py "<sorgu>" --proxy socks5h://127.0.0.1:9150   # özel proxy (Tor Browser portu vb.)
```

> **PeeringDB istisnası:** PeeringDB bazı Tor çıkışlarını engelliyor (403).
> `config.yaml → network.peeringdb_direct_fallback: true` ise engellenince **yalnız operatör
> listesi** doğrudan çekilir (PeeringDB gerçek IP'nizi görür), tarama Tor'da kalır.
> Liste, istek sınırına takılmamak için 24 saat bellekte tutulur.
> Varsayılan `false`.

**Tam anonimlik — sızıntı yok.** Üç kanal da proxy'den geçer:
- **HTTP(S):** `requests`/`httpx` oturumları `socks5h` proxy'ye bağlanır.
- **DNS:** yerel `getaddrinfo` yerine **DoH (DNS-over-HTTPS)** kullanılır; istek
  proxy üzerinden gittiği için DNS sorguları da Tor'dan geçer, ISS/çözümleyiciye
  sızmaz. (`socks5h`'deki `h` = uzak çözümleme.)
- **Ham TLS soketi** (sertifika özeti): PySocks ile SOCKS üzerinden, `rdns=True`.

**Fail-closed doğrulama.** `--tor`/`--proxy` verildiğinde tarama başlamadan önce
`check.torproject.org` ile gerçekten anonim çıkıldığı **doğrulanır**; `IsTor`
değilse (ör. Tor kapalı) gerçek IP'niz sızmasın diye **tarama iptal edilir**.
Doğrulamayı atlamak için `--no-verify-anon` (önerilmez).

> Gereksinim: Tor'un yerelde çalışıyor olması (Tor Browser ya da `tor` servisi,
> SOCKS portu `9050`/`9150`) ve `pip install -r requirements.txt` (PySocks +
> `httpx[socks]`). Anonim modda kimlik açığa çıkmasın diye `User-Agent` jenerik
> bir tarayıcı değerine çevrilir. Varsayılanlar `config.yaml` → `network`
> altından da ayarlanabilir.

## Yapılandırma

Anahtar kelimeler, ülke eşlemesi, grup-ASN ilişkileri, skor ağırlıkları, API
keşif desenleri ve ağ/anonimlik (`network`: proxy, tor, doh_url, user_agent)
`config.yaml` ile kod değiştirmeden ayarlanır (dosya yoksa `recon_config.py`
içindeki varsayılanlar geçerlidir). Farklı yol: `RECON_CONFIG=/yol/config.yaml`.

## Mimari

| Dosya | Sorumluluk |
|-------|------------|
| `recon_config.py` / `config.yaml` | Merkezi yapılandırma (kelimeler, ülke, ASN, skor ağırlıkları) |
| `recon_common.py` | Merkezi HTTP session (retry/backoff), logging, thread-pool yardımcısı |
| `auto_probe.py` | Operatör/ASN/prefix keşfi, subdomain toplama, wildcard eleme, ASN eşleme |
| `check_http_live.py` | Eşzamanlı HTTP/HTTPS canlılık + TLS özeti + yanıt tabanlı API parmak izi |
| `api_discovery.py` | Pasif API endpoint keşfi (web arşivi / Wayback CDX; hedefe istek yok) |
| `recon_score.py` | Pasif sinyallerden risk/öncelik skorlama |
| `recon.py` | Uçtan uca pipeline + birleşik HTML dashboard (interaktif mod `-i`) |
| `recon_fast.py` | Async (httpx + dnspython) hızlı varyant |
| `recon_diff.py` | İki tarama arası fark / sürekli izleme |
| `inventory.py` | SQLite kalıcı varlık envanteri + değişiklik günlüğü |
| `monitor.py` | Zamanlı izleme: periyodik tarama + envanter + değişiklik bildirimi |
| `notify.py` | Slack / webhook bildirimleri (tarama & diff) |
| `fingerprint.py` | Teknoloji parmak izi (yönetim panelleri dahil) |
| `wellknown.py` | Well-known dosya keşfi (security.txt/robots/sitemap/llms) |
| `report.py` | Yönetici özeti (yazdırılabilir HTML/PDF) |
| `webpanel.py` | Web panel + JSON API mikroservisi (stdlib `http.server`; token auth, hız sınırı, fail-closed bind) |

## Skorlama notu

Skorlar **yalnızca dışarıdan gözlemlenebilen** sinyallere dayanır ve bir
varlığın zafiyetli olduğunu **kanıtlamaz** — hangi varlığın önce inceleneceğini
belirleyen bir önceliklendirmedir. `401/403` gibi erişim kontrolü sinyalleri
skoru düşürür. Shodan InternetDB'den gelen açık port/CVE bilgisi de **pasiftir**
(Shodan'ın geçmiş taraması); bizim tarafımızdan port taraması yapılmaz ve bu
veri anlık doğrulanmış değildir.

**Gürültü vs. gerçek yanlış yapılandırma ayrımı (telco kalibrasyonu):**
- **CORS ACAO wildcard (`*`)** → zayıf yapılandırma olarak puanlanır (`weak_cors`); belirli origin ceza değildir.
- **OIDC discovery** (`/.well-known/openid-configuration`) herkese açık **standarttır** → ciddi doküman sayılmaz, yalnız *bilgilendirme* notu düşülür (yanlış pozitif önleme). Gerçek **OpenAPI/Swagger/GraphQL** şema ifşası hâlâ ciddidir (+25).
- **Gateway/auth portalı** (APIM/Apigee/Kong) ve **API 401/403** → operatörde beklenen / doğru duruş; `score.telco` skoru düşürür.
- `developer.*`/`apiportal.*` host'ları ve arşivdeki CAMARA yolları → **inceleme adayı** (düşük güven), gerçek kanıt değil.

## Test & CI

Saf mantık (skorlama, API sınıflandırma, doküman tespiti, CAMARA, config
birleştirme, bildirim eşikleri) **ağ gerektirmeden** test edilir:

```bash
pip install -r requirements-dev.txt
pytest
```

Her `push`/PR'da GitHub Actions (`.github/workflows/ci.yml`) testleri Python
3.10–3.12 üzerinde çalıştırır.

## Lisans

**Ticari / özel mülk — Tüm hakları saklıdır.** Açık kaynak değildir; telif hakkı
sahibinin yazılı izni olmadan kullanım/kopyalama/dağıtım yasaktır. Ayrıntı: [`LICENSE`](LICENSE).
Ticari lisans veya iş birliği için telif hakkı sahibiyle iletişime geçin.
