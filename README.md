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
- **Çıktı** — JSON + CSV (Excel-uyumlu) + bağımsız HTML dashboard.

## Kurulum

```bash
pip install -r requirements.txt
```

Python 3.10+ gerekir. Temel keşif yalnızca `requests` ile çalışır; hızlı async
varyant (`recon_fast.py`) `httpx` ve `dnspython` kullanır.

## Kullanım

### Web panel (tarayıcıdan)

Tek komutla, ek bağımlılık olmadan (yalnız stdlib) yerel bir panel açılır:

```bash
python webpanel.py          # http://127.0.0.1:8765
```

Tarayıcıda: ülke gir → operatörleri getir → listeden seç → **Taramayı başlat**.
Canlı log akışı, bitince KPI'lı dashboard ve JSON/CSV/HTML indirme bağlantıları.

> **Güvenlik:** Sunucu yalnızca `127.0.0.1`'e bağlanır (ağa açık değildir) ve
> yalnız `recon_*.{json,csv,html}` dosyalarını sunar (path-traversal engellenir).
> Bir keşif aracıdır; paylaşılan/erişime açık bir makinede çalıştırmayın.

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

### Sürekli izleme (diff)

Aynı hedefi düzenli aralıklarla tara (ör. haftalık, cron/Zamanlayıcı ile), sonra
eski ve yeni çıktıları karşılaştır — iki tarama arasında **yeni açılan uçlar**,
önem artışları ve yeni TLS hataları raporlanır:

```bash
python recon_diff.py recon_<sorgu>_hafta1.json recon_<sorgu>_hafta2.json --html diff.html
```

## Yapılandırma

Anahtar kelimeler, ülke eşlemesi, grup-ASN ilişkileri ve skor ağırlıkları
`config.yaml` ile kod değiştirmeden ayarlanır (dosya yoksa `recon_config.py`
içindeki varsayılanlar geçerlidir). Farklı yol: `RECON_CONFIG=/yol/config.yaml`.

## Mimari

| Dosya | Sorumluluk |
|-------|------------|
| `recon_config.py` / `config.yaml` | Merkezi yapılandırma (kelimeler, ülke, ASN, skor ağırlıkları) |
| `recon_common.py` | Merkezi HTTP session (retry/backoff), logging, thread-pool yardımcısı |
| `auto_probe.py` | Operatör/ASN/prefix keşfi, subdomain toplama, wildcard eleme, ASN eşleme |
| `check_http_live.py` | Eşzamanlı HTTP/HTTPS canlılık + TLS sertifika özeti |
| `recon_score.py` | Pasif sinyallerden risk/öncelik skorlama |
| `recon.py` | Uçtan uca pipeline + birleşik HTML dashboard (interaktif mod `-i`) |
| `recon_fast.py` | Async (httpx + dnspython) hızlı varyant |
| `recon_diff.py` | İki tarama arası fark / sürekli izleme |
| `webpanel.py` | Yerel web panel (stdlib `http.server`, `127.0.0.1`) |

## Skorlama notu

Skorlar **yalnızca dışarıdan gözlemlenebilen** sinyallere dayanır ve bir
varlığın zafiyetli olduğunu **kanıtlamaz** — hangi varlığın önce inceleneceğini
belirleyen bir önceliklendirmedir. `401/403` gibi erişim kontrolü sinyalleri
skoru düşürür.

## Lisans

MIT
