# Telekom Operatörlerinde Saldırı Yüzeyi: Pasif OSINT ile Dışarıdan Görünüm

> Bir telekom operatörünün internete bakan yüzü, kurum içinde sanılandan çok daha
> geniştir. Bu yazıda, **hiçbir istismar (exploit) kullanmadan**, yalnızca halka
> açık kayıtlardan ve standart protokol davranışlarından yola çıkarak bu yüzeyin
> nasıl haritalandığını ve risklerin nasıl önceliklendirildiğini anlatıyorum.
> Yöntemi açık kaynak bir araçla uyguladım: **[telco-asm-recon](https://github.com/mehmetcetin1981/telco-asm-recon)**.

---

## Neden telekom?

Telekom operatörleri; mobil, sabit, kurumsal, IoT, ödeme ve bayi/iş-ortağı
sistemlerini aynı anda işletir. Onlarca iştirak, binlerce IP prefix'i ve yıllar
içinde birikmiş sayısız alt alan adı (subdomain) vardır. Bu büyüklük, klasik bir
sorunu doğurur: **kurumun kendi envanterinde olmayan ama internete açık varlıklar.**
Unutulmuş bir `test` ortamı, yanlış konumlanmış bir `oauth` portalı veya süresi
geçmiş bir sertifika — hepsi dışarıdan görülebilir.

Saldırı Yüzeyi Yönetimi (ASM), tam da bu "dışarıdan görünümü" savunan tarafın
gözüyle sürekli ölçmektir.

## Temel ilke: pasif ve etik

Bütün metodoloji tek bir kurala dayanır: **yalnızca gözlemle, müdahale etme.**

- Zafiyet istismarı, kaba kuvvet, dizin tarama veya DoS **yoktur.**
- Veriler halka açık kaynaklardan gelir (PeeringDB, RIPEstat, Sertifika
  Şeffaflığı günlükleri, pasif DNS).
- Canlılık kontrolü, bir tarayıcının yapacağından fazlasını yapmaz: tek bir
  `HEAD`/`GET` ve TLS el sıkışması.

Bu sınır hem yasal hem de pratik bir zorunluluktur: sadece **yetkili olduğunuz**
(sahibi olduğunuz ya da yazılı kapsamdaki) varlıklarda çalışın ve bulguları
**sorumlu ifşa** ile ilgili kuruma iletin.

## Metodoloji: altı adımda dışarıdan haritalama

### 1) Operatörden ASN'e
PeeringDB'de ülke bazlı arama bir incelik barındırır: `/net` nesnesinde ülke
alanı yoktur, bu yüzden `?country=` filtresi sessizce **yoksayılır**. Doğru yol
önce kuruluşları (`/org?country=XX`), sonra onların ağlarını
(`/net?org_id__in=...`) çekmektir. Çıktı: operatörün otonom sistem numaraları (ASN).

### 2) ASN'den IP alanına
Her ASN için RIPEstat'tan **duyurulan prefix'ler** alınır. Bu, "bu IP gerçekten
operatöre mi ait?" sorusunun cevabıdır ve ileride sahiplik sınıflandırmasının
temelini oluşturur.

### 3) Pasif subdomain toplama (çok kaynaklı)
Tek bir kaynak asla yeterli değildir. Sertifika Şeffaflığı (crt.sh), pasif DNS
servisleri ve benzeri kaynaklar **paralel** ve **hata-izole** şekilde sorgulanır:
biri limite takılsa ya da 403 dönse, diğerleri çalışmaya devam eder. Sonuçlar
birleştirilip tekilleştirilir.

### 4) Wildcard DNS eleme — güvenilirliğin bel kemiği
Pek çok domain, var olmayan her alt alan adını tek bir IP'ye çözer (wildcard
DNS). Bunu görmezden gelen bir araç, **yüzlerce sahte-pozitif** üretir ve tüm
raporu çürütür. Çözüm basittir: rastgele, kesinlikle var olmayan birkaç alt alan
adı çözümlenir; dönen IP'ler "wildcard havuzu" sayılır ve yalnızca bu havuza
düşen hostlar işaretlenip ayıklanır.

### 5) Sahiplik sınıflandırması
Çözülen her IP, adım 2'deki prefix'lerle eşlenir:
- **ANA-ASN** — doğrudan operatörün alanında,
- **GRUP-ASN** — iştirak/altyapı ASN'inde (yapılandırmayla tanımlanır),
- **DIŞ/CDN** — üçüncü tarafta.

"DIŞ" kümesi özellikle kıymetlidir: operatör markasını taşıyan ama operatörün IP
alanında olmayan varlıklar, çoğu zaman **gölge BT** (shadow IT) sinyalidir.

### 6) Canlılık, TLS ve önceliklendirme
Çözülen hostlara eşzamanlı `HEAD`/`GET` atılır; durum kodu, `Server` başlığı,
sayfa başlığı ve **TLS sertifika özeti** (CN, issuer, bitiş tarihi, doğrulama
hatası) toplanır. Küçük bir ayrıntı: Python'da doğrulamasız bağlantıda
`getpeercert()` boş döner; bu yüzden önce doğrulamalı bağlanıp tam sertifikayı
almak, başarısız olunca (expired/self-signed) sürümü ve hatayı kaydetmek gerekir.

## Riskten çok "inceleme önceliği"

Dışarıdan görülen sinyaller bir varlığın **zafiyetli olduğunu kanıtlamaz** —
hangisine önce bakılacağını söyler. Araç, tamamen pasif gözlemlerden 0–100 arası
bir skor üretir:

| Sinyal | Neden önemli |
|--------|--------------|
| `dev/test/staging` ortam internete açık ve canlı | Üretim-dışı sistemler çoğu zaman daha zayıf yapılandırılır |
| `200 OK` (kimlik doğrulaması görünmüyor) | İçerik doğrudan servis ediliyor olabilir |
| Cleartext HTTP, HTTPS'e yönlendirilmiyor | Trafik şifresiz |
| TLS doğrulama hatası (expired/self-signed) | Bakımsızlık ve güven zinciri sorunu |
| Açık `oauth/sso/admin/portal` | Kimlik ve yönetim yüzeyi |
| Ana/grup ASN dışında | Gölge BT / sahiplik belirsizliği |

Önemli bir denge: **`401/403` dönen bir uç skoru düşürür.** Çünkü bu, erişim
kontrolünün *çalıştığının* kanıtıdır. Savunmacı bir araç, iyi haberi de
ödüllendirmelidir.

## Tekil tarama değil, sürekli izleme

Saldırı yüzeyi durağan değildir; her yeni dağıtımla değişir. Bu yüzden araç iki
tarama çıktısını karşılaştıran bir **diff** modu içerir. Haftalık bir tarama
döngüsünde asıl değerli olan tek bir soruya cevap verir:

> *Geçen haftadan bu yana internete yeni ne açıldı?*

Yeni görünen bir `staging` ucu, önem seviyesi yükselen bir varlık ya da yeni
beliren bir TLS hatası — sürekli ASM'nin özü budur.

## Mühendislik notları

- **Minimal bağımlılık, eşzamanlılık.** Senkron sürüm yalnız `requests` ile
  çalışır; büyük hedefler için async varyant `httpx` + `dnspython` kullanır.
  Pratikte onlarca hostu dakikalar yerine saniyeler içinde yoklar.
- **Yapılandırılabilirlik.** Anahtar kelimeler, ülke eşlemesi, grup-ASN
  ilişkileri ve skor ağırlıkları `config.yaml` ile kod değiştirmeden ayarlanır.
- **Dayanıklılık.** Merkezi HTTP oturumu 429/5xx için otomatik geri-çekilme
  (backoff) yapar; kaynaklar birbirinden izole çalışır.

## Sorumlu kullanım

Bu araç ve yöntem yalnızca **yetkili** keşif içindir. Hiçbir aşamada istismar,
kimlik bilgisi toplama ya da hizmet kesintisi yoktur. Bir bulguyu paylaşmadan
önce ilgili kuruma sorumlu ifşa süreciyle iletin; yayınlarken operatöre özel
tanımlayıcı ayrıntıları gizleyin. Keşif çıktıları gerçek hedef bilgisi
içerebileceğinden sürüm kontrolüne dahil edilmez.

---

## Kapanış

İyi savunma, saldırganın gördüğünü *önce* görmekle başlar. Pasif OSINT, bunu
hiçbir sisteme dokunmadan, tamamen etik sınırlar içinde yapmayı mümkün kılar.
Kod, metodoloji ve örnek rapor şablonları açık:
**[github.com/mehmetcetin1981/telco-asm-recon](https://github.com/mehmetcetin1981/telco-asm-recon)**

*Geri bildirim ve katkılara açığım.*
