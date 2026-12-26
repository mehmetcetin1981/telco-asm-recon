"""
Güvenlik bulguları ve sorumlu ifşa TASLAĞI.

Bulgular yalnız taramada zaten toplanan yanıtlardan türetilir; ek istek, istismar,
parola denemesi YOKTUR. Her bulgunun güven düzeyi vardır:
  doğrulandı — yanıtta doğrudan görüldü
  olası      — sürüm/parmak izi/üçüncü taraf verisinden çıkarım (yanlış alarm olabilir)

Bu modül e-posta GÖNDERMEZ; yalnız kullanıcının okuyup kendisinin göndereceği metni üretir.
"""
from __future__ import annotations

import re
import shlex
import ssl
import time
from urllib.parse import urlparse

SURE, MAYBE = "doğrulandı", "olası"
SEV_ORDER = {"YÜKSEK": 0, "ORTA": 1, "DÜŞÜK": 2, "BİLGİ": 3}

# tür -> (önem, (TR başlık, TR öneri), (EN başlık, EN öneri))
KINDS: dict[str, tuple[str, tuple[str, str], tuple[str, str]]] = {
    "odoo_db_manager": ("YÜKSEK",
        ("Veritabanı yönetim sayfası internete açık", "Sayfayı yalnız iç ağ/VPN'e açın veya kapatın (list_db = False)."),
        ("Database manager page exposed to the internet", "Restrict it to an internal network/VPN or disable it (list_db = False).")),
    "cleartext_login": ("ORTA",
        ("Giriş formu şifresiz HTTP üzerinden sunuluyor", "Giriş sayfasını yalnız HTTPS'ten sunun, HTTP'yi HTTPS'e yönlendirin."),
        ("Login form served over unencrypted HTTP", "Serve the login page over HTTPS only and redirect HTTP to HTTPS.")),
    "tls_expired": ("ORTA",
        ("TLS sertifikasının süresi dolmuş", "Sertifikayı yenileyin ve otomatik yenileme kurun."),
        ("Expired TLS certificate", "Renew the certificate and automate renewal.")),
    "api_docs": ("ORTA",
        ("API dokümanı/şeması herkese açık", "Bilinçli olarak yayımlanmadıysa erişimi kısıtlayın."),
        ("API documentation/schema publicly accessible", "Restrict access unless it is published intentionally.")),
    "admin_panel": ("ORTA",
        ("Yönetim paneli internetten erişilebilir görünüyor", "Paneli VPN veya IP kısıtlaması arkasına alın."),
        ("Administration panel appears reachable from the internet", "Place the panel behind a VPN or an IP allow-list.")),
    "outdated": ("ORTA",
        ("Destek süresi dolmuş yazılım sürümü olabilir", "Sürümü ve yama durumunu doğrulayın, desteklenen sürüme geçin."),
        ("Software version may be out of support", "Verify version and patch level; move to a supported release.")),
    "known_cve": ("ORTA",
        ("Shodan bu IP için bilinen CVE listeliyor", "Listelenen CVE'lerin sizde geçerli olup olmadığını doğrulayın."),
        ("Shodan lists known CVEs for this IP", "Verify whether the listed CVEs apply to your system.")),
    "risky_port": ("ORTA",
        ("Riskli servis portu internete açık olabilir", "Portu güvenlik duvarında kapatın veya kısıtlayın."),
        ("Risky service port may be open to the internet", "Close or restrict the port at the firewall.")),
    "dir_listing": ("DÜŞÜK",
        ("Dizin listeleme açık", "Web sunucusunda dizin listelemeyi kapatın (Apache: Options -Indexes)."),
        ("Directory listing enabled", "Disable directory listing on the web server (Apache: Options -Indexes).")),
    "tls_invalid": ("DÜŞÜK",
        ("TLS sertifikası doğrulanamıyor", "Alan adıyla eşleşen, geçerli zincirli bir sertifika kullanın."),
        ("TLS certificate fails validation", "Use a certificate that matches the hostname with a complete chain.")),
    "tls_expiring": ("DÜŞÜK",
        ("TLS sertifikasının süresi 14 günden kısa sürede doluyor", "Sertifikayı yenileyin."),
        ("TLS certificate expires in less than 14 days", "Renew the certificate.")),
    "cleartext_http": ("DÜŞÜK",
        ("HTTP, HTTPS'e yönlendirilmiyor", "HTTP isteklerini HTTPS'e yönlendirin."),
        ("HTTP is not redirected to HTTPS", "Redirect HTTP requests to HTTPS.")),
    "missing_headers": ("BİLGİ",
        ("Önerilen güvenlik başlıkları eksik", "Uygun olan başlıkları ekleyin."),
        ("Recommended security headers missing", "Add the headers that apply to your site.")),
}

# Olası kötüye kullanım senaryosu (TR, EN): riski anlatır; adım/komut/istismar tarifi vermez.
RISK: dict[str, tuple[str, str]] = {
    "odoo_db_manager": ("Zayıf bir ana parola varsa saldırgan veritabanının kopyasını alabilir veya silebilir.",
        "With a weak master password, an attacker could copy or delete the database."),
    "cleartext_login": ("Aynı ağdaki veya yol üzerindeki biri kullanıcı adı ve parolayı okuyabilir, sayfayı değiştirebilir.",
        "Someone on the same network or on the path could read credentials or alter the page."),
    "tls_expired": ("Kullanıcılar uyarıyı geçmeye alışır; araya giren biri sahte sertifikayla fark edilmeden trafiği okuyabilir.",
        "Users get used to bypassing warnings, so an interceptor with a fake certificate may go unnoticed."),
    "tls_invalid": ("Kullanıcı gerçek siteyi sahtesinden ayıramaz; araya girme saldırısı kolaylaşır.",
        "Users cannot tell the real site from a fake one, which makes interception easier."),
    "tls_expiring": ("Yenilenmezse hizmet kesintisi ve güvenlik uyarıları oluşur.",
        "If not renewed, it will cause outages and security warnings."),
    "api_docs": ("Saldırgan tüm uçları ve parametreleri görerek yetki kontrolü zayıf olanları hedefleyebilir.",
        "An attacker can see all endpoints and parameters and target those with weak access control."),
    "admin_panel": ("Çalınmış veya tahmin edilen bir parola ya da yamalanmamış bir açık yönetim erişimi sağlayabilir.",
        "A stolen or guessed password, or an unpatched flaw, could give administrative access."),
    "outdated": ("Yama yoksa herkesçe bilinen açıklar otomatik araçlarla hedef alınabilir.",
        "If unpatched, publicly known flaws can be targeted with automated tools."),
    "known_cve": ("CVE sisteminizde geçerliyse, hakkındaki açık bilgiler kullanılarak hedef alınabilir.",
        "If a CVE applies to your system, public information about it could be used to target it."),
    "risky_port": ("Servis parola denemelerine ve servise özgü açıklara maruz kalır; veri sızıntısına yol açabilir.",
        "The service is exposed to password guessing and service-specific flaws, possibly leaking data."),
    "dir_listing": ("Unutulmuş yedek, ayar veya yükleme dosyaları kolayca bulunabilir ve sonraki adımlar için bilgi verir.",
        "Forgotten backup, configuration or upload files are easy to find and reveal useful information."),
    "cleartext_http": ("Yol üzerindeki biri içeriği okuyabilir, değiştirebilir veya kullanıcıyı sahte sayfaya yönlendirebilir.",
        "Someone on the path could read or alter content, or redirect users to a fake page."),
    "missing_headers": ("Tek başına açık değildir; başka bir hata varsa (XSS, clickjacking) etkisini artırır.",
        "Not a flaw by itself, but it increases the impact of other issues (XSS, clickjacking)."),
}

# Kurumun KENDİ sisteminde sorunu görmesi için zararsız kontrol komutu ({url}/{host}) ve
# örnek düzeltme. Bilinçli olarak istismar (PoC) kodu İÇERMEZ: yalnız okuma yapılır.
HOWTO: dict[str, tuple[str, str]] = {
    "odoo_db_manager": ("curl -sI {url}", "# odoo.conf\nlist_db = False"),
    "cleartext_login": ("curl -s {url} | grep -i 'type=.password'",
                        "# nginx (port 80)\nreturn 301 https://$host$request_uri;"),
    "tls_expired": ("openssl s_client -connect {host}:443 -servername {host} </dev/null 2>/dev/null "
                    "| openssl x509 -noout -dates", "certbot renew   # Let's Encrypt"),
    "tls_expiring": ("openssl s_client -connect {host}:443 -servername {host} </dev/null 2>/dev/null "
                     "| openssl x509 -noout -dates", "certbot renew   # Let's Encrypt"),
    "tls_invalid": ("openssl s_client -connect {host}:443 -servername {host} -verify_hostname {host} "
                    "</dev/null 2>/dev/null | grep -i verif",
                    "# nginx\nssl_certificate /path/fullchain.pem;"),
    "api_docs": ("curl -sI {url}", "# nginx\nlocation = {path} {{ allow 10.0.0.0/8; deny all; }}"),
    "admin_panel": ("curl -sI {url}", "# nginx\nlocation / {{ allow 10.0.0.0/8; deny all; }}"),
    "outdated": ("curl -sI {url} | grep -iE '^(server|x-powered-by)'",
                 "# Debian/Ubuntu\napt update && apt list --upgradable"),
    "known_cve": ("curl -s https://internetdb.shodan.io/{ip}", ""),
    "risky_port": ("nmap -Pn -p {ports} {ip}   # yalnız kendi sisteminizde / on your own system only",
                   "# ufw\nufw deny {port}/tcp"),
    "dir_listing": ("curl -s {url} | grep -i '<title>Index of'", "# Apache\nOptions -Indexes\n# nginx\nautoindex off;"),
    "cleartext_http": ("curl -sI {url}", "# nginx (port 80)\nreturn 301 https://$host$request_uri;"),
    "missing_headers": ("curl -sI {url}",
                        "# nginx\nadd_header Strict-Transport-Security \"max-age=31536000\" always;\n"
                        "add_header X-Content-Type-Options \"nosniff\" always;\n"
                        "add_header X-Frame-Options \"SAMEORIGIN\" always;"),
}
_HOST_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_.\-]{0,251}[a-z0-9])?$", re.I)


def howto(kind: str, host: str, url: str = "", ip: str = "", ports: list[int] | None = None) -> dict:
    """{check, example}: kopyalanıp çalıştırılabilir; hedeften gelen değerler kabuk için güvenli."""
    if not _HOST_RE.match(host or ""):
        return {"check": "", "example": ""}
    if urlparse(url).scheme not in ("http", "https") or re.search(r"[\s\x00-\x1f]", url):
        url = f"https://{host}/"
    path = urlparse(url).path or "/"
    if not re.fullmatch(r"[\w./\-]+", path):
        path = "/"
    check, example = HOWTO[kind]
    if ("{ip}" in check) and not ip:
        check = ""
    ports = ports or []
    vals = {"host": host, "url": shlex.quote(url), "path": path, "ip": ip,
            "ports": ",".join(map(str, ports)), "port": ports[0] if ports else ""}
    return {"check": check.format(**vals), "example": example.format(**vals)}


SECURITY_HEADERS = ("strict-transport-security", "content-security-policy",
                    "x-frame-options", "x-content-type-options")

# Kesin bilinen destek sonları. Dağıtımlar yamayı geri taşıyabildiği için hep "olası".
_UBUNTU_APACHE = {"2.4.7": "14.04", "2.4.18": "16.04", "2.4.29": "18.04", "2.4.41": "20.04"}
_RISKY_PORTS = {21: "FTP", 23: "Telnet", 135: "MSRPC", 139: "NetBIOS", 445: "SMB", 1433: "MSSQL",
                3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
                9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB"}


def _clean(value, limit: int = 160) -> str:
    """Hedeften gelen metin: kontrol karakteri/satır sonu ayıklanır, kısaltılır."""
    return re.sub(r"[\x00-\x1f\x7f\u2028\u2029]+", " ", str(value or "")).strip()[:limit]


def _ver(text: str) -> tuple[int, ...]:
    return tuple(int(x) for x in text.split("."))


def outdated_software(banner: str) -> str | None:
    """Server/X-Powered-By metninde destek süresi dolmuş sürüm varsa açıklaması."""
    b = _clean(banner, 200)
    m = re.search(r"Apache/(\d+\.\d+\.\d+)", b)
    if m:
        if _ver(m[1]) < (2, 4):
            return f"{b} (Apache 2.2 ve öncesi / Apache 2.2 or older)"
        if "ubuntu" in b.lower() and m[1] in _UBUNTU_APACHE:
            return f"{b} (Ubuntu {_UBUNTU_APACHE[m[1]]})"
    m = re.search(r"PHP/(\d+\.\d+)", b)
    if m and _ver(m[1]) < (8, 2):
        return b
    m = re.search(r"Microsoft-IIS/(\d+\.\d+)", b)
    if m and _ver(m[1]) < (10, 0):
        return b
    m = re.search(r"OpenSSL/(\d+\.\d+)", b)
    if m and _ver(m[1]) < (3, 0):
        return b
    return None


def detect(asset: dict, now: float | None = None) -> list[dict]:
    """Tek varlığın (build_slim_assets biçimi) bulguları: [{kind, severity, confidence, evidence}]"""
    now = time.time() if now is None else now
    live = asset.get("live") or {}
    https, http = live.get("https") or {}, live.get("http") or {}
    out: list[dict] = []

    host = str(asset.get("host") or "")
    main_url = _clean(https.get("final_url") or http.get("final_url") or f"https://{host}/", 300)
    ip = next((i for i in asset.get("resolved_ips") or [] if re.fullmatch(r"[0-9a-fA-F:.]+", str(i))), "")

    def add(kind, confidence, evidence, url="", ports=None):
        url = _clean(url or main_url, 300)
        out.append({"kind": kind, "severity": KINDS[kind][0], "title": KINDS[kind][1][0],
                    "fix": KINDS[kind][1][1], "risk": RISK[kind][0], "confidence": confidence,
                    "evidence": _clean(evidence, 300), "url": url,
                    **howto(kind, host, url, ip, ports)})

    def ok(r):
        return isinstance(r.get("status"), int)

    for r in (https, http):
        if r.get("status") == 200 and re.match(r"index of /", _clean(r.get("title")), re.I):
            add("dir_listing", SURE, f"{r.get('final_url')} — \"{_clean(r.get('title'), 60)}\"",
                url=r.get("final_url", ""))
            break

    if ok(http) and http["status"] < 400 and str(http.get("final_url", "")).startswith("http://"):
        if http.get("password_field"):
            add("cleartext_login", SURE, http["final_url"], url=http["final_url"])
        else:
            add("cleartext_http", SURE, f"{http['final_url']} (HTTP {http['status']})", url=http["final_url"])

    tls = live.get("tls") or {}
    err = _clean(tls.get("verify_error"))
    if err:
        add("tls_expired" if "expired" in err.lower() else "tls_invalid", SURE, err)
    elif tls.get("not_after"):
        try:
            if 0 < ssl.cert_time_to_seconds(tls["not_after"]) - now < 14 * 86400:
                add("tls_expiring", SURE, tls["not_after"])
        except ValueError:
            pass

    seen = set()
    for r in (https, http):
        for banner in (r.get("server"), (r.get("signals") or {}).get("x-powered-by")):
            why = outdated_software(banner or "")
            if why and why not in seen:
                seen.add(why)
    if seen:
        add("outdated", MAYBE, "; ".join(sorted(seen)))

    docs = live.get("api_docs") or []
    for kind, kinds in (("odoo_db_manager", {"odoo-db-manager"}),
                        ("api_docs", {"openapi", "swagger-ui", "graphql"})):
        urls = [d.get("url", "") for d in docs if d.get("kind") in kinds]
        if urls:
            add(kind, SURE, ", ".join(urls[:3]), url=urls[0])

    panels = [t.get("name", "") for t in live.get("tech") or [] if t.get("sensitive")]
    if panels:
        add("admin_panel", MAYBE, ", ".join(panels))

    # Yalnız yeni taramalarda kaydedilir; alan yoksa "eksik" DENMEZ.
    if https.get("status") == 200 and isinstance(https.get("security_headers"), list) \
            and "html" in str(https.get("content_type", "")).lower():
        missing = [h for h in SECURITY_HEADERS if h not in https["security_headers"]]
        if missing:
            add("missing_headers", SURE, ", ".join(missing))

    # CDN/3. taraf IP'si başkalarıyla paylaşılır; Shodan verisi bu kuruma yüklenmez.
    shodan = asset.get("shodan") or {}
    if asset.get("classification") in ("ANA-ASN", "GRUP-ASN"):
        if shodan.get("vulns"):
            v = shodan["vulns"]
            add("known_cve", MAYBE, ", ".join(v[:8]) + (f" (+{len(v) - 8})" if len(v) > 8 else ""))
        ports = [p for p in shodan.get("ports") or [] if p in _RISKY_PORTS]
        if ports:
            add("risky_port", MAYBE, ", ".join(f"{p}/{_RISKY_PORTS[p]}" for p in sorted(ports)),
                ports=sorted(ports))
    out.sort(key=lambda f: SEV_ORDER[f["severity"]])
    return out


# --------------------------------------------------------------------------- #
# Kurum gruplama ve iletişim adresi
# --------------------------------------------------------------------------- #
_SLD = {"com", "net", "org", "gov", "edu", "co", "ac", "gob", "gouv", "mil", "bel", "gen", "web",
        "info", "av", "dr", "pol", "k12", "tel", "biz", "name", "bbs", "kep", "or", "ne", "go",
        "ltd", "plc", "sch", "nom", "id", "in", "firm"}


def registrable_domain(host: str) -> str:
    """Kurumu ayıran alan adı: a.b.example.com.tr -> example.com.tr."""
    p = host.lower().rstrip(".").split(".")
    n = 3 if len(p) >= 3 and len(p[-1]) == 2 and p[-2] in _SLD else 2
    return ".".join(p[-n:])


_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]{1,64}@(?:[A-Za-z0-9\-]{1,63}\.)+[A-Za-z]{2,24}$")


def valid_email(value: str) -> bool:
    return bool(_EMAIL_RE.match(value or ""))


def security_contacts(asset: dict) -> list[dict]:
    """security.txt'teki iletişim noktaları: [{value, type: email|url, source}]"""
    sec = ((asset.get("live") or {}).get("wellknown") or {}).get("security") or {}
    out = []
    for raw in sec.get("contact") or []:
        v = _clean(raw, 300)
        if v.lower().startswith("mailto:"):
            v = v[7:]
        src = f"security.txt ({asset.get('host')})"
        if valid_email(v):
            out.append({"value": v, "type": "email", "source": src})
        elif urlparse(v).scheme == "https" and urlparse(v).hostname:
            out.append({"value": v, "type": "url", "source": src})
    return out


# --------------------------------------------------------------------------- #
# Taslak
# --------------------------------------------------------------------------- #
_CONF_EN = {SURE: "confirmed", MAYBE: "possible - please verify"}
_SEV_EN = {"YÜKSEK": "HIGH", "ORTA": "MEDIUM", "DÜŞÜK": "LOW", "BİLGİ": "INFO"}


def _steps(f: dict, fix: str, where: str, abuse: str, risk: str, verify: str, how: str, example: str) -> list[str]:
    out = [f"   {where}: {f['url']}"] if f.get("url") else []
    out.append(f"   {abuse}: {risk}")
    if f.get("check"):
        out += [f"   {verify}:", f"       {f['check']}"]
    out.append(f"   {how}: {fix}")
    if f.get("example"):
        out += [f"   {example}:"] + [f"       {x}" for x in f["example"].split("\n")]
    return out


def build_draft(domain: str, items: list[dict], lang: str = "en") -> dict:
    """items: detect() çıktısı + host, seen. Döner {subject, body}. Gönderim YAPMAZ."""
    tr = lang == "tr"
    items = sorted(items, key=lambda f: (SEV_ORDER[f["severity"]], f["host"], f["kind"]))
    lines = []
    for i, f in enumerate(items, 1):
        title, fix = KINDS[f["kind"]][1 if tr else 2]
        seen = _clean(f.get("seen"), 16).replace("T", " ") + " UTC"
        if tr:
            lines += [f"{i}. {title}", f"   Sistem: {f['host']}", f"   Önem: {f['severity']} | Güven: {f['confidence']}",
                      f"   Gözlem: {f['evidence']}", f"   Tarih: {seen}"] + _steps(f, fix, "Nerede", "Nasıl kötüye kullanılabilir",
                                                      RISK[f["kind"]][0], "Nasıl görürsünüz", "Nasıl kapatılır", "Örnek ayar") + [""]
        else:
            lines += [f"{i}. {title}", f"   System: {f['host']}",
                      f"   Severity: {_SEV_EN[f['severity']]} | Confidence: {_CONF_EN[f['confidence']]}",
                      f"   Observation: {f['evidence']}", f"   Seen: {seen}"] + _steps(f, fix, "Where", "How it could be abused",
                                                      RISK[f["kind"]][1], "How to verify", "How to fix", "Example") + [""]
    if tr:
        subject = f"Güvenlik bildirimi: {domain} ({len(items)} bulgu)"
        head = ["Merhaba,", "", f"{domain} alan adına ait, internetten görülebilen sistemlerde aşağıdaki",
                "noktaları fark ettim ve bilginize sunmak istedim.", ""]
        tail = ["Kontrol komutları yalnız okuma yapar; örnek ayarları kendi ortamınıza uyarlayın.",
                "Bulgular yalnız dışarıdan görülebilen yanıtlara dayanır; açıklar kullanılmaya",
                "çalışılmamış, parola denenmemiştir. \"Olası\" işaretli bulgular yanlış alarm olabilir.",
                "", "Bu mesaj doğru birime ulaşmadıysa ilgili ekibe iletmenizi rica ederim.",
                "", "Saygılarımla,", "[Adınız / iletişim bilginiz]"]
    else:
        subject = f"Security notice: {domain} ({len(items)} finding{'s' if len(items) != 1 else ''})"
        head = ["Hello,", "", f"I noticed the following points on internet-facing systems under {domain}",
                "and would like to bring them to your attention.", ""]
        tail = ["The verification commands are read-only; adapt the example settings to your setup.",
                "These observations are based only on externally visible responses. No exploitation",
                "or password guessing was attempted. Items marked \"possible\" may be false positives.",
                "", "If this did not reach the right team, please forward it to your security contact.",
                "", "Kind regards,", "[Your name / contact details]"]
    return {"subject": subject, "body": "\n".join(head + lines + tail)}
