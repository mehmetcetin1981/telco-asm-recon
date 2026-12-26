"""
Pasif gözlemlerden risk/önem skoru üretir.

ÖNEMLİ: Burada hiçbir aktif istismar yoktur. Skor yalnızca DIŞARIDAN
gözlemlenebilen sinyallere dayanır (ortam adı, HTTP durum kodu, TLS
doğrulama hatası, cleartext HTTP, açık kimlik-doğrulama portalı). Amaç,
bir saldırı yüzeyi envanterinde önce hangi varlığın inceleneceğini
önceliklendirmektir — "zafiyet kanıtı" değil, "inceleme önceliği".
"""
from __future__ import annotations

from recon_config import CONFIG

_SC = CONFIG["score"]
NONPROD = tuple(_SC["nonprod"])
AUTH = tuple(_SC["auth"])
SENSITIVE = tuple(_SC["sensitive"])
RISKY_PORTS = set(_SC.get("risky_ports", []))
W = _SC["weights"]
TELCO = _SC.get("telco", {})
SEVERITY_BANDS = [tuple(b) for b in _SC["bands"]]

# Riskli port -> kısa etiket (gerekçede okunur olsun)
_PORT_LABEL = {21: "FTP", 23: "Telnet", 135: "MSRPC", 139: "NetBIOS", 445: "SMB",
               1433: "MSSQL", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
               5900: "VNC", 5901: "VNC", 6379: "Redis", 9200: "Elasticsearch",
               11211: "Memcached", 27017: "MongoDB"}


def _shodan_signals(shodan: dict | None) -> tuple[int, list[str]]:
    """Shodan InternetDB verisinden (pasif) skor katkısı ve gerekçeler."""
    sh = shodan or {}
    add, reasons = 0, []
    risky = sorted(p for p in sh.get("ports", []) if p in RISKY_PORTS)
    if risky:
        add += W.get("shodan_risky_port", 15)
        labels = ", ".join(f"{p}/{_PORT_LABEL.get(p, '?')}" for p in risky)
        reasons.append(f"açık riskli port (Shodan): {labels}")
    vulns = sh.get("vulns", [])
    if vulns:
        add += W.get("shodan_known_cve", 25)
        shown = ", ".join(vulns[:4]) + (" …" if len(vulns) > 4 else "")
        reasons.append(f"bilinen CVE (Shodan): {shown}")
    return add, reasons


def _band(score: int) -> tuple[str, str]:
    for threshold, label, css in SEVERITY_BANDS:
        if score >= threshold:
            return label, css
    return "BİLGİ", "info"


def score_asset(sub: dict, live: dict | None, shodan: dict | None = None) -> dict:
    """
    sub   : auto_probe subdomains_analyzed kaydı
    live  : check_http_live probe_host sonucu (yoksa None)
    shodan: Shodan InternetDB özeti (yoksa None) — pasif, açık port/CVE sinyali
    Döner: {score, severity, severity_css, reasons[]}
    """
    score = 0
    reasons: list[str] = []
    host = sub.get("host", "")
    sub_part = host.split(".")[0] if "." in host else host

    live = live or {}
    https = live.get("https", {})
    http = live.get("http", {})
    https_status = https.get("status")
    http_status = http.get("status")
    is_live = isinstance(https_status, int) or isinstance(http_status, int)

    sh_add, sh_reasons = _shodan_signals(shodan)

    # --- HTTP/HTTPS canlı değil ---
    # Yine de Shodan'da açık riskli port / CVE varsa (ör. salt RDP açık) bu bir
    # bulgudur; yalnız HTTP sinyalleri uygulanmaz.
    if not is_live:
        if sh_add:
            score = min(sh_add, 100)
            label, css = _band(score)
            return {"score": score, "severity": label, "severity_css": css, "reasons": sh_reasons}
        timed_out = any(((live or {}).get(s) or {}).get("status") == "TIMEOUT" for s in ("https", "http"))
        why = ("çözülemedi/kapalı" if not sub.get("resolved_ips")
               else "yanıt yok (zaman aşımı)" if timed_out else "port kapalı")
        return {"score": 0, "severity": "BİLGİ", "severity_css": "info", "reasons": [why]}

    # Non-prod ortam internete açık + canlı
    if any(k in sub_part for k in NONPROD):
        score += W["nonprod_exposed"]
        reasons.append("non-prod ortam internete açık")

    # Açık kimlik-doğrulama / yönetim portalı
    if any(k in sub_part for k in AUTH):
        score += W["auth_portal"]
        reasons.append("auth/yönetim portalı")

    # Hassas iş fonksiyonu
    if any(k in sub_part for k in SENSITIVE):
        score += W["sensitive_fn"]
        reasons.append("hassas iş fonksiyonu (ödeme/provizyon/b2b)")

    # HTTP 200 -> içerik kimlik doğrulaması olmadan servis ediliyor olabilir
    if https_status == 200 or http_status == 200:
        score += W["status_200"]
        reasons.append("200 OK (kimlik doğrulaması görünmüyor)")
    # 401/403 -> koruma VAR (riski azaltır, bilgi amaçlı)
    elif https_status in (401, 403) or http_status in (401, 403):
        reasons.append("401/403 (erişim kontrolü mevcut)")

    # Cleartext HTTP erişilebilir (HTTPS'e zorlanmıyor)
    if isinstance(http_status, int) and http_status < 400:
        final = str(http.get("final_url", ""))
        if not final.startswith("https://"):
            score += W["cleartext_http"]
            reasons.append("cleartext HTTP (HTTPS'e yönlendirme yok)")

    # TLS doğrulama hatası (expired/self-signed/hostname mismatch)
    tls = live.get("tls") or {}
    if tls.get("verify_error"):
        score += W["tls_verify_error"]
        reasons.append(f"TLS doğrulama hatası: {tls['verify_error']}")

    # Açıkta API dokümanı/şeması ya da yönetim ucu -> tüm uç haritası / ciddi ifşa.
    # "odoo" (yalnız login tespiti) ciddi sayılmaz; o Odoo'yu sensitive_tech'ten puanlar.
    # "openid-config" (OIDC discovery) STANDART/herkese açıktır -> yanlış pozitif
    # üretmemek için CİDDİ sayılmaz; yalnız bilgilendirme olarak not düşülür.
    SERIOUS_DOCS = {"openapi", "swagger-ui", "graphql", "odoo-db-manager"}
    docs = live.get("api_docs") or []
    serious = [d for d in docs if d.get("kind") in SERIOUS_DOCS]
    if serious:
        score += W.get("api_doc_exposed", 25)
        kinds = ", ".join(sorted({d.get("kind", "") for d in serious}))
        reasons.append(f"açıkta API dokümanı/yönetim ucu ({kinds})")
    if any(d.get("kind") == "openid-config" for d in docs):
        reasons.append("OIDC discovery ucu (standart/beklenen — bilgilendirme)")

    # Zayıf CORS: ACAO wildcard (*) — kimlik bilgisiyle birleşince yetkisiz erişim riski
    api = live.get("api") or {}
    if api.get("cors") == "*":
        score += W.get("weak_cors", 15)
        note = "CORS ACAO wildcard (*) — zayıf yapılandırma"
        # Ek bağlam (skoru PATLATMAZ, yalnız açıklama):
        extra = []
        if api.get("cors_credentials"):
            extra.append("ACAC:true")
        if api.get("cors_vary_origin"):
            extra.append("Vary:Origin")
        if extra:
            note += " [" + ", ".join(extra) + "]"
        reasons.append(note)

    # CAMARA / Open Gateway: kaynağa göre ağırlık. CAMARA varlığı saldırı YÜZEYİdir;
    # çağrılmadığı (401/403/mTLS arkası) için "doğrulanmış sızıntı" sayılmaz — bu yüzden
    # ağırlıklar ÖLÇÜLÜdür. corroborated > live_observed > archive_only (bilgilendirme).
    cam = live.get("camara") or {}
    fams = cam.get("families") or []
    src = cam.get("source")
    if fams and src == "corroborated":
        score += TELCO.get("camara_corroborated", 10)
        reasons.append(f"CAMARA (doğrulanmış/eşleşen: {', '.join(fams)})")
    elif fams and src == "live_observed":
        score += TELCO.get("camara_live", 5)
        reasons.append(f"CAMARA (canlı gözlem: {', '.join(fams)})")
    elif fams and src == "archive_only":
        reasons.append(f"CAMARA (arşiv-only, inceleme adayı: {', '.join(fams)})")
    elif cam.get("portal"):
        reasons.append("geliştirici/Open Gateway portalı (inceleme adayı)")

    # Açıkta yönetim/altyapı paneli (teknoloji parmak izi)
    sens_tech = [t.get("name") for t in (live.get("tech") or []) if t.get("sensitive")]
    if sens_tech:
        score += W.get("sensitive_tech", 20)
        reasons.append(f"açıkta yönetim/altyapı paneli: {', '.join(sens_tech)}")

    # Ana ASN dışında (gölge BT / yanlış konumlanmış varlık sinyali)
    if sub.get("resolved_ips") and not sub.get("in_primary_asn") and not sub.get("in_related_asn"):
        score += W["shadow_it"]
        reasons.append("ana/grup ASN dışında (3. taraf/gölge BT)")

    # Shodan InternetDB (pasif): açık riskli port / bilinen CVE
    score += sh_add
    reasons.extend(sh_reasons)

    # --- Telekoma özgü kalibrasyon (yalnız live.api varsa) ---
    # Operatörde gateway/auth beklenen; auth'lu API doğru duruştur → indirim.
    api = live.get("api") or {}
    status = https_status if isinstance(https_status, int) else http_status
    if api.get("gateway") and any("auth/yönetim" in r for r in reasons):
        d = TELCO.get("gateway_auth_discount", 0)
        if d:
            score -= d
            reasons.append(f"bilinen API gateway ({api['gateway']}) — beklenen, −{d}")
    if api.get("verdict") == "API" and status in (401, 403):
        d = TELCO.get("api_auth_present_discount", 0)
        if d:
            score -= d
            reasons.append(f"API auth mevcut (401/403, iyi duruş) — −{d}")

    score = max(0, min(score, 100))
    label, css = _band(score)
    return {"score": score, "severity": label, "severity_css": css, "reasons": reasons}
