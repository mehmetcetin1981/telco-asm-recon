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
W = _SC["weights"]
SEVERITY_BANDS = [tuple(b) for b in _SC["bands"]]


def _band(score: int) -> tuple[str, str]:
    for threshold, label, css in SEVERITY_BANDS:
        if score >= threshold:
            return label, css
    return "BİLGİ", "info"


def score_asset(sub: dict, live: dict | None) -> dict:
    """
    sub : auto_probe subdomains_analyzed kaydı
    live: check_http_live probe_host sonucu (yoksa None)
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

    # --- Sadece canlı varlıklar anlamlı risk taşır ---
    if not is_live:
        return {"score": 0, "severity": "BİLGİ", "severity_css": "info",
                "reasons": ["çözülemedi/kapalı"] if not sub.get("resolved_ips") else ["port kapalı"]}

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

    # Açıkta API dokümanı/şeması (OpenAPI/Swagger/OpenID) -> tüm uç haritası ifşa
    docs = live.get("api_docs") or []
    if docs:
        score += W.get("api_doc_exposed", 25)
        kinds = ", ".join(sorted({d.get("kind", "") for d in docs}))
        reasons.append(f"açıkta API dokümanı ({kinds})")

    # Ana ASN dışında (gölge BT / yanlış konumlanmış varlık sinyali)
    if sub.get("resolved_ips") and not sub.get("in_primary_asn") and not sub.get("in_related_asn"):
        score += W["shadow_it"]
        reasons.append("ana/grup ASN dışında (3. taraf/gölge BT)")

    score = min(score, 100)
    label, css = _band(score)
    return {"score": score, "severity": label, "severity_css": css, "reasons": reasons}
