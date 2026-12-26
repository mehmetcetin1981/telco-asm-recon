"""
API adaylarını HTTP/HTTPS yönünden eşzamanlı yoklar.

Geliştirmeler (v2 -> v3):
  * Eşzamanlı probe (ThreadPoolExecutor) -> yüzlerce host dakikalar yerine saniyeler
  * Merkezi session (retry/backoff)
  * HEAD -> gerekirse GET fallback; sayfa <title>, Server header, final URL
  * HTTPS için TLS sertifika özeti (subject CN, issuer, bitiş tarihi)
  * Çıktı: konsol + JSON + CSV
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import socket
import ssl
import sys
from datetime import datetime, timezone

import requests

from concurrent.futures import ThreadPoolExecutor

from recon_common import (add_network_args, connect_socket, fresh_circuit_proxy, make_session,
                           resolve_network, run_concurrent, setup_logging)
from recon_config import CONFIG
from findings import SECURITY_HEADERS
from fingerprint import detect_tech

TIMEOUT = 6
# Proxy/Tor'da bağlantı daha yavaş kurulur; Tor takılan akışı ~10 sn sonra taşır.
PROXY_TIMEOUT = 12
_PASSWORD_RE = re.compile(r"<input[^>]+type\s*=\s*[\"']?password", re.I)
_PAGE_BYTES = 32768  # giriş formu ilk 4 KB'den sonra gelebilir
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)

API_KEYWORDS = tuple(CONFIG["api_keywords"])

# API gateway / platform parmak izleri: etiket -> (header_adı, değer_regex)
# Değer boşsa yalnız header'ın VARLIĞI yeterli sayılır. Hepsi küçük harfte aranır.
GATEWAY_SIGNATURES: list[tuple[str, str, str]] = [
    ("Kong", "server", r"kong"),
    ("Kong", "via", r"kong"),
    ("Apigee", "via", r"apigee"),
    ("Apigee", "x-apigee-message-id", r""),
    ("AWS API Gateway", "x-amzn-requestid", r""),
    ("AWS API Gateway", "x-amz-apigw-id", r""),
    ("Azure APIM", "ocp-apim-trace-location", r""),
    ("Azure APIM", "x-azure-ref", r""),
    ("WSO2", "server", r"wso2"),
    ("Tyk", "x-ratelimit-limit", r""),
    ("MuleSoft", "server", r"mule"),
    ("Google ESP", "server", r"esp"),
    ("openresty/nginx-api", "server", r"openresty"),
    ("3scale", "x-3scale-usage", r""),
]

# İçerik tipinden "bu bir API" sinyali (gövde yerine Content-Type)
_JSON_CT_RE = re.compile(r"application/(?:json|.*\+json|problem\+json)|application/.*(?:xml|soap)", re.I)
# Gövde JSON/SOAP başlangıcı
_JSON_BODY_RE = re.compile(r'^\s*[\[{].*?("error"|"message"|"status"|"code"|"data"|"errors")', re.I | re.S)
_SOAP_BODY_RE = re.compile(r"<\?xml|<soap[:\s]|<wsdl[:\s]|<definitions", re.I)
_HTML_BODY_RE = re.compile(r"<!doctype html|<html[\s>]", re.I)

# Yanıttan toplanan, sınıflandırmada kullanılan ilgi çekici header'lar
_SIGNAL_HEADERS = (
    "content-type", "www-authenticate", "access-control-allow-origin",
    "access-control-allow-credentials", "vary",
    "server", "via", "x-powered-by", "set-cookie", "x-generator", "x-jenkins",
)

# --- API dokümanı ifşa kontrolü (AKTİF, opt-in) --------------------------- #
# Yalnız config'teki bilinen yollara tek GET atılır; kaba kuvvet/auth/fuzzing YOK.
API_DOC_PATHS: list[tuple[str, str]] = [tuple(p) for p in CONFIG.get("api_docs", {}).get("paths", [])]


def _doc_exposed(kind: str, status, ct: str, body: str) -> bool:
    """Dönen içerik gerçekten bir API dokümanı/şeması mı? (katı eşleşme)"""
    b = body.lower()
    ct = (ct or "").lower()
    if kind == "openapi":
        return status == 200 and (
            '"openapi"' in b or '"swagger"' in b
            or ('"paths"' in b and ("json" in ct or b.lstrip().startswith("{")))
            or b.lstrip().startswith("openapi:") or b.lstrip().startswith("swagger:"))
    if kind == "swagger-ui":
        return status == 200 and ("swagger-ui" in b or "swagger ui" in b or "redoc" in b)
    if kind == "openid-config":
        return status == 200 and '"issuer"' in b and "authorization_endpoint" in b
    if kind == "graphql":
        # 200 + introspection, ya da "must provide query" tipik GraphQL yanıtı
        return ("must provide query" in b
                or ("__schema" in b and '"data"' in b)
                or (status in (200, 400) and "graphql" in b and "errors" in b))
    if kind == "odoo-db-manager":
        # Açık Odoo veritabanı yöneticisi — ciddi ifşa
        return status == 200 and ("odoo" in b) and (
            "master password" in b or "manage databases" in b
            or "database management" in b or "/web/database/" in b)
    if kind == "odoo":
        # Odoo login/uygulama sayfası (Odoo tespiti)
        return status == 200 and ("odoo.define" in b or "odoo.session_info" in b
                                  or "/web/static/" in b or "web.assets" in b
                                  or "<title>odoo" in b)
    return False


def probe_api_docs(session: requests.Session, host: str, proxy: str | None = None,
                   paths: list[tuple[str, str]] | None = None, timeout: int = TIMEOUT,
                   schemes: tuple[str, ...] = ("https", "http")) -> list[dict]:
    """
    Bilinen API dokümanı yollarını yoklar (opt-in). Her yol için TEK GET;
    kaba kuvvet / kimlik doğrulama denemesi / parametre fuzzing YOKTUR.
    Yalnız gerçekten doküman/şema dönen yolları (katı eşleşme) döndürür.
    Proxy verilirse istekler proxy'den (Tor) geçer.
    """
    paths = paths or API_DOC_PATHS
    findings: list[dict] = []
    for scheme in schemes:
        base = f"{scheme}://{host}"
        reachable = False
        for path, kind in paths:
            url = base + path
            try:
                r = session.get(url, timeout=timeout, allow_redirects=True,
                                verify=False, stream=True)
                chunk = next(r.iter_content(8192), b"")
                r.close()
                reachable = True
                body = chunk.decode("utf-8", "ignore")
                ct = r.headers.get("Content-Type", "")
                if _doc_exposed(kind, r.status_code, ct, body):
                    findings.append({"url": r.url, "path": path, "kind": kind,
                                     "status": r.status_code, "content_type": ct})
            except Exception:
                continue
        if reachable:
            break  # https yanıt verdiyse aynı yolları http'de tekrar deneme
    return findings


def _parse_cert(cert: dict, tls_ver: str) -> dict:
    subj = {k: v for t in cert.get("subject", ()) for k, v in t}
    issuer = {k: v for t in cert.get("issuer", ()) for k, v in t}
    return {
        "tls_version": tls_ver,
        "subject_cn": subj.get("commonName", ""),
        "issuer": issuer.get("organizationName", "") or issuer.get("commonName", ""),
        "not_after": cert.get("notAfter", ""),
    }


def grab_tls(host: str, port: int = 443, timeout: int = 5, proxy: str | None = None,
             cancel_event=None) -> dict | None:
    """
    HTTPS sertifika özeti. Python getpeercert() yalnızca DOĞRULANMIŞ
    bağlantıda ayrıştırılmış sertifika döndürür; bu yüzden önce doğrulamalı
    dener (tam alanlar), başarısız olursa (self-signed/expired/hostname)
    doğrulamasız bağlanıp en azından TLS sürümünü ve doğrulama hatasını kaydeder.

    proxy verilirse ham TLS soketi de SOCKS/HTTP proxy'den (uzak DNS ile) geçer;
    böylece sertifika çekerken bile kaynak IP ve DNS sızmaz.
    """
    if cancel_event is not None and cancel_event.is_set():
        return None
    # 1) Doğrulamalı: tam sertifika alanları
    try:
        ctx = ssl.create_default_context()
        with connect_socket(host, port, timeout, proxy) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                return _parse_cert(ssock.getpeercert() or {}, ssock.version())
    except ssl.SSLCertVerificationError as exc:
        verify_err = str(exc.verify_message or exc)[:80]
    except Exception:
        return None

    if cancel_event is not None and cancel_event.is_set():
        return {"verify_error": verify_err}
    # 2) Doğrulamasız: sürüm + hata notu (alanlar boş kalır)
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with connect_socket(host, port, timeout, proxy) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                return {"tls_version": ssock.version(), "subject_cn": "",
                        "issuer": "", "not_after": "", "verify_error": verify_err}
    except Exception:
        return {"verify_error": verify_err}


def probe_scheme(session: requests.Session, scheme: str, host: str, timeout: int = TIMEOUT) -> dict:
    url = f"{scheme}://{host}"
    try:
        resp = session.head(url, timeout=timeout, allow_redirects=True, verify=False)
        title = ""
        headers = resp.headers
        body_sample = ""
        # Küçük bir GET: başlık + içerik tipi + gövde örneği + güncel header'lar.
        # (Parmak izi için her zaman denenir; yalnız ilk ~32 KB okunur.)
        extra = {}
        try:
            g = session.get(url, timeout=timeout, allow_redirects=True, stream=True, verify=False)
            page = b""
            for chunk in g.iter_content(4096):
                page += chunk
                if len(page) >= _PAGE_BYTES:
                    break
            text = page[:4096].decode("utf-8", "ignore")
            extra = {"password_field": bool(_PASSWORD_RE.search(page.decode("utf-8", "ignore"))),
                     "security_headers": [h for h in SECURITY_HEADERS if g.headers.get(h)]}
            m = TITLE_RE.search(text)
            title = m.group(1).strip()[:120] if m else ""
            body_sample = text[:600]
            headers = g.headers  # GET header'ları genelde daha temsili
            if isinstance(g.status_code, int):
                resp = g  # status/final_url için GET yanıtını kullan
            g.close()
        except Exception:
            pass
        sig = {k: headers.get(k, "") for k in _SIGNAL_HEADERS if headers.get(k)}
        return {
            "status": resp.status_code,
            "final_url": resp.url,
            "server": headers.get("Server", ""),
            "title": title,
            "content_type": headers.get("Content-Type", ""),
            "signals": sig,
            "body_sample": body_sample,
            **extra,
        }
    except requests.exceptions.ConnectTimeout:
        return {"status": "TIMEOUT", "error": "ConnectTimeout"}
    except requests.exceptions.SSLError as exc:
        return {"status": "SSL_ERROR", "error": str(exc)[:100]}
    except requests.exceptions.ConnectionError as exc:
        return {"status": "CONN_ERROR", "error": str(exc)[:100]}
    except Exception as exc:
        return {"status": "ERR", "error": str(exc)[:100]}


def _detect_gateway(signals: dict) -> str | None:
    """İlgi çekici header'lardan API gateway/platform parmak izi çıkarır."""
    low = {k.lower(): str(v).lower() for k, v in (signals or {}).items()}
    for label, hdr, val_re in GATEWAY_SIGNATURES:
        if hdr in low and (not val_re or re.search(val_re, low[hdr])):
            return label
    return None


def classify_api(host: str, scheme_results: dict) -> dict:
    """
    Yanıt sinyallerinden ana sınıflandırma: API (kesin) / API (olası) / Web.
    Hiçbir aktif istismar yok — yalnız dönen Content-Type, header ve ilk gövde
    parçası okunur. Döner: {verdict, confidence, gateway, signals[]}
    """
    reasons: list[str] = []
    gateway = None
    strong = False   # -> API (kesin)
    weak = False     # -> API (olası)

    merged_signals: dict = {}
    for scheme in ("https", "http"):
        r = scheme_results.get(scheme) or {}
        if not isinstance(r.get("status"), int):
            continue
        merged_signals.update(r.get("signals", {}))

        ct = r.get("content_type", "")
        body = r.get("body_sample", "")

        if _JSON_CT_RE.search(ct):
            strong = True
            reasons.append(f"Content-Type: {ct.split(';')[0]}")
        if "www-authenticate" in {k.lower() for k in r.get("signals", {})}:
            wa = r["signals"].get("www-authenticate") or r["signals"].get("WWW-Authenticate", "")
            weak = True
            if "bearer" in str(wa).lower():
                strong = True
                reasons.append("WWW-Authenticate: Bearer (token API)")
            else:
                reasons.append(f"WWW-Authenticate: {str(wa)[:30]}")
        if body:
            if _SOAP_BODY_RE.search(body):
                strong = True
                reasons.append("SOAP/XML gövde")
            elif _JSON_BODY_RE.search(body) and not _HTML_BODY_RE.search(body):
                weak = True
                reasons.append("JSON gövde (hata/mesaj alanları)")

    gateway = _detect_gateway(merged_signals)
    if gateway:
        strong = True
        reasons.append(f"API gateway: {gateway}")

    low_sig = {k.lower(): str(v).strip() for k, v in merged_signals.items()}
    acao = low_sig.get("access-control-allow-origin")
    acac = low_sig.get("access-control-allow-credentials", "").lower() == "true"
    cors_vary = "origin" in low_sig.get("vary", "").lower()
    if acao is not None:
        weak = True
        if acao == "*":
            msg = "CORS: ACAO wildcard (*) — zayıf yapılandırma"
            # Ek bağlam (skoru patlatmaz, yalnız not): wildcard + credentials tarayıcıda
            # geçersizdir ama yanlış yapılandırma işaretidir; Vary:Origin dinamik yansıma ipucu.
            if acac:
                msg += " + ACAC:true"
            if cors_vary:
                msg += " + Vary:Origin"
            reasons.append(msg)
        else:
            reasons.append("CORS header (ACAO) var")

    # Host adı anahtar kelimesi (zayıf sinyal)
    sub_part = host.split(".")[0] if "." in host else host
    host_kw = [k for k in API_KEYWORDS if k in sub_part]
    if host_kw:
        weak = True
        reasons.append(f"host adı ipucu: {','.join(host_kw[:3])}")

    # Tekrarları ele (https + http aynı sinyali eklemiş olabilir), sıra korunur
    reasons = list(dict.fromkeys(reasons))

    if strong:
        verdict, confidence = "API", "kesin"
    elif weak:
        verdict, confidence = "API", "olası"
    else:
        verdict, confidence = "Web", "-"

    return {"verdict": verdict, "confidence": confidence, "gateway": gateway,
            "cors": acao, "cors_credentials": acac, "cors_vary_origin": cors_vary,
            "signals": reasons}


def probe_host(session: requests.Session, host: str, proxy: str | None = None,
               api_docs: bool = False, wellknown: bool = False, cancel_event=None) -> dict:
    timeout = PROXY_TIMEOUT if proxy else TIMEOUT
    fresh_proxy = fresh_circuit_proxy(proxy)

    def probe(scheme):
        res = probe_scheme(session, scheme, host, timeout)
        if res.get("status") != "TIMEOUT" or not fresh_proxy:
            return res, session, proxy
        # Takılan Tor yolu "kapalı" sanılmasın: bir kez yeni devreden dene.
        s2 = make_session(retries=1, connect_retries=0, backoff=0.5, proxy=fresh_proxy,
                          user_agent=session.headers.get("User-Agent"), cancel_event=cancel_event)
        res = probe_scheme(s2, scheme, host, timeout)
        return res, s2, fresh_proxy

    with ThreadPoolExecutor(2) as pool:  # yanıtsız şema diğerini bekletmesin
        (https, s_https, p_https), (http, s_http, _) = pool.map(probe, ("https", "http"))
    # Sonraki isteklerde yalnız yanıt veren şema ve çalışan yol kullanılır.
    https_ok = isinstance(https.get("status"), int)
    schemes = tuple(n for n, r in (("https", https), ("http", http)) if isinstance(r.get("status"), int))
    session = s_https if https_ok else s_http
    tls = grab_tls(host, timeout=timeout if proxy else 5, proxy=p_https,
                   cancel_event=cancel_event) if https_ok else None
    is_live = isinstance(https.get("status"), int) or isinstance(http.get("status"), int)
    api = classify_api(host, {"https": https, "http": http}) if is_live else {
        "verdict": "-", "confidence": "-", "gateway": None, "signals": []}
    # Teknoloji parmak izi (gövde örneği henüz dururken) — canlı tarafı kullan
    tech = []
    if is_live:
        pri = https if isinstance(https.get("status"), int) else http
        sig = pri.get("signals", {})
        tech = detect_tech(sig, pri.get("title", ""), pri.get("body_sample", ""),
                           sig.get("set-cookie", ""))
    # Gövde örneği yalnız sınıflandırma içindi; çıktıya yazma (boyut/gizlilik)
    for r in (https, http):
        r.pop("body_sample", None)
    docs = probe_api_docs(session, host, proxy, timeout=timeout, schemes=schemes) if (api_docs and is_live) else []
    # Aktif Odoo işaretçisi doğruladıysa Odoo'yu hassas teknoloji olarak da ekle
    if any(d.get("kind") in ("odoo", "odoo-db-manager") for d in docs) \
            and not any(t["name"] == "Odoo" for t in tech):
        tech.append({"name": "Odoo", "sensitive": True})
    wk = {}
    if wellknown and is_live:
        from wellknown import scan_wellknown
        wk = scan_wellknown(session, host, proxy, schemes=schemes)
    camara = _live_camara(host, https, http, wk)
    return {"host": host, "live": is_live, "api": api, "api_docs": docs, "tech": tech,
            "wellknown": wk, "camara": camara, "https": https, "http": http, "tls": tls}


def _live_camara(host: str, https: dict, http: dict, wk: dict) -> dict:
    """
    CANLI sinyallerden CAMARA/Open Gateway adayı çıkarır — EK TRAFİK YOK:
    mevcut yanıtın final_url'i, host etiketinin portal olması ve (varsa)
    wellknown çıktısındaki yollar/URL'ler üzerinden. Aktif CAMARA ucu çağrılmaz
    (401/403 arkası ya da auth gereken uç "doğrulanmış sızıntı" sayılmaz).

    Döner: {} ya da {families[], portal: bool, source: "live_observed",
            confidence: "canlı-gözlem"}
    """
    from api_discovery import camara_family, is_portal_host
    fams: set[str] = set()
    for r in (https, http):
        fu = (r or {}).get("final_url", "")
        f = camara_family(fu) if fu else None
        if f:
            fams.add(f)
    wk = wk or {}
    for coll in ("sitemap_urls", "llms_links", "disallow", "new_hosts"):
        for item in wk.get(coll, []):
            # disallow yollar relatif; şema ekleyerek camara_family'ye uygun hale getir
            u = item if "://" in str(item) else f"https://{host}{item}" if str(item).startswith("/") \
                else f"https://{item}"
            f = camara_family(u)
            if f:
                fams.add(f)
    portal = is_portal_host(host)
    if not fams and not portal:
        return {}
    return {"families": sorted(fams), "portal": portal,
            "source": "live_observed", "confidence": "canlı-gözlem"}


def load_hosts(json_path: str) -> list[str]:
    with open(json_path, encoding="utf-8") as f:
        data = json.load(f)
    hosts: list[str] = []
    for entry in data:
        for item in entry.get("api_candidates", []):
            h = item.get("host")
            if h and h not in hosts:
                hosts.append(h)
    return hosts


def main():
    parser = argparse.ArgumentParser(description="API adaylarını eşzamanlı HTTP/HTTPS yoklama")
    parser.add_argument("json_path", help="auto_probe çıktısı JSON dosyası (örn. auto_probe_v3_<sorgu>.json)")
    parser.add_argument("--workers", type=int, default=30, help="Eşzamanlı probe işçi sayısı")
    parser.add_argument("--out", default=None, help="Sonuç JSON yolu (varsayılan: <girdi>_live.json)")
    parser.add_argument("--api-docs", action="store_true",
                        help="AKTİF: bilinen API dokümanı yollarını (swagger/openapi/openid/graphql) "
                             "yokla. Hedefe doğrudan istek gider — YALNIZ yetkili kapsamda.")
    parser.add_argument("--wellknown", action="store_true",
                        help="Well-known dosyaları (security.txt/robots.txt/sitemap.xml/llms.txt) çek; "
                             "yeni host/yol + sorumlu ifşa iletişimi çıkar.")
    parser.add_argument("-v", "--verbose", action="store_true")
    add_network_args(parser)
    args = parser.parse_args()

    log = setup_logging(args.verbose)
    requests.packages.urllib3.disable_warnings()
    proxy, ua, ok = resolve_network(args, log)
    if not ok:
        return
    if args.api_docs:
        log.warning("AKTİF MOD: API dokümanı ifşa kontrolü açık — her canlı host'a bilinen "
                    "doküman yollarına doğrudan GET atılacak. Yalnız YETKİLİ kapsamda kullanın.")
    session = make_session(retries=2, backoff=0.5, pool_size=args.workers * 2,
                           user_agent=ua, proxy=proxy, connect_retries=0 if proxy else None)

    hosts = load_hosts(args.json_path)
    log.info("%d API adayı HTTP/HTTPS yönünden eşzamanlı yoklanıyor (%d işçi)...", len(hosts), args.workers)

    results = list(run_concurrent(lambda h: probe_host(session, h, proxy, args.api_docs, args.wellknown), hosts,
                                  max_workers=args.workers, desc="probe", logger=log))
    results.sort(key=lambda r: (not r["live"], r["host"]))

    live_count = 0
    live_api = 0
    doc_hosts = 0
    for r in results:
        hs, ht = r["https"].get("status"), r["http"].get("status")
        if r["live"]:
            live_count += 1
            tls = r["tls"] or {}
            api = r.get("api") or {}
            api_tag = ""
            if api.get("verdict") == "API":
                live_api += 1
                gw = f"/{api['gateway']}" if api.get("gateway") else ""
                api_tag = f" | [API:{api['confidence']}{gw}]"
            doc_tag = ""
            if r.get("api_docs"):
                doc_hosts += 1
                doc_tag = " | [DOC:" + ",".join(sorted({d["kind"] for d in r["api_docs"]})) + "]"
            tech_tag = ""
            if r.get("tech"):
                tech_tag = " | [tech:" + ",".join(t["name"] for t in r["tech"][:3]) + "]"
            extra = f" | TLS: {tls.get('subject_cn','')} ({tls.get('issuer','')})" if tls else ""
            title = f' | "{r["https"].get("title") or r["http"].get("title")}"' if (r["https"].get("title") or r["http"].get("title")) else ""
            wk = r.get("wellknown") or {}
            wk_tag = ""
            if wk.get("found"):
                wk_tag = " | [wk:" + ",".join(p.rsplit('/', 1)[-1] for p in wk["found"]) + "]"
            log.info("[CANLI] %-38s | HTTPS:%-10s HTTP:%-10s%s%s%s%s%s%s", r["host"], str(hs), str(ht), api_tag, doc_tag, tech_tag, wk_tag, extra, title)
            for d in r.get("api_docs", []):
                log.warning("   [DOC] %s -> %s (%s, %s)", r["host"], d["path"], d["kind"], d["status"])
            if wk.get("security", {}).get("contact"):
                log.info("   [security.txt] %s -> %s", r["host"], ", ".join(wk["security"]["contact"][:2]))
            if wk.get("new_hosts"):
                log.info("   [wk] %s -> yeni host: %s", r["host"], ", ".join(wk["new_hosts"][:5]))
        else:
            log.info("[KAPALI] %-36s | HTTPS:%-10s HTTP:%-10s", r["host"], str(hs), str(ht))

    out_json = args.out or args.json_path.rsplit(".", 1)[0] + "_live.json"
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump({"generated": datetime.now(timezone.utc).isoformat(),
                   "total": len(hosts), "live": live_count, "live_api": live_api,
                   "doc_exposed_hosts": doc_hosts, "results": results},
                  f, ensure_ascii=False, indent=2)

    out_csv = out_json.rsplit(".", 1)[0] + ".csv"
    with open(out_csv, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f)
        w.writerow(["host", "live", "api_verdict", "api_confidence", "api_gateway", "api_signals",
                    "api_docs", "tech",
                    "https_status", "http_status", "server", "content_type", "title",
                    "final_url", "tls_cn", "tls_issuer", "tls_not_after", "tls_verify_error"])
        for r in results:
            tls = r["tls"] or {}
            api = r.get("api") or {}
            docs = " | ".join(f'{d["kind"]}:{d["path"]}' for d in r.get("api_docs", []))
            tech = ", ".join(t["name"] for t in r.get("tech", []))
            w.writerow([r["host"], "evet" if r["live"] else "hayır",
                        api.get("verdict", ""), api.get("confidence", ""), api.get("gateway") or "",
                        " | ".join(api.get("signals", [])),
                        docs, tech,
                        r["https"].get("status"), r["http"].get("status"),
                        r["https"].get("server") or r["http"].get("server", ""),
                        r["https"].get("content_type") or r["http"].get("content_type", ""),
                        r["https"].get("title") or r["http"].get("title", ""),
                        r["https"].get("final_url") or r["http"].get("final_url", ""),
                        tls.get("subject_cn", ""), tls.get("issuer", ""), tls.get("not_after", ""),
                        tls.get("verify_error", "")])

    doc_note = f" | Doküman ifşası: {doc_hosts} host" if args.api_docs else ""
    log.info("Tamamlandı. Canlı: %d/%d | API: %d%s | Çıktı: %s | %s",
             live_count, len(hosts), live_api, doc_note, out_json, out_csv)


if __name__ == "__main__":
    main()
