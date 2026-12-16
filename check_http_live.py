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

from recon_common import make_session, run_concurrent, setup_logging

TIMEOUT = 6
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)


def _parse_cert(cert: dict, tls_ver: str) -> dict:
    subj = {k: v for t in cert.get("subject", ()) for k, v in t}
    issuer = {k: v for t in cert.get("issuer", ()) for k, v in t}
    return {
        "tls_version": tls_ver,
        "subject_cn": subj.get("commonName", ""),
        "issuer": issuer.get("organizationName", "") or issuer.get("commonName", ""),
        "not_after": cert.get("notAfter", ""),
    }


def grab_tls(host: str, port: int = 443, timeout: int = 5) -> dict | None:
    """
    HTTPS sertifika özeti. Python getpeercert() yalnızca DOĞRULANMIŞ
    bağlantıda ayrıştırılmış sertifika döndürür; bu yüzden önce doğrulamalı
    dener (tam alanlar), başarısız olursa (self-signed/expired/hostname)
    doğrulamasız bağlanıp en azından TLS sürümünü ve doğrulama hatasını kaydeder.
    """
    # 1) Doğrulamalı: tam sertifika alanları
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                return _parse_cert(ssock.getpeercert() or {}, ssock.version())
    except ssl.SSLCertVerificationError as exc:
        verify_err = str(exc.verify_message or exc)[:80]
    except Exception:
        return None

    # 2) Doğrulamasız: sürüm + hata notu (alanlar boş kalır)
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                return {"tls_version": ssock.version(), "subject_cn": "",
                        "issuer": "", "not_after": "", "verify_error": verify_err}
    except Exception:
        return {"verify_error": verify_err}


def probe_scheme(session: requests.Session, scheme: str, host: str) -> dict:
    url = f"{scheme}://{host}"
    try:
        resp = session.head(url, timeout=TIMEOUT, allow_redirects=True, verify=False)
        title = ""
        if resp.status_code in (405, 501):  # bazı sunucular HEAD kabul etmez
            resp = session.get(url, timeout=TIMEOUT, allow_redirects=True, stream=True, verify=False)
        if scheme == "https" or resp.status_code < 400:
            # başlık için küçük bir GET (yalnızca ilk parça)
            try:
                g = session.get(url, timeout=TIMEOUT, allow_redirects=True, stream=True, verify=False)
                chunk = next(g.iter_content(4096), b"")
                m = TITLE_RE.search(chunk.decode("utf-8", "ignore"))
                title = m.group(1).strip()[:120] if m else ""
                g.close()
            except Exception:
                pass
        return {
            "status": resp.status_code,
            "final_url": resp.url,
            "server": resp.headers.get("Server", ""),
            "title": title,
        }
    except requests.exceptions.ConnectTimeout:
        return {"status": "TIMEOUT", "error": "ConnectTimeout"}
    except requests.exceptions.SSLError as exc:
        return {"status": "SSL_ERROR", "error": str(exc)[:100]}
    except requests.exceptions.ConnectionError as exc:
        return {"status": "CONN_ERROR", "error": str(exc)[:100]}
    except Exception as exc:
        return {"status": "ERR", "error": str(exc)[:100]}


def probe_host(session: requests.Session, host: str) -> dict:
    https = probe_scheme(session, "https", host)
    http = probe_scheme(session, "http", host)
    tls = grab_tls(host) if isinstance(https.get("status"), int) else None
    is_live = isinstance(https.get("status"), int) or isinstance(http.get("status"), int)
    return {"host": host, "live": is_live, "https": https, "http": http, "tls": tls}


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
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args()

    log = setup_logging(args.verbose)
    requests.packages.urllib3.disable_warnings()
    session = make_session(retries=2, backoff=0.5, pool_size=args.workers * 2)

    hosts = load_hosts(args.json_path)
    log.info("%d API adayı HTTP/HTTPS yönünden eşzamanlı yoklanıyor (%d işçi)...", len(hosts), args.workers)

    results = list(run_concurrent(lambda h: probe_host(session, h), hosts,
                                  max_workers=args.workers, desc="probe", logger=log))
    results.sort(key=lambda r: (not r["live"], r["host"]))

    live_count = 0
    for r in results:
        hs, ht = r["https"].get("status"), r["http"].get("status")
        if r["live"]:
            live_count += 1
            tls = r["tls"] or {}
            extra = f" | TLS: {tls.get('subject_cn','')} ({tls.get('issuer','')})" if tls else ""
            title = f' | "{r["https"].get("title") or r["http"].get("title")}"' if (r["https"].get("title") or r["http"].get("title")) else ""
            log.info("[CANLI] %-38s | HTTPS:%-10s HTTP:%-10s%s%s", r["host"], str(hs), str(ht), extra, title)
        else:
            log.info("[KAPALI] %-36s | HTTPS:%-10s HTTP:%-10s", r["host"], str(hs), str(ht))

    out_json = args.out or args.json_path.rsplit(".", 1)[0] + "_live.json"
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump({"generated": datetime.now(timezone.utc).isoformat(),
                   "total": len(hosts), "live": live_count, "results": results},
                  f, ensure_ascii=False, indent=2)

    out_csv = out_json.rsplit(".", 1)[0] + ".csv"
    with open(out_csv, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f)
        w.writerow(["host", "live", "https_status", "http_status", "server", "title",
                    "final_url", "tls_cn", "tls_issuer", "tls_not_after", "tls_verify_error"])
        for r in results:
            tls = r["tls"] or {}
            w.writerow([r["host"], "evet" if r["live"] else "hayır",
                        r["https"].get("status"), r["http"].get("status"),
                        r["https"].get("server") or r["http"].get("server", ""),
                        r["https"].get("title") or r["http"].get("title", ""),
                        r["https"].get("final_url") or r["http"].get("final_url", ""),
                        tls.get("subject_cn", ""), tls.get("issuer", ""), tls.get("not_after", ""),
                        tls.get("verify_error", "")])

    log.info("Tamamlandı. Canlı: %d/%d | Çıktı: %s | %s", live_count, len(hosts), out_json, out_csv)


if __name__ == "__main__":
    main()
