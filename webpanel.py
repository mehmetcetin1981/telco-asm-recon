"""
Web panel — tarayıcıdan ASM taraması.

Yalnız standart kütüphane (http.server); ek bağımlılık yok. GÜVENLİK: sunucu
yalnızca 127.0.0.1'e bağlanır (ağa açık değildir). Bu bir keşif aracıdır;
internete/kuruma açık bir yerde ÇALIŞTIRMAYIN.

Akış: ülke gir -> operatör listesinden seç -> tara -> dashboard + canlı log.

Kullanım:
  python webpanel.py                 # http://127.0.0.1:8765
  python webpanel.py --port 9000
"""
from __future__ import annotations

import argparse
import hmac
import ipaddress
import json
import logging
import os
import re
import threading
import time
import uuid
from collections import deque
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import findings
import inventory
from auto_probe import OperatorLookupError, ReconEngine
from recon import _write_csv, _write_dashboard, _write_json, build_slim_assets, scan_assets
from recon_common import (GENERIC_UA, CancelToken, make_session, resolve_proxy, run_one,
                          safe_get_json, verify_anonymity)
from recon_config import CONFIG

API_VERSION = "1.0"
DB_PATH = CONFIG.get("monitor", {}).get("db", inventory.DEFAULT_DB)
JOBS: dict[str, dict] = {}

# --- Mikroservis sertleştirme (ss7-monitor entegrasyonu için) ----------------
# AUTH_TOKEN ayarlıysa /api/* uçları Bearer token ister. 127.0.0.1 dışına bind
# edilirken token ZORUNLUdur (fail-closed; main() başlatmayı reddeder).
AUTH_TOKEN: str | None = None
RATE_PER_MIN = 120
_RATE: dict[str, deque] = {}
_RATE_LOCK = threading.Lock()


_LOCAL = {"127.0.0.1", "localhost", "::1"}


def _bind_refused(host: str, token: str | None) -> bool:
    """Fail-closed: localhost dışı bind + token yoksa True (başlatma reddedilir)."""
    return host not in _LOCAL and not token


def _effective_network(proxy: str | None = None, tor: bool = False) -> tuple[str | None, str | None]:
    """
    İstek + config'ten etkin (proxy, user_agent). CLI'daki resolve_network ile aynı
    öncelik: config.yaml'daki network.tor/proxy bir TABANDIR — istekte tor kapalı
    gelse bile anonim mod kapanmaz (gerçek IP kazara sızmasın).
    """
    net = CONFIG.get("network") or {}
    eff = resolve_proxy((proxy or "").strip() or net.get("proxy") or None,
                        tor=bool(tor or net.get("tor", False)))
    return eff, net.get("user_agent") or (GENERIC_UA if eff else None)


def _anonymity_forced() -> bool:
    """Anonim mod config.yaml ile zorunlu kılınmış mı?"""
    return _effective_network()[0] is not None


def _auth_ok(header: str | None) -> bool:
    """Authorization: Bearer <token> doğrular (sabit-zamanlı). Token yoksa serbest."""
    if not AUTH_TOKEN:
        return True
    if not header or not header.lower().startswith("bearer "):
        return False
    return hmac.compare_digest(header[7:].strip(), AUTH_TOKEN)


def _rate_ok(ip: str) -> bool:
    """IP başına kayan 60 sn penceresinde RATE_PER_MIN sınırı."""
    now = time.time()
    with _RATE_LOCK:
        dq = _RATE.setdefault(ip, deque())
        while dq and now - dq[0] > 60:
            dq.popleft()
        if len(dq) >= RATE_PER_MIN:
            return False
        dq.append(now)
    return True
_SCAN_LOCK = threading.Lock()
_CURRENT: dict[str, list | None] = {"log": None}
FILE_RE = re.compile(r"^recon_[\w.\- ]+\.(json|csv|html)$")


# --- Log köprüsü: "recon" logger -> aktif işin log listesi -------------------
class _BufferHandler(logging.Handler):
    def emit(self, record):
        buf = _CURRENT["log"]
        if buf is not None:
            buf.append(self.format(record))


def _install_log_bridge():
    log = logging.getLogger("recon")
    if not any(isinstance(h, _BufferHandler) for h in log.handlers):
        h = _BufferHandler()
        h.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s %(message)s", "%H:%M:%S"))
        log.addHandler(h)
        log.setLevel(logging.INFO)


# --- Tarama işi --------------------------------------------------------------
def _run_job(job_id: str, params: dict):
    job = JOBS[job_id]
    operators = params.get("operators") or None
    label = (params.get("label") or "tarama").strip() or "tarama"
    max_subs = int(params.get("max_subs", 300))
    probe = bool(params.get("probe", True))
    api_docs = bool(params.get("api_docs", False))
    wellknown = bool(params.get("wellknown", False))
    shodan = bool(params.get("shodan", True))
    tor = bool(params.get("tor", False))
    proxy, user_agent = _effective_network(params.get("proxy"), tor)
    cancel = job["cancel"]
    log = logging.getLogger("recon")

    # Önceki tarama sürerken sıradaki iş de durdurulabilsin.
    while not _SCAN_LOCK.acquire(timeout=0.2):
        if cancel.is_set():
            job["status"] = "cancelled"
            return
    try:
        _CURRENT["log"] = job["log"]
        try:
            job["status"] = "running"
            # Anonimlik: proxy/tor verildiyse tarama ÖNCESİ gerçekten oradan
            # çıkıldığını doğrula (fail-closed) — IsTor=false ise gerçek IP sızmasın.
            if proxy:
                log.info("[*] Anonimlik doğrulanıyor (%s)...", proxy.split("@")[-1])
                sess = make_session(user_agent=user_agent, proxy=proxy, cancel_event=cancel)
                ok, exit_ip = run_one(lambda: verify_anonymity(sess, log), cancel, (False, ""))
                if cancel.is_set():
                    job["status"] = "cancelled"
                    return
                if not ok:
                    job["log"].append(
                        "[x] Anonimlik DOĞRULANAMADI — Tor/proxy çalışmıyor olabilir "
                        "(Tor 127.0.0.1:9050). Gerçek IP sızmasın diye tarama İPTAL edildi.")
                    job["status"] = "error"
                    job["error"] = "anonimlik doğrulanamadı"
                    return
                log.info("[+] Anonim çıkış IP: %s", exit_ip or "?")
            report, scored = scan_assets(label, max_ops=10, max_subs=max_subs,
                                         dns_workers=40, probe_workers=30,
                                         do_probe=probe, verbose=False,
                                         operators=operators, cancel_event=cancel,
                                         api_docs=api_docs, wellknown=wellknown,
                                         shodan=shodan, proxy=proxy,
                                         user_agent=user_agent)
            assets = build_slim_assets(report, scored)
            counts = {
                "total": len(assets),
                "high": sum(1 for a in assets if a["risk"]["severity"] == "YÜKSEK"),
                "med": sum(1 for a in assets if a["risk"]["severity"] == "ORTA"),
                "low": sum(1 for a in assets if a["risk"]["severity"] == "DÜŞÜK"),
            }
            files = {}
            diff_counts = None
            if not cancel.is_set():  # iptal edilen taramanın kısmi çıktısını dosyaya yazma
                base = f"recon_{label.lower().replace(' ', '_')}"
                files = {
                    "json": Path(_write_json(label, report, scored, base + ".json")).name,
                    "csv": Path(_write_csv(scored, base + ".csv")).name,
                    "html": Path(_write_dashboard(label, report, scored, base + ".html")).name,
                }
                # Kalıcı envantere işle + bir önceki tarama ile farkı çıkar.
                try:
                    conn = inventory.connect(DB_PATH)
                    res = inventory.record_scan(conn, label, assets,
                                                params={"max_subs": max_subs, "api_docs": api_docs,
                                                        "wellknown": wellknown, "tor": bool(proxy)})
                    conn.close()
                    diff_counts = res["diff"]["counts"]
                    c = diff_counts
                    log.info("[envanter] #%d: +%d yeni · %d önem-artışı · %d yeni-canlı · %d yeni-TLS",
                             res["scan_id"], c["added"], c["escalated"], c["newly_live"], c["new_tls_err"])
                except Exception as exc:
                    log.warning("[envanter] kaydedilemedi: %s", exc)
            job["result"] = {"assets": assets, "counts": counts, "files": files,
                             "diff": diff_counts}
            job["status"] = "cancelled" if cancel.is_set() else "done"
        except Exception as exc:  # pragma: no cover
            job["status"] = "error"
            job["error"] = str(exc)
            job["log"].append(f"HATA: {exc}")
        finally:
            _CURRENT["log"] = None
    finally:
        _SCAN_LOCK.release()


# --- HTTP handler ------------------------------------------------------------
class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):  # konsolu sessizleştir
        pass

    def _send(self, code: int, body: bytes, ctype="application/json; charset=utf-8"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        # Yerel araç: önbellekleme istemiyoruz (panel güncellenince tarayıcı eski
        # sayfayı göstermesin).
        self.send_header("Cache-Control", "no-store, must-revalidate")
        self.send_header("X-API-Version", API_VERSION)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj, code=200):
        self._send(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"))

    def _gate(self, path: str) -> bool:
        """/api/* için kimlik + hız denetimi. Geçerse True; değilse yanıtı gönderip False."""
        if not path.startswith("/api/") or path == "/api/health":
            return True
        ip = self.client_address[0] if self.client_address else "?"
        if not _rate_ok(ip):
            self._json({"error": "hız sınırı aşıldı (dakikada %d)" % RATE_PER_MIN}, 429)
            return False
        if not _auth_ok(self.headers.get("Authorization")):
            self._send(401, json.dumps({"error": "yetkisiz: Bearer token gerekli"}).encode(),
                       "application/json; charset=utf-8")
            return False
        return True

    def do_GET(self):
        u = urlparse(self.path)
        if not self._gate(u.path):
            return
        if u.path == "/":
            return self._send(200, INDEX_HTML.encode("utf-8"), "text/html; charset=utf-8")
        if u.path == "/api/health":
            return self._json({"status": "ok", "service": "telco-asm-recon",
                               "api_version": API_VERSION, "auth": bool(AUTH_TOKEN)})
        if u.path == "/api/operators":
            qs = parse_qs(u.query)
            country = (qs.get("country", [""])[0]).strip()
            if not country:
                return self._json({"error": "ülke gerekli"}, 400)
            # Anonimlik: Tor/proxy seçiliyse operatör keşfi de (PeeringDB) oradan gider;
            # engellenirse doğrudan yalnız network.peeringdb_direct_fallback açıksa denenir.
            tor = qs.get("tor", ["0"])[0] in ("1", "true", "on")
            proxy, ua = _effective_network(qs.get("proxy", [""])[0], tor)
            try:
                engine = ReconEngine(proxy=proxy, user_agent=ua)
                ops = engine.find_operators_peeringdb(country, raise_errors=True)
            except OperatorLookupError as exc:
                return self._json({"error": str(exc)}, 502)
            ops.sort(key=lambda o: (o["name"] or "").lower())
            return self._json({"operators": ops, "direct": engine.peeringdb_used_direct})
        if u.path == "/api/network":
            # Anonimlik durumu. Dışarı istek yalnız ?tor=1 ile atılır (çıkış
            # doğrulaması); parametresiz çağrı anında ayarı döndürür. Proxy URL'si (parola içerebilir) dönmez.
            tor = parse_qs(u.query).get("tor", ["0"])[0] in ("1", "true", "on")
            proxy, ua = _effective_network(tor=tor)
            data = {"forced": _anonymity_forced(), "anonymous": bool(proxy),
                    "operators_direct_fallback": bool(
                        proxy and (CONFIG.get("network") or {}).get("peeringdb_direct_fallback")),
                    "verified": None, "exit_ip": None}
            if tor:
                try:
                    ok, ip = verify_anonymity(make_session(user_agent=ua, proxy=proxy))
                except RuntimeError:  # PySocks eksik
                    ok, ip = False, ""
                data.update(verified=ok, exit_ip=ip or None)
            return self._json(data)
        if u.path == "/api/job":
            jid = parse_qs(u.query).get("id", [""])[0]
            job = JOBS.get(jid)
            if not job:
                return self._json({"error": "iş bulunamadı"}, 404)
            return self._json({"status": job["status"], "log": job["log"],
                               "result": job.get("result"), "error": job.get("error"),
                               "cancelling": job["cancel"].is_set(),
                               "inflight": job["cancel"].inflight})
        if u.path == "/api/inventory":
            qs = parse_qs(u.query)
            label = (qs.get("label", [""])[0]).strip() or None
            try:
                conn = inventory.connect(DB_PATH)
                labels = [r["label"] for r in conn.execute(
                    "SELECT DISTINCT label FROM scans ORDER BY label").fetchall()]
                data = {
                    "labels": labels,
                    "stats": inventory.stats(conn, label),
                    "assets": inventory.list_assets(conn, label, present_only=False, limit=2000),
                    "events": inventory.recent_events(conn, label, limit=150),
                    "scans": inventory.list_scans(conn, label, limit=30),
                }
                conn.close()
            except Exception as exc:
                return self._json({"error": str(exc)}, 500)
            return self._json(data)
        if u.path == "/api/findings":
            label = parse_qs(u.query).get("label", [""])[0].strip() or None
            try:
                conn = inventory.connect(DB_PATH)
                try:
                    items = inventory.list_findings(conn, label)
                finally:
                    conn.close()
            except Exception as exc:
                return self._json({"error": str(exc)}, 500)
            return self._json({"findings": items})
        if u.path == "/api/files":
            # Diskteki tüm geçmiş tarama çıktıları (recon_*.{json,csv,html})
            cwd = Path.cwd()
            items = []
            for p in sorted(cwd.glob("recon_*"), key=lambda x: x.stat().st_mtime, reverse=True):
                if not (p.is_file() and FILE_RE.match(p.name)):
                    continue
                st = p.stat()
                items.append({"name": p.name, "ext": p.suffix.lstrip("."),
                              "size": st.st_size,
                              "mtime": datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M")})
            return self._json({"files": items})
        if u.path == "/api/file":
            name = parse_qs(u.query).get("name", [""])[0]
            if not FILE_RE.match(name) or not Path(name).is_file():
                return self._json({"error": "geçersiz dosya"}, 400)
            data = Path(name).read_bytes()
            ctype = ("application/json" if name.endswith(".json")
                     else "text/csv" if name.endswith(".csv") else "text/html")
            return self._send(200, data, ctype + "; charset=utf-8")
        return self._json({"error": "bulunamadı"}, 404)

    def do_POST(self):
        u = urlparse(self.path)
        if not self._gate(u.path):
            return
        if u.path == "/api/scan":
            length = int(self.headers.get("Content-Length", 0))
            try:
                params = json.loads(self.rfile.read(length) or b"{}")
            except Exception:
                return self._json({"error": "geçersiz gövde"}, 400)
            if not params.get("operators"):
                return self._json({"error": "operatör seçilmedi"}, 400)
            jid = uuid.uuid4().hex[:12]
            JOBS[jid] = {"status": "queued", "log": [], "result": None,
                         "cancel": CancelToken()}
            threading.Thread(target=_run_job, args=(jid, params), daemon=True).start()
            return self._json({"job_id": jid})
        if u.path == "/api/cancel":
            length = int(self.headers.get("Content-Length", 0))
            try:
                jid = json.loads(self.rfile.read(length) or b"{}").get("id", "")
            except Exception:
                jid = ""
            job = JOBS.get(jid)
            if not job:
                return self._json({"error": "iş bulunamadı"}, 404)
            job["cancel"].set()
            job["log"].append("[*] Durdurma istendi — yeni istek başlatılmıyor...")
            return self._json({"ok": True})
        if u.path == "/api/notice/draft":
            # Yalnız TASLAK üretir; e-posta göndermez. Metin kayıtlı bulgulardan kurulur.
            length = int(self.headers.get("Content-Length", 0))
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
                wanted = {(str(f["label"]), str(f["host"]), str(f["kind"])) for f in body["findings"]}
                lang = "tr" if body.get("lang") == "tr" else "en"
            except (ValueError, KeyError, TypeError, AttributeError):
                return self._json({"error": "geçersiz gövde"}, 400)
            try:
                conn = inventory.connect(DB_PATH)
                try:
                    groups = inventory.notice_groups(conn, wanted)
                finally:
                    conn.close()
            except Exception as exc:
                return self._json({"error": str(exc)}, 500)
            if not groups:
                return self._json({"error": "seçili bulgu bulunamadı; listeyi yenileyin"}, 404)
            return self._json({"drafts": [
                {"operator": g["operator"], "domain": g["domain"], "count": len(g["items"]),
                 "contacts": g["contacts"], "ip": g["ip"],
                 **findings.build_draft(g["domain"], g["items"], lang)} for g in groups]})
        if u.path == "/api/notice/abuse":
            # IP'nin resmi abuse adresi (RIPEstat). Tor/proxy ayarına uyar.
            length = int(self.headers.get("Content-Length", 0))
            try:
                ip = str(ipaddress.ip_address(json.loads(self.rfile.read(length) or b"{}")["ip"]))
            except (ValueError, KeyError, TypeError):
                return self._json({"error": "geçersiz IP"}, 400)
            proxy, ua = _effective_network()
            data = safe_get_json(
                make_session(retries=1, user_agent=ua or GENERIC_UA, proxy=proxy),
                f"https://stat.ripe.net/data/abuse-contact-finder/data.json?resource={ip}", timeout=20)
            if data is None:
                return self._json({"error": "RIPEstat yanıt vermedi; sonra tekrar deneyin"}, 502)
            mails = (data.get("data") or {}).get("abuse_contacts") or []
            return self._json({"contacts": [
                {"value": m, "type": "email", "source": f"RIPE abuse kaydı ({ip})"}
                for m in mails if findings.valid_email(m)]})
        if u.path == "/api/inventory/delete":
            # {"label": "nl"} -> hedefin tamamı | {"assets": [{"label","host"}, ...]} -> seçililer
            length = int(self.headers.get("Content-Length", 0))
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
                label = body.get("label")
                items = [(a["label"], a["host"]) for a in body.get("assets") or []]
                valid = (isinstance(label, str) and label and not items) or (
                    label is None and items and all(isinstance(x, str) for it in items for x in it))
            except (ValueError, KeyError, TypeError, AttributeError):
                valid = False
            if not valid:
                return self._json({"error": "geçersiz gövde"}, 400)
            try:
                saved = inventory.backup(DB_PATH)  # yedek alınamazsa silme yapılmaz
                conn = inventory.connect(DB_PATH)
                try:
                    n = (inventory.delete_label(conn, label)["assets"] if label
                         else inventory.delete_assets(conn, items))
                finally:
                    conn.close()
            except Exception as exc:
                return self._json({"error": str(exc)}, 500)
            return self._json({"deleted": n, "backup": saved})
        if u.path == "/api/delete":
            length = int(self.headers.get("Content-Length", 0))
            try:
                names = json.loads(self.rfile.read(length) or b"{}").get("names", [])
            except Exception:
                return self._json({"error": "geçersiz gövde"}, 400)
            deleted, errors = [], []
            cwd = Path.cwd().resolve()
            for name in names if isinstance(names, list) else []:
                # Güvenlik: yalnız recon_*.{json,csv,html} ve çalışma dizini içinde (traversal engeli)
                if not isinstance(name, str) or not FILE_RE.match(name):
                    errors.append(name)
                    continue
                p = Path(name)
                try:
                    if p.resolve().parent == cwd and p.is_file():
                        p.unlink()
                        deleted.append(name)
                    else:
                        errors.append(name)
                except Exception:
                    errors.append(name)
            return self._json({"deleted": deleted, "errors": errors})
        return self._json({"error": "bulunamadı"}, 404)


INDEX_HTML = r"""<!doctype html><html lang="tr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>telco-asm-recon · Keşif Paneli</title>
<style>
 /* ss7-monitor tasarım dili: koyu tema, lacivert-indigo marka, Segoe UI */
 :root{
   --bg:#0e1116; --card:#181c22; --field:#252a32; --field2:#1b212b;
   --line:rgba(255,255,255,.06); --line2:rgba(255,255,255,.08);
   --fg:#f7f8fa; --fg2:#d8dce3; --mut:#8b93a1; --mut2:#6a7280;
   --indigo:#3d63b3; --indigo6:#244a99; --indigo4:#6286cc; --indigo3:#8eaadf; --indigo7:#1c3c80;
   --ok:#34d399; --warn:#facc15; --bad:#ef4444;
 }
 *{box-sizing:border-box}
 html,body{margin:0}
 body{font:14px/1.55 "Segoe UI Variable Text","Segoe UI",system-ui,-apple-system,BlinkMacSystemFont,sans-serif;
   background:var(--bg);color:var(--fg2);-webkit-font-smoothing:antialiased}
 .mut{color:var(--mut)}
 a{color:var(--indigo3);text-decoration:none} a:hover{text-decoration:underline}
 ::selection{background:rgba(98,134,204,.35)}
 :focus-visible{outline:2px solid rgba(61,99,179,.8);outline-offset:2px}
 ::-webkit-scrollbar{width:10px;height:10px}
 ::-webkit-scrollbar-thumb{background:rgba(255,255,255,.14);border-radius:9999px;border:3px solid transparent;background-clip:content-box}
 td,.mono,.st,.score{font-variant-numeric:tabular-nums}
 @keyframes slideIn{from{opacity:0;transform:translateY(-8px)}to{opacity:1;transform:none}}
 @keyframes ping{75%,100%{transform:scale(2);opacity:0}}

 /* Üst çubuk (h-48, sticky, blur) */
 .top{position:sticky;top:0;z-index:40;display:flex;height:48px;align-items:center;gap:16px;
   padding:0 16px;border-bottom:1px solid var(--line);
   background:rgba(14,17,22,.82);backdrop-filter:blur(10px)}
 .brand{display:flex;align-items:center;gap:8px;flex:0 0 auto;background:none;border:0;cursor:pointer;padding:4px}
 .mark{display:grid;height:24px;width:24px;place-items:center;border-radius:6px;
   background:rgba(61,99,179,.15);box-shadow:inset 0 0 0 1px rgba(98,134,204,.3)}
 .mark span{height:8px;width:8px;border-radius:3px;background:var(--indigo4)}
 .brand b{font-size:14px;font-weight:600;letter-spacing:-.2px;color:var(--fg)}
 .vdiv{height:20px;width:1px;background:var(--line2);flex:0 0 auto}
 .tabs{display:flex;align-items:center;gap:2px;flex:1;min-width:0}
 .tab{display:flex;height:32px;align-items:center;gap:6px;border:0;background:none;cursor:pointer;
   border-radius:6px;padding:0 12px;font-size:13px;font-weight:500;color:var(--mut)}
 .tab:hover{background:rgba(255,255,255,.04);color:var(--fg2)}
 .tab.active{background:rgba(255,255,255,.07);color:var(--fg)}
 .tab .badge{border-radius:999px;background:rgba(61,99,179,.9);color:#fff;font-size:10px;font-weight:700;
   padding:1px 6px;line-height:1.4;font-family:ui-monospace,monospace}
 .status{display:inline-flex;align-items:center;gap:7px;border-radius:999px;background:rgba(255,255,255,.04);
   box-shadow:inset 0 0 0 1px var(--line);padding:5px 11px;font-size:12px;color:var(--mut);flex:0 0 auto}
 .status .d{width:7px;height:7px;border-radius:50%;background:var(--ok)}

 main{max-width:1180px;margin:0 auto;padding:22px 16px 60px}
 section{animation:slideIn .18s ease}

 /* Kartlar */
 .card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:18px 20px;margin-bottom:18px}
 .chead{display:flex;align-items:center;gap:10px;margin-bottom:16px}
 .chead .ix{display:grid;height:22px;width:22px;place-items:center;border-radius:6px;background:rgba(255,255,255,.05);
   box-shadow:inset 0 0 0 1px var(--line);font-size:11px;font-weight:700;color:var(--indigo3);flex:0 0 auto}
 .chead h2{margin:0;font-size:14px;font-weight:600;color:var(--fg)} .chead .sub{color:var(--mut);font-size:12.5px}

 /* Form */
 label.lbl{display:block;font-size:12px;color:var(--mut);margin-bottom:6px}
 input,button,select{font:inherit;color:var(--fg2)}
 input[type=text],input[type=number],input[type=search],select{background:var(--field);
   border:1px solid var(--line2);border-radius:8px;padding:8px 11px;transition:border-color .15s,box-shadow .15s}
 input:focus,select:focus{outline:none;border-color:rgba(61,99,179,.7);box-shadow:0 0 0 3px rgba(61,99,179,.15)}
 input::placeholder{color:var(--mut2)}
 input[type=checkbox]{width:15px;height:15px;accent-color:var(--indigo)}
 .row{display:flex;gap:14px;align-items:flex-end;flex-wrap:wrap}
 .check{display:inline-flex;gap:8px;align-items:center;font-size:13px;color:var(--fg2);cursor:pointer;user-select:none}
 button{border:0;border-radius:6px;padding:8px 16px;cursor:pointer;font-weight:600;font-size:13px;
   background:var(--indigo6);color:#fff;transition:background .15s,opacity .15s}
 button:hover{background:var(--indigo)} button:disabled{opacity:.45;cursor:not-allowed}
 button.sec{background:rgba(255,255,255,.05);box-shadow:inset 0 0 0 1px var(--line2);color:var(--fg2);font-weight:500}
 button.sec:hover{background:rgba(255,255,255,.09)}
 button.danger{background:#b91c1c} button.danger:hover{background:#dc2626}
 button.sm{padding:5px 11px;font-size:12.5px}

 /* Operatör listesi */
 .ops{max-height:300px;overflow:auto;border:1px solid var(--line2);border-radius:8px;margin-top:12px;background:var(--bg)}
 .op{display:flex;gap:11px;padding:9px 13px;border-bottom:1px solid var(--line);align-items:center;cursor:pointer}
 .op:last-child{border-bottom:0} .op:hover{background:rgba(255,255,255,.03)}
 .op input{width:15px;height:15px;accent-color:var(--indigo)}
 .op code{color:var(--indigo3);font-size:12px;background:rgba(255,255,255,.05);padding:1px 7px;border-radius:5px;font-family:ui-monospace,monospace}
 .op b{font-weight:600;color:var(--fg)} .op .web{color:var(--mut);font-size:12px;margin-left:auto}

 /* Uyarı kutuları */
 .warn{display:flex;gap:9px;padding:11px 13px;border-radius:9px;font-size:12.5px;line-height:1.5;margin-top:16px}
 .warn.base{background:rgba(250,204,21,.07);box-shadow:inset 0 0 0 1px rgba(250,204,21,.25);color:#f3d494}
 .warn.hot{background:rgba(239,68,68,.08);box-shadow:inset 0 0 0 1px rgba(239,68,68,.3);color:#f6b4b4}

 /* Durum + log */
 .statusline{display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;gap:12px}
 .pill{display:inline-flex;align-items:center;gap:8px;font-size:12.5px;font-weight:600;padding:5px 12px;border-radius:999px;
   background:rgba(255,255,255,.04);box-shadow:inset 0 0 0 1px var(--line)}
 .pill .sp{width:8px;height:8px;border-radius:50%;background:var(--mut)}
 .pill.run .sp{background:var(--warn);animation:pulse 1.1s infinite}
 .pill.done .sp{background:var(--ok)} .pill.err .sp{background:var(--bad)} .pill.cancel .sp{background:var(--mut)}
 @keyframes pulse{0%,100%{opacity:1}50%{opacity:.3}}
 #log{background:#070a0f;border:1px solid var(--line);border-radius:9px;padding:12px 14px;
   font-family:ui-monospace,"Cascadia Mono",Consolas,monospace;font-size:12px;white-space:pre-wrap;
   max-height:260px;overflow:auto;color:#9fb0c3}

 /* KPI */
 .kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(128px,1fr));gap:12px;margin-bottom:18px}
 .kpi{position:relative;background:rgba(255,255,255,.02);border:1px solid var(--line);border-radius:10px;padding:13px 15px;overflow:hidden}
 .kpi::before{content:"";position:absolute;left:0;top:0;bottom:0;width:3px;background:var(--mut)}
 .kpi.high::before{background:var(--bad)} .kpi.med::before{background:var(--warn)}
 .kpi.low::before{background:var(--indigo4)} .kpi.api::before{background:var(--ok)} .kpi.tot::before{background:var(--indigo)}
 .kpi .n{font-size:24px;font-weight:700;letter-spacing:-.5px;color:var(--fg)} .kpi .l{color:var(--mut);font-size:12px;margin-top:2px}
 .kpi.high .n{color:#fca5a5} .kpi.med .n{color:#fde047} .kpi.low .n{color:var(--indigo3)} .kpi.api .n{color:var(--ok)}

 /* Araç çubuğu */
 .toolbar{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-bottom:14px}
 .toolbar input[type=search]{min-width:230px;flex:1}
 .toolbar .cnt{margin-left:auto;color:var(--mut);font-size:12.5px}

 /* Tablo */
 .tablewrap{border:1px solid var(--line);border-radius:12px;overflow:auto;max-height:560px}
 table{width:100%;border-collapse:collapse;font-size:13px}
 th,td{padding:9px 13px;text-align:left;border-bottom:1px solid var(--line);vertical-align:top}
 thead th{color:var(--mut);background:var(--field2);position:sticky;top:0;font-weight:600;font-size:11px;
   text-transform:uppercase;letter-spacing:.5px;z-index:1}
 tbody tr:hover{background:rgba(255,255,255,.03)} tbody tr.hide{display:none} tbody tr:last-child td{border-bottom:0}
 .score{font-weight:700}
 .sev{display:inline-block;padding:2px 9px;border-radius:999px;font-size:11px;font-weight:700;white-space:nowrap;box-shadow:inset 0 0 0 1px transparent}
 .sv-high{color:#fca5a5;background:rgba(239,68,68,.1);box-shadow:inset 0 0 0 1px rgba(239,68,68,.2)}
 .sv-med{color:#fde047;background:rgba(250,204,21,.1);box-shadow:inset 0 0 0 1px rgba(250,204,21,.2)}
 .sv-low{color:var(--indigo3);background:rgba(61,99,179,.12);box-shadow:inset 0 0 0 1px rgba(61,99,179,.25)}
 .sv-info{color:var(--mut);background:rgba(255,255,255,.05)}
 .host a{color:var(--fg2);font-weight:600} .host a:hover{color:var(--indigo3)}
 .apibadge{display:inline-block;padding:2px 8px;border-radius:5px;font-size:11px;font-weight:600;white-space:nowrap;margin-right:4px}
 .ab-sure{color:var(--ok);background:rgba(52,211,153,.13)} .ab-maybe{color:#fde047;background:rgba(250,204,21,.12)}
 .ab-web{color:var(--mut);background:rgba(255,255,255,.05)} .ab-doc{color:var(--indigo3);background:rgba(61,99,179,.18)}
 .ab-tech{color:#d8b4fe;background:rgba(192,132,252,.15)}
 .ab-wk{color:#7dd3fc;background:rgba(56,189,248,.14)}
 .ab-cam{color:#f0abfc;background:rgba(217,70,239,.14)}
 .ab-cam-corroborated{color:#fca5a5;background:rgba(239,68,68,.16)}
 .ab-cam-archive_only{color:var(--mut);background:rgba(255,255,255,.05)}
 /* Envanter olay rozetleri */
 .evlist{display:flex;flex-direction:column;gap:7px;max-height:320px;overflow:auto}
 .ev{display:flex;align-items:center;gap:10px;font-size:13px;padding:7px 11px;border-radius:8px;
   background:rgba(255,255,255,.02);border:1px solid var(--line)}
 .ev .host{font-weight:600;color:var(--fg2)} .ev .when{margin-left:auto;color:var(--mut);font-size:12px}
 .evt{display:inline-block;padding:2px 9px;border-radius:999px;font-size:11px;font-weight:700;white-space:nowrap}
 .evt-new{color:var(--ok);background:rgba(52,211,153,.13)}
 .evt-escalated{color:#fca5a5;background:rgba(239,68,68,.12)}
 .evt-newly_live{color:var(--indigo3);background:rgba(61,99,179,.15)}
 .evt-new_tls_err{color:#fde047;background:rgba(250,204,21,.12)}
 .evt-removed{color:var(--mut);background:rgba(255,255,255,.05)}
 .gone{opacity:.5}
 .diffbar{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:14px;font-size:12.5px;color:var(--mut)}
 .diffbar .chip{padding:3px 10px;border-radius:999px;background:rgba(255,255,255,.04);box-shadow:inset 0 0 0 1px var(--line)}
 .st{font-family:ui-monospace,Consolas,monospace;font-size:12px;color:#aeb6c7;white-space:nowrap}
 .reasons{color:#aeb6c7;font-size:12px}
 .empty{padding:40px;text-align:center;color:var(--mut)}
 .files{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:14px;font-size:13px;color:var(--mut)}
 footer{max-width:1180px;margin:0 auto;padding:0 16px 40px;color:var(--mut2);font-size:12px}
</style></head><body>

<div class="top">
  <button class="brand" onclick="setTab('kesif')">
    <span class="mark"><span></span></span><b>telco-asm-recon</b>
  </button>
  <div class="vdiv"></div>
  <div class="tabs">
    <button class="tab active" data-tab="kesif" onclick="setTab('kesif')">Keşif</button>
    <button class="tab" data-tab="sonuc" onclick="setTab('sonuc')">Sonuçlar <span class="badge" id="tabCount" style="display:none">0</span></button>
    <button class="tab" data-tab="bulgu" onclick="setTab('bulgu')">Bulgular <span class="badge" id="fndCount" style="display:none">0</span></button>
    <button class="tab" data-tab="envanter" onclick="setTab('envanter')">Envanter <span class="badge" id="invCount" style="display:none">0</span></button>
    <button class="tab" data-tab="gecmis" onclick="setTab('gecmis')">Geçmiş <span class="badge" id="histCount" style="display:none">0</span></button>
  </div>
  <span class="status" id="netStatus" role="status"><span class="d"></span> <span id="netText">Ağ durumu…</span></span>
  <span class="status" style="margin-left:0"><span class="d"></span> 127.0.0.1 · yalnız yerel</span>
</div>

<main>
 <section id="tab-kesif">
  <div class="card" id="cfgCard">
   <div class="chead"><span class="ix">1</span><h2>Hedef &amp; operatör seçimi</h2>
     <span class="sub">Ülke gir, operatörleri getir, taranacakları seç.</span></div>
   <div class="row">
    <div><label class="lbl">Ülke adı veya 2-harf ISO kodu</label>
     <input type="text" id="country" placeholder="TR, FR, KW, DE, GB…" style="width:230px"></div>
    <button id="btnOps">Operatörleri getir</button>
    <div><label class="lbl">Subdomain limiti</label><input type="number" id="maxSubs" value="300" style="width:120px"></div>
    <label class="check"><input type="checkbox" id="probe" checked> HTTP canlılık + TLS</label>
    <label class="check"><input type="checkbox" id="shodan" checked> Shodan zenginleştirme <span class="mut">(pasif)</span></label>
    <label class="check"><input type="checkbox" id="apiDocs"> API dokümanı kontrolü <span class="mut">(aktif)</span></label>
    <label class="check"><input type="checkbox" id="wellknown"> Well-known dosya keşfi <span class="mut">(aktif)</span></label>
    <label class="check"><input type="checkbox" id="tor"> Tor üzerinden <span class="mut">(anonim)</span></label>
   </div>
   <div class="warn hot" id="opsMsg" role="alert" style="display:none"></div>
   <div id="opsWrap" style="display:none">
    <div class="row" style="margin-top:14px">
     <button class="sec sm" id="selAll">Tümünü seç</button>
     <button class="sec sm" id="selNone">Temizle</button>
     <span class="mut" id="opCount" style="font-size:12.5px"></span>
    </div>
    <div class="ops" id="ops"></div>
    <div class="row" style="margin-top:14px"><button id="btnScan">▶ Taramayı başlat</button></div>
   </div>
   <div class="warn base" id="warnBase">⚠ Bu araç yalnız keşif yapar (exploit/DoS yok). Yalnızca sahibi olduğunuz
    ya da yazılı pentest kapsamındaki varlıklarda çalıştırın; bulguları sorumlu ifşa ile iletin.</div>
   <div class="warn hot" id="warnActive" style="display:none">🔴 <b>Aktif mod:</b> “API dokümanı kontrolü” ya da
    “Well-known” açık — canlı host’lara doğrudan GET atılır. Yalnız <b>yetkili kapsamda</b> kullanın.</div>
   <div class="warn base" id="warnTor" style="display:none">🧅 <span><b>Tor:</b> Tarama trafiği Tor üzerinden (uzak DNS + DoH).
    <b>Tor’un 127.0.0.1:9050’de çalışması gerekir.</b> Tarama öncesi anonimlik doğrulanır;
    doğrulanamazsa tarama güvenlik için iptal edilir.
    <span id="opsDirect" style="display:none"><br>⚠ <b>Operatör listesi istisnası:</b> PeeringDB Tor çıkışını
    engellerse liste doğrudan alınır; bu sorguda gerçek IP’niz PeeringDB’ye görünür.</span></span></div>
  </div>

  <div class="card" id="runPanel" style="display:none">
   <div class="statusline">
    <span class="pill" id="statusPill"><span class="sp"></span><span id="status">Hazır</span></span>
    <button id="btnStop" class="sec sm danger" style="color:#fff">■ Durdur</button>
   </div>
   <div id="log"></div>
  </div>
 </section>

 <section id="tab-sonuc" style="display:none">
  <div class="card" id="resPanel">
   <div class="chead"><span class="ix">✓</span><h2>Sonuçlar</h2>
     <span class="sub">Skorlar pasif sinyallere dayalı inceleme önceliğidir — zafiyet kanıtı değildir.</span></div>
   <div class="kpis" id="kpis"></div>
   <div class="files" id="files"></div>
   <div class="toolbar">
    <input id="q" type="search" placeholder="Ara: host veya gerekçe…">
    <select id="fsev"><option value="">Öncelik: hepsi</option><option>YÜKSEK</option><option>ORTA</option><option>DÜŞÜK</option><option>BİLGİ</option></select>
    <select id="fcls"><option value="">Sınıf: hepsi</option><option value="ANA-ASN">ANA-ASN</option><option value="GRUP-ASN">GRUP-ASN</option><option value="DIŞ/CDN">DIŞ/CDN</option><option value="ÇÖZÜLEMEDİ">Çözülemedi</option></select>
    <select id="fapi"><option value="">API: hepsi</option><option value="sure">API (kesin)</option><option value="maybe">API (olası)</option><option value="web">Web</option></select>
    <label class="check"><input type="checkbox" id="flive"> Yalnız canlı</label>
    <span class="cnt" id="cnt"></span>
   </div>
   <div class="tablewrap"><table id="tbl">
    <thead><tr><th style="width:52px">Skor</th><th style="width:78px">Öncelik</th><th>Host</th>
      <th style="width:160px">API / Teknoloji</th><th style="width:150px">Durum</th><th>IP / Sınıf</th><th>Gerekçe</th></tr></thead>
    <tbody></tbody></table></div>
  </div>
 </section>

 <section id="tab-bulgu" style="display:none">
  <div class="card">
   <div class="chead"><span class="ix">!</span><h2>Güvenlik bulguları</h2>
     <span class="sub">Kayıtlı tarama yanıtlarından çıkarılır; açıklar denenmez. “Olası” olanlar yanlış alarm olabilir.</span></div>
   <div class="toolbar">
    <select id="fndLabel"><option value="">Hedef: hepsi</option></select>
    <input id="fndQ" type="search" placeholder="Ara: host, bulgu…" style="min-width:180px">
    <select id="fndSev"><option value="">Önem: hepsi</option><option>YÜKSEK</option><option>ORTA</option><option>DÜŞÜK</option><option>BİLGİ</option></select>
    <select id="fndConf"><option value="">Güven: hepsi</option><option>doğrulandı</option><option>olası</option></select>
    <button class="sec sm" id="fndRefresh">↻ Yenile</button>
    <span class="cnt" id="fndCnt"></span>
    <select id="fndLang" aria-label="Taslak dili"><option value="en">Mail dili: İngilizce</option><option value="tr">Mail dili: Türkçe</option></select>
    <button class="sm" id="fndDraft" disabled>Bildirim hazırla</button>
   </div>
   <div class="tablewrap" style="max-height:460px"><table id="fndTbl">
    <thead><tr><th style="width:34px"><input type="checkbox" id="fndAll" title="Görünenlerin tümünü seç" aria-label="Görünenlerin tümünü seç"></th>
      <th style="width:78px">Önem</th><th style="width:100px">Güven</th><th>Host</th><th>Bulgu</th><th>Kanıt</th><th style="width:70px">Hedef</th></tr></thead>
    <tbody></tbody></table></div>
  </div>
  <div id="drafts"></div>
 </section>

 <section id="tab-envanter" style="display:none">
  <div class="card">
   <div class="chead"><span class="ix">▦</span><h2>Varlık envanteri</h2>
     <span class="sub">Taramalar arası kalıcı kayıt — ilk/son görülme, önem geçmişi, değişiklikler.</span></div>
   <div class="kpis" id="invKpis"></div>
   <div class="toolbar">
    <select id="invLabel"><option value="">Hedef: hepsi</option></select>
    <input id="invQ" type="search" placeholder="Ara: host…" style="min-width:200px">
    <select id="invSev"><option value="">Öncelik: hepsi</option><option>YÜKSEK</option><option>ORTA</option><option>DÜŞÜK</option><option>BİLGİ</option></select>
    <label class="check"><input type="checkbox" id="invPresent" checked> Yalnız mevcut</label>
    <button class="sec sm" id="invRefresh">↻ Yenile</button>
    <span class="cnt" id="invCnt"></span>
    <button class="danger sm" id="invDelSel" style="color:#fff" disabled>Seçilenleri sil</button>
    <button class="danger sm" id="invDelLabel" style="color:#fff" disabled>Hedefi tamamen sil</button>
   </div>
   <div class="tablewrap" style="max-height:420px"><table id="invTbl">
    <thead><tr><th style="width:34px"><input type="checkbox" id="invAll" title="Görünenlerin tümünü seç" aria-label="Görünenlerin tümünü seç"></th><th style="width:52px">Skor</th><th style="width:78px">Öncelik</th><th>Host</th>
      <th style="width:90px">Hedef</th><th style="width:70px">Durum</th>
      <th style="width:150px">İlk görülme</th><th style="width:150px">Son görülme</th></tr></thead>
    <tbody></tbody></table></div>
  </div>
  <div class="card">
   <div class="chead"><span class="ix">Δ</span><h2>Son değişiklikler</h2>
     <span class="sub">Yeni varlık · önem artışı · yeni canlı · yeni TLS hatası · kaybolan.</span></div>
   <div id="invEvents"></div>
  </div>
 </section>

 <section id="tab-gecmis" style="display:none">
  <div class="card">
   <div class="chead"><span class="ix">⏱</span><h2>Geçmiş taramalar</h2>
     <span class="sub">Bu makinedeki tüm tarama çıktıları (recon_*). İndir veya diskten sil.</span></div>
   <div class="toolbar">
    <button class="sec sm" id="histRefresh">↻ Yenile</button>
    <input id="histQ" type="search" placeholder="Ara: dosya adı…" style="min-width:200px">
    <span class="cnt" id="histCnt"></span>
    <button class="danger sm" id="histDelSel" style="color:#fff" disabled>Seçilenleri sil</button>
    <button class="danger sm" id="histDelAll" style="color:#fff">Tümünü sil</button>
   </div>
   <div class="tablewrap"><table id="histTbl">
    <thead><tr><th style="width:34px"><input type="checkbox" id="histAll" title="Görünenlerin tümünü seç" aria-label="Görünenlerin tümünü seç"></th>
      <th>Dosya</th><th style="width:70px">Tür</th><th style="width:90px">Boyut</th>
      <th style="width:140px">Tarih</th><th style="width:150px">İşlem</th></tr></thead>
    <tbody></tbody></table></div>
  </div>
 </section>
</main>
<footer>telco-asm-recon · yalnız yetkili hedeflerde kullanın · çıktılar yalnızca bu makinede saklanır</footer>

<script>
// API token (ağa açık mikroservis modu): ?token=... ya da localStorage.
const TOKEN=new URLSearchParams(location.search).get('token')||localStorage.getItem('asm_token')||'';
if(TOKEN) localStorage.setItem('asm_token',TOKEN);
const _fetch=window.fetch.bind(window);
window.fetch=(u,o={})=>_fetch(u,(TOKEN&&typeof u==='string'&&u.startsWith('/api/'))
  ?{...o,headers:{...(o.headers||{}),Authorization:'Bearer '+TOKEN}}:o);
const $=s=>document.querySelector(s);
let OPS=[], CURJOB=null, ASSETS=[];
const esc=s=>(s==null?'':String(s)).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));

function setTab(name){
  document.querySelectorAll('.tab').forEach(t=>t.classList.toggle('active',t.dataset.tab===name));
  $('#tab-kesif').style.display = name==='kesif'?'':'none';
  $('#tab-sonuc').style.display = name==='sonuc'?'':'none';
  $('#tab-bulgu').style.display = name==='bulgu'?'':'none';
  if(name==='bulgu') loadFindings();
  $('#tab-envanter').style.display = name==='envanter'?'':'none';
  $('#tab-gecmis').style.display = name==='gecmis'?'':'none';
  if(name==='gecmis') loadHistory();
  if(name==='envanter') loadInventory();
}

function upActive(){ $('#warnActive').style.display=($('#apiDocs').checked||$('#wellknown').checked)?'flex':'none'; }
$('#apiDocs').onchange=upActive; $('#wellknown').onchange=upActive;
// Üst çubuk: trafiğin Tor'dan mı gerçek IP'den mi çıkacağını gösterir.
let NETSEQ=0;
async function refreshNet(){
  const seq=++NETSEQ, dot=$('#netStatus .d'), on=$('#tor').checked;
  const show=(color,txt)=>{ dot.style.background=color; $('#netText').textContent=txt; };
  $('#warnTor').style.display=on?'flex':'none';
  show('var(--mut2)', on?'Tor doğrulanıyor…':'Ağ durumu…');
  try{
    const r=await fetch('/api/network'+(on?'?tor=1':'')); const d=await r.json();
    if(seq!==NETSEQ) return;  // bu arada kutu değişti; eski yanıtı yok say
    if(!r.ok) throw new Error(d.error||r.status);
    if(d.forced){ $('#tor').checked=true; $('#tor').disabled=true;
      $('#tor').parentElement.title='config.yaml ile zorunlu';
      if(!on) return refreshNet(); }  // kutuyu hemen kilitle, sonra çıkışı doğrula
    $('#opsDirect').style.display=d.operators_direct_fallback?'':'none';
    if(!d.anonymous) show('var(--warn)','Tor kapalı · gerçek IP');
    else if(d.verified) show('var(--ok)','Tor açık · çıkış '+d.exit_ip);
    else show('var(--bad)','Tor doğrulanamadı');
  }catch(e){ if(seq===NETSEQ) show('var(--bad)','Ağ durumu alınamadı'); }
}
$('#tor').onchange=refreshNet; refreshNet();

function opsMsg(m){ $('#opsMsg').textContent=m||''; $('#opsMsg').style.display=m?'flex':'none'; }
$('#btnOps').onclick=async()=>{
  opsMsg('');
  const c=$('#country').value.trim(); if(!c)return;
  $('#btnOps').disabled=true; $('#btnOps').textContent='Getiriliyor…';
  try{
    const r=await fetch('/api/operators?country='+encodeURIComponent(c)+($('#tor').checked?'&tor=1':''));
    const d=await r.json();
    if(!r.ok) throw new Error(d.error||('HTTP '+r.status));
    OPS=d.operators||[];
    const box=$('#ops'); box.innerHTML='';
    OPS.forEach((o,i)=>{
      const row=document.createElement('label'); row.className='op';
      row.innerHTML=`<input type="checkbox" data-i="${i}"> <code>AS${o.asn}</code> <b>${esc(o.name)}</b>
        <span class="web">${esc(o.website||'')}</span>`;
      box.appendChild(row);
    });
    $('#opCount').textContent=OPS.length+' operatör bulundu'+(d.direct?' · Tor engellendi, liste doğrudan alındı':'');
    $('#opsWrap').style.display= OPS.length?'block':'none';
    if(!OPS.length) opsMsg('Bu ülke için operatör bulunamadı.');
  }catch(e){ OPS=[]; $('#opsWrap').style.display='none'; opsMsg('Operatör listesi alınamadı: '+e.message); }
  finally{ $('#btnOps').disabled=false; $('#btnOps').textContent='Operatörleri getir'; }
};
$('#country').addEventListener('keydown',e=>{if(e.key==='Enter')$('#btnOps').click();});
$('#selAll').onclick=()=>document.querySelectorAll('#ops input').forEach(c=>c.checked=true);
$('#selNone').onclick=()=>document.querySelectorAll('#ops input').forEach(c=>c.checked=false);

$('#btnScan').onclick=async()=>{
  const chosen=[...document.querySelectorAll('#ops input:checked')].map(c=>OPS[+c.dataset.i]);
  if(!chosen.length){alert('En az bir operatör seçin');return;}
  $('#btnScan').disabled=true;
  setTab('kesif'); $('#runPanel').style.display='block';
  $('#log').textContent=''; setStatus('queued');
  const body={operators:chosen,label:$('#country').value.trim()||'tarama',
    max_subs:+$('#maxSubs').value||300, probe:$('#probe').checked, api_docs:$('#apiDocs').checked,
    wellknown:$('#wellknown').checked, shodan:$('#shodan').checked, tor:$('#tor').checked};
  const r=await fetch('/api/scan',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  const d=await r.json();
  if(d.error){ setStatus('error','Hata: '+d.error); $('#btnScan').disabled=false; return; }
  CURJOB=d.job_id; $('#btnStop').disabled=false; $('#btnStop').textContent='■ Durdur';
  poll(d.job_id);
};
$('#btnStop').onclick=async()=>{
  if(!CURJOB)return;
  $('#btnStop').disabled=true; $('#btnStop').textContent='Durduruluyor…';
  await fetch('/api/cancel',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({id:CURJOB})});
};

function setStatus(st,txt){
  const map={queued:['','Sıraya alındı…'],running:['run','Taranıyor…'],done:['done','Tamamlandı'],
    cancelled:['cancel','İptal edildi (kısmi sonuç)'],error:['err','Hata']};
  const [cls,def]=map[st]||['',st];
  $('#statusPill').className='pill '+cls; $('#status').textContent=txt||def;
}

async function poll(jid){
  const r=await fetch('/api/job?id='+jid); const d=await r.json();
  $('#log').textContent=(d.log||[]).join('\n'); $('#log').scrollTop=1e9;
  if(d.status==='running'||d.status==='queued')
    setStatus(d.status, d.cancelling?`Durduruluyor… ${d.inflight} istek bekleniyor`:undefined);
  if(d.status==='done'||d.status==='cancelled'){
    setStatus(d.status); if(d.result) render(d.result);
    $('#btnScan').disabled=false; $('#btnStop').disabled=true; CURJOB=null;
    if(d.status==='cancelled') drain(jid,d);
    return;
  }
  if(d.status==='error'){ setStatus('error','Hata: '+(d.error||'bilinmiyor'));
    $('#btnScan').disabled=false; $('#btnStop').disabled=true; CURJOB=null; return; }
  setTimeout(()=>poll(jid),d.cancelling?300:1500);
}
// İptalden sonra arkada kapanan istekleri gösterir (yeni tarama başlarsa bırakır).
async function drain(jid,d){
  while(!CURJOB && !$('#btnScan').disabled){
    if(!d.inflight){ setStatus('cancelled'); return; }
    setStatus('cancelled',`İptal edildi (kısmi sonuç) · arkada ${d.inflight} istek kapanıyor`);
    await new Promise(r=>setTimeout(r,1000));
    try{ d=await (await fetch('/api/job?id='+jid)).json(); }catch(e){ return; }
  }
}

function apiBadge(L){
  const a=(L&&L.api)||{}; let cls='ab-web',txt='—';
  if(a.verdict==='API'&&a.confidence==='kesin'){cls='ab-sure';txt='API'+(a.gateway?' · '+a.gateway:'');}
  else if(a.verdict==='API'){cls='ab-maybe';txt='API?';}
  else if(a.verdict==='Web'){cls='ab-web';txt='Web';}
  let html=`<span class="apibadge ${cls}">${esc(txt)}</span>`;
  if(L&&L.api_docs&&L.api_docs.length){
    const kinds=[...new Set(L.api_docs.map(d=>d.kind))].join(',');
    html+=`<span class="apibadge ab-doc" title="${esc(kinds)}">DOC</span>`;
  }
  (L&&L.tech||[]).filter(t=>t.sensitive).slice(0,2).forEach(t=>{
    html+=`<span class="apibadge ab-tech">${esc(t.name)}</span>`;
  });
  const cam=L&&L.camara;
  if(cam&&(cam.families&&cam.families.length||cam.portal)){
    const srcLbl={corroborated:'CAMARA✓',live_observed:'CAMARA',archive_only:'CAMARA~'}[cam.source]||'CAMARA';
    const fams=(cam.families||[]).join(', ')||(cam.portal?'portal':'');
    html+=`<span class="apibadge ab-cam ab-cam-${esc(cam.source||'x')}" title="${esc(cam.source+' — '+fams)}">${esc(srcLbl)}</span>`;
  }
  const wk=L&&L.wellknown;
  if(wk&&(Object.keys(wk.found||{}).length)){
    const bits=[];
    if((wk.new_hosts||[]).length) bits.push((wk.new_hosts.length)+' yeni host');
    if((wk.security||{}).contact) bits.push('ifşa iletişimi');
    html+=`<span class="apibadge ab-wk" title="${esc(Object.keys(wk.found).join(', ')+(bits.length?' — '+bits.join(', '):''))}">WK${bits.length?' · '+bits.join(' · '):''}</span>`;
  }
  return html;
}

function render(res){
  const old=$('#diffbar'); if(old) old.remove();
  const c=res.counts||{}; ASSETS=res.assets||[];
  const apiCount=ASSETS.filter(a=>((a.live||{}).api||{}).verdict==='API').length;
  $('#kpis').innerHTML=`
    <div class="kpi high"><div class="n">${c.high||0}</div><div class="l">YÜKSEK öncelik</div></div>
    <div class="kpi med"><div class="n">${c.med||0}</div><div class="l">ORTA öncelik</div></div>
    <div class="kpi low"><div class="n">${c.low||0}</div><div class="l">DÜŞÜK öncelik</div></div>
    <div class="kpi api"><div class="n">${apiCount}</div><div class="l">API tespit</div></div>
    <div class="kpi tot"><div class="n">${c.total||0}</div><div class="l">Toplam varlık</div></div>`;

  const df=res.diff;
  if(df){
    const bits=[`<span class="chip">+${df.added||0} yeni</span>`,
      `<span class="chip">↑${df.escalated||0} önem-artışı</span>`,
      `<span class="chip">${df.newly_live||0} yeni-canlı</span>`,
      `<span class="chip">⚠${df.new_tls_err||0} yeni-TLS</span>`,
      `<span class="chip">−${df.removed||0} kaybolan</span>`];
    $('#kpis').insertAdjacentHTML('afterend',
      `<div class="diffbar" id="diffbar"><b style="color:var(--fg2)">Önceki taramaya göre:</b> ${bits.join(' ')}
       <a href="#" onclick="setTab('envanter');return false" style="margin-left:auto">Envanterde gör →</a></div>`);
  }
  const names=Object.values(res.files||{});
  if(names.length){
    $('#files').innerHTML='<span>İndir: '+Object.entries(res.files).map(([k,v])=>
      `<a href="/api/file?name=${encodeURIComponent(v)}" target="_blank">${k.toUpperCase()}</a>`).join(' · ')+'</span>'
      +'<button id="btnDel" class="danger sm" style="color:#fff">Sonuçları sil</button>';
    $('#btnDel').onclick=async()=>{
      if(!confirm('Bu taramanın çıktı dosyaları diskten silinsin mi?\n'+names.join('\n')))return;
      $('#btnDel').disabled=true; $('#btnDel').textContent='Siliniyor…';
      const r=await fetch('/api/delete',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({names})});
      const d=await r.json();
      $('#files').innerHTML='<span class="mut">Silindi: '+(d.deleted||[]).join(', ')
        +((d.errors&&d.errors.length)?' · silinemeyen: '+d.errors.join(', '):'')+'</span>';
    };
  } else { $('#files').innerHTML='<span class="mut">Dosya yazılmadı (iptal edilmiş olabilir).</span>'; }

  const tb=$('#tbl tbody'); tb.innerHTML='';
  if(!ASSETS.length){ tb.innerHTML='<tr><td colspan="7"><div class="empty">Varlık bulunamadı.</div></td></tr>'; }
  ASSETS.forEach(a=>{
    const r=a.risk||{}, L=a.live||{}, hs=(L.https||{}).status, ht=(L.http||{}).status;
    const live=(typeof hs==='number')||(typeof ht==='number');
    const av=((L.api||{}).verdict==='API')?((L.api||{}).confidence==='kesin'?'sure':'maybe'):((L.api||{}).verdict==='Web'?'web':'');
    const css={'YÜKSEK':'sv-high','ORTA':'sv-med','DÜŞÜK':'sv-low'}[r.severity]||'sv-info';
    const link=(L.https||{}).final_url||(L.http||{}).final_url||('https://'+a.host);
    const stxt=((a.host||'')+' '+(r.reasons||[]).join(' ')).toLowerCase();
    const tr=document.createElement('tr');
    tr.dataset.sev=r.severity||'BİLGİ'; tr.dataset.cls=a.classification||'-';
    tr.dataset.live=live?'1':'0'; tr.dataset.api=av; tr.dataset.s=stxt;
    tr.innerHTML=`<td class="score">${r.score||0}</td>
     <td><span class="sev ${css}">${esc(r.severity||'-')}</span></td>
     <td class="host"><a href="${esc(link)}" target="_blank" rel="noopener noreferrer">${esc(a.host)}</a></td>
     <td>${apiBadge(L)}</td>
     <td class="st">HTTPS:${esc(hs==null?'-':hs)} HTTP:${esc(ht==null?'-':ht)}</td>
     <td class="st">${esc((a.resolved_ips||[]).join(', ')||'-')} <span class="mut">[${esc(a.classification||'-')}]</span></td>
     <td class="reasons">${esc((r.reasons||[]).join(' · ')||'-')}</td>`;
    tb.appendChild(tr);
  });
  applyFilters();
  const n=ASSETS.length; const b=$('#tabCount'); b.textContent=n; b.style.display=n?'inline-block':'none';
  setTab('sonuc');
}

function applyFilters(){
  const t=$('#q').value.trim().toLowerCase(), sv=$('#fsev').value, cl=$('#fcls').value,
        ap=$('#fapi').value, lv=$('#flive').checked;
  let n=0; const rows=[...document.querySelectorAll('#tbl tbody tr')];
  rows.forEach(r=>{
    if(!r.dataset.sev && !r.dataset.s){return;}
    const ok=(!t||(r.dataset.s||'').indexOf(t)>=0)
      &&(!sv||r.dataset.sev===sv)&&(!cl||r.dataset.cls===cl)
      &&(!ap||r.dataset.api===ap)&&(!lv||r.dataset.live==='1');
    r.classList.toggle('hide',!ok); if(ok)n++;
  });
  $('#cnt').textContent=n+' / '+ASSETS.length+' varlık';
}
['#q','#fsev','#fcls','#fapi','#flive'].forEach(s=>{
  const el=$(s); el&&el.addEventListener('input',applyFilters);
});

// --- Bulgular ve bildirim taslağı -------------------------------------------
let FND=[]; const FSEL=new Map();
const fndKey=f=>JSON.stringify([f.label,f.host,f.kind]);
async function loadFindings(){
  try{
    const r=await fetch('/api/findings'); const d=await r.json();
    if(!r.ok) throw new Error(d.error||r.status); FND=d.findings||[];
  }catch(e){ FND=[]; $('#fndTbl tbody').innerHTML=''; $('#fndCnt').textContent='Bulgular okunamadı: '+e.message; return; }
  const sel=$('#fndLabel'), cur=sel.value; while(sel.options.length>1) sel.remove(1);
  [...new Set(FND.map(f=>f.label))].forEach(l=>{const o=document.createElement('option');o.value=o.textContent=l;sel.appendChild(o);});
  sel.value=[...sel.options].some(o=>o.value===cur)?cur:'';
  const n=FND.filter(f=>f.severity!=='BİLGİ').length, b=$('#fndCount'); b.textContent=n; b.style.display=n?'inline-block':'none';
  renderFindings();
}
function renderFindings(){
  const q=$('#fndQ').value.trim().toLowerCase(), l=$('#fndLabel').value, s=$('#fndSev').value, c=$('#fndConf').value;
  const ord={'YÜKSEK':0,'ORTA':1,'DÜŞÜK':2,'BİLGİ':3};
  const rows=FND.filter(f=>(!l||f.label===l)&&(!s||f.severity===s)&&(!c||f.confidence===c)
    &&(!q||(f.host+' '+f.title+' '+f.evidence).toLowerCase().includes(q))).sort((a,b)=>ord[a.severity]-ord[b.severity]);
  // Görünmeyen bulgu seçili kalmasın: yanlışlıkla taslağa girmesin.
  const vis=new Set(rows.map(fndKey)); [...FSEL.keys()].forEach(k=>{ if(!vis.has(k)) FSEL.delete(k); });
  const tb=$('#fndTbl tbody'); tb.innerHTML='';
  if(!rows.length) tb.innerHTML='<tr><td colspan="7"><div class="empty">Bulgu yok. Bir tarama çalıştırın ya da filtreyi temizleyin.</div></td></tr>';
  rows.forEach(f=>{
    const css={'YÜKSEK':'sv-high','ORTA':'sv-med','DÜŞÜK':'sv-low'}[f.severity]||'sv-info';
    const tr=document.createElement('tr');
    tr.innerHTML=`<td><input type="checkbox" data-fnd aria-label="Seç: ${esc(f.host)} ${esc(f.title)}" ${FSEL.has(fndKey(f))?'checked':''}></td>
     <td><span class="sev ${css}">${esc(f.severity)}</span></td><td class="st">${esc(f.confidence)}</td>
     <td class="host">${esc(f.host)}</td><td>${esc(f.title)}
      <details><summary class="mut" style="cursor:pointer;font-size:12px">Nerede, riski ne, nasıl kapatılır</summary>
      <div class="reasons" style="margin-top:6px"><b>Nerede:</b> ${esc(f.url)}<br><b>Nasıl kötüye kullanılabilir:</b> ${esc(f.risk)}
      ${f.check?`<br><b>Kontrol komutu:</b><pre style="white-space:pre-wrap;margin:4px 0">${esc(f.check)}</pre>`:'<br>'}
      <b>Çözüm:</b> ${esc(f.fix)}${f.example?`<pre style="white-space:pre-wrap;margin:4px 0">${esc(f.example)}</pre>`:''}</div></details></td><td class="reasons">${esc(f.evidence)}</td><td class="st">${esc(f.label)}</td>`;
    tr.querySelector('[data-fnd]').onchange=e=>{
      e.target.checked?FSEL.set(fndKey(f),{label:f.label,host:f.host,kind:f.kind}):FSEL.delete(fndKey(f)); updateFndSel(); };
    tb.appendChild(tr);
  });
  $('#fndCnt').textContent=rows.length+' / '+FND.length+' bulgu'; updateFndSel();
}
function updateFndSel(){
  const n=FSEL.size, total=document.querySelectorAll('#fndTbl [data-fnd]').length, all=$('#fndAll');
  $('#fndDraft').disabled=!n; $('#fndDraft').textContent='Bildirim hazırla'+(n?' ('+n+')':'');
  all.disabled=!total; all.checked=total>0&&n===total; all.indeterminate=n>0&&n<total;
}
$('#fndAll').onchange=()=>{ const on=$('#fndAll').checked;
  document.querySelectorAll('#fndTbl [data-fnd]').forEach(c=>{ if(c.checked!==on){ c.checked=on; c.onchange({target:c}); } }); };
$('#fndRefresh').onclick=loadFindings;
['#fndLabel','#fndQ','#fndSev','#fndConf'].forEach(s=>$(s).addEventListener('input',renderFindings));

$('#fndDraft').onclick=async()=>{
  $('#fndDraft').disabled=true;
  try{
    const r=await fetch('/api/notice/draft',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({findings:[...FSEL.values()],lang:$('#fndLang').value})});
    const d=await r.json(); if(!r.ok) throw new Error(d.error||r.status);
    renderDrafts(d.drafts);
  }catch(e){ alert('Taslak hazırlanamadı: '+e.message); }
  updateFndSel();
};
const MAIL_RE=/^[A-Za-z0-9._%+\-]+@([A-Za-z0-9\-]+\.)+[A-Za-z]{2,24}$/;
function renderDrafts(list){
  const box=$('#drafts'); box.innerHTML='';
  list.forEach((d,i)=>{
    const el=document.createElement('div'); el.className='card';
    el.innerHTML=`<div class="chead"><span class="ix">✉</span><h2>${esc(d.domain)}</h2>
      <span class="sub">${esc(d.operator)} · ${d.count} bulgu · taslak, henüz gönderilmedi</span></div>
     <label class="lbl" for="dTo${i}">Alıcı</label>
     <div class="row"><input type="text" id="dTo${i}" data-to placeholder="Adres seçin veya yazın" style="width:340px;max-width:100%">
      <button class="sec sm" data-abuse ${d.ip?'':'disabled title="Kuruma ait IP yok (CDN/3. taraf)"'}>IP’nin abuse adresini bul</button></div>
     <div data-contacts class="sub" style="margin:8px 0"></div>
     <label class="lbl" for="dSu${i}">Konu</label><input type="text" id="dSu${i}" data-su style="width:100%">
     <label class="lbl" for="dBo${i}" style="margin-top:10px">Mesaj (göndermeden önce okuyup düzenleyin)</label>
     <textarea id="dBo${i}" data-bo rows="16" style="width:100%;background:var(--field);color:var(--fg);border:1px solid var(--line2);border-radius:9px;padding:11px;font:12.5px/1.5 ui-monospace,Consolas,monospace"></textarea>
     <div class="row" style="margin-top:12px"><button data-gmail>Mail gönder (Gmail)</button>
      <button class="sec" data-app>Mail programında aç</button><button class="sec" data-copy>Metni kopyala</button>
      <span class="mut" data-msg role="status"></span></div>`;
    const g=s=>el.querySelector('['+s+']'), msg=t=>g('data-msg').textContent=t;
    g('data-su').value=d.subject; g('data-bo').value=d.body;
    const contacts=[...d.contacts];
    const show=()=>{
      const c=g('data-contacts'); c.innerHTML='';
      if(!contacts.length){ c.textContent='security.txt adresi bulunamadı. Abuse adresini arayın ya da kurumun sitesindeki güvenlik/iletişim adresini yazın.'; return; }
      contacts.forEach(x=>{
        const a=document.createElement(x.type==='url'?'a':'button');
        if(x.type==='url'){ a.href=x.value; a.target='_blank'; a.rel='noopener noreferrer'; a.textContent='Bildirim formu: '+x.value; }
        else { a.className='sec sm'; a.textContent=x.value; a.onclick=()=>{ g('data-to').value=x.value; }; }
        c.appendChild(a); c.appendChild(document.createTextNode(' '+x.source+'  '));
      });
      const m=contacts.find(x=>x.type==='email'); if(m&&!g('data-to').value) g('data-to').value=m.value;
    };
    show();
    g('data-abuse').onclick=async()=>{
      const b=g('data-abuse'); b.disabled=true; msg('Adres aranıyor…');
      try{
        const r=await fetch('/api/notice/abuse',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ip:d.ip})});
        const x=await r.json(); if(!r.ok) throw new Error(x.error||r.status);
        x.contacts.forEach(n=>{ if(!contacts.some(o=>o.value===n.value)) contacts.push(n); });
        msg(x.contacts.length?'':'Bu IP için kayıtlı abuse adresi yok.'); show();
      }catch(e){ msg('Adres bulunamadı: '+e.message); }
      b.disabled=false;
    };
    const copy=async()=>{ await navigator.clipboard.writeText(g('data-bo').value); };
    g('data-copy').onclick=()=>copy().then(()=>msg('Metin kopyalandı.'),()=>msg('Kopyalanamadı; metni elle seçin.'));
    // Yalnız doldurulmuş mail penceresi açar; gönderme tuşuna kullanıcı basar.
    const open=(make,limit)=>{
      const to=g('data-to').value.trim();
      if(!MAIL_RE.test(to)){ msg('Geçerli bir alıcı adresi girin.'); g('data-to').focus(); return; }
      if(/\[(Adınız|Your name)/.test(g('data-bo').value)){ msg('Mesajın sonundaki ad/iletişim yer tutucusunu doldurun.'); g('data-bo').focus(); return; }
      const e=encodeURIComponent; let url=make(e(to),e(g('data-su').value),e(g('data-bo').value));
      if(url.length>limit){
        url=make(e(to),e(g('data-su').value),''); copy().catch(()=>{});
        msg('Metin uzun olduğu için panoya kopyalandı; açılan maile yapıştırın.');
      } else msg('Mail penceresi açıldı. Göndermek için oradaki gönder tuşuna basın.');
      window.open(url,'_blank','noopener');
    };
    g('data-gmail').onclick=()=>open((t,s,b)=>`https://mail.google.com/mail/?view=cm&fs=1&to=${t}&su=${s}&body=${b}`,7000);
    g('data-app').onclick=()=>open((t,s,b)=>`mailto:${t.replace('%40','@')}?subject=${s}&body=${b.replace(/%0A/g,'%0D%0A')}`,1900);
    box.appendChild(el);
  });
  if(list.length) box.scrollIntoView({behavior:'smooth'});
}

// --- Envanter ---------------------------------------------------------------
let INV={assets:[],events:[],labels:[],stats:{},scans:[]};
const EVLBL={new:'YENİ',escalated:'ÖNEM↑',newly_live:'YENİ-CANLI',new_tls_err:'TLS-HATASI',removed:'KAYBOLDU'};
async function loadInventory(){
  const label=$('#invLabel').value;
  try{
    const r=await fetch('/api/inventory'+(label?('?label='+encodeURIComponent(label)):''));
    INV=await r.json(); if(INV.error){throw new Error(INV.error);}
  }catch(e){ $('#invEvents').innerHTML='<span class="mut">Envanter okunamadı: '+esc(''+e)+'</span>'; return; }
  // hedef seçeneklerini yenile (yeni taranan eklenir, silinen kalkar)
  const sel=$('#invLabel'); while(sel.options.length>1) sel.remove(1);
  (INV.labels||[]).forEach(l=>{const o=document.createElement('option');o.value=o.textContent=l;sel.appendChild(o);});
  sel.value=(INV.labels||[]).includes(label)?label:'';
  if(sel.value!==label) return loadInventory();  // seçili hedef silinmiş: hepsini göster
  const s=INV.stats||{};
  $('#invKpis').innerHTML=`
    <div class="kpi tot"><div class="n">${s.present||0}</div><div class="l">Mevcut varlık</div></div>
    <div class="kpi api"><div class="n">${s.live||0}</div><div class="l">Canlı</div></div>
    <div class="kpi high"><div class="n">${s.high||0}</div><div class="l">YÜKSEK</div></div>
    <div class="kpi med"><div class="n">${s.med||0}</div><div class="l">ORTA</div></div>
    <div class="kpi low"><div class="n">${s.scans||0}</div><div class="l">Tarama turu</div></div>`;
  renderInvAssets(); renderInvEvents();
  const b=$('#invCount'); b.textContent=s.present||0; b.style.display=(s.present)?'inline-block':'none';
}
const ISEL=new Map();  // seçili varlıklar: anahtar -> {label,host}
const invKey=a=>JSON.stringify([a.label,a.host]);
function renderInvAssets(){
  const q=$('#invQ').value.trim().toLowerCase(), sv=$('#invSev').value, pres=$('#invPresent').checked;
  const rows=(INV.assets||[]).filter(a=>
    (!q||(a.host||'').toLowerCase().indexOf(q)>=0)&&(!sv||a.severity===sv)&&(!pres||a.present));
  // Görünmeyen varlık seçili kalmasın: yanlışlıkla silinmesin.
  const vis=new Set(rows.map(invKey)); [...ISEL.keys()].forEach(k=>{ if(!vis.has(k)) ISEL.delete(k); });
  const tb=$('#invTbl tbody'); tb.innerHTML='';
  if(!rows.length){ tb.innerHTML='<tr><td colspan="8"><div class="empty">Kayıt yok. Bir tarama çalıştırın.</div></td></tr>'; }
  rows.forEach(a=>{
    const css={'YÜKSEK':'sv-high','ORTA':'sv-med','DÜŞÜK':'sv-low'}[a.severity]||'sv-info';
    const tr=document.createElement('tr'); if(!a.present) tr.className='gone';
    tr.innerHTML=`<td><input type="checkbox" data-inv aria-label="Seç: ${esc(a.host)}" ${ISEL.has(invKey(a))?'checked':''}></td>
     <td class="score">${a.score||0}</td>
     <td><span class="sev ${css}">${esc(a.severity||'-')}</span></td>
     <td class="host"><a href="https://${esc(a.host)}" target="_blank" rel="noopener noreferrer">${esc(a.host)}</a></td>
     <td class="st">${esc(a.label||'-')}</td>
     <td class="st">${a.live?'canlı':(a.present?'—':'<span class="mut">yok</span>')}</td>
     <td class="st">${esc((a.first_seen||'').replace('T',' ').slice(0,16))}</td>
     <td class="st">${esc((a.last_seen||'').replace('T',' ').slice(0,16))}</td>`;
    tr.querySelector('[data-inv]').onchange=e=>{
      e.target.checked?ISEL.set(invKey(a),{label:a.label,host:a.host}):ISEL.delete(invKey(a)); updateInvSel(); };
    tb.appendChild(tr);
  });
  $('#invCnt').textContent=rows.length+' / '+(INV.assets||[]).length+' varlık';
  updateInvSel();
}
function updateInvSel(){
  const n=ISEL.size, total=document.querySelectorAll('#invTbl [data-inv]').length, all=$('#invAll'), l=$('#invLabel').value;
  $('#invDelSel').disabled=!n; $('#invDelSel').textContent='Seçilenleri sil'+(n?' ('+n+')':'');
  all.disabled=!total; all.checked=total>0&&n===total; all.indeterminate=n>0&&n<total;
  $('#invDelLabel').disabled=!l; $('#invDelLabel').textContent=l?'"'+l+'" hedefini tamamen sil':'Hedefi tamamen sil';
  $('#invDelLabel').title=l?'':'Önce soldan bir hedef seçin';
}
$('#invAll').onchange=()=>{
  const on=$('#invAll').checked;
  document.querySelectorAll('#invTbl [data-inv]').forEach(c=>{ if(c.checked!==on){ c.checked=on; c.onchange({target:c}); } });
};
async function deleteInv(body){
  try{
    const r=await fetch('/api/inventory/delete',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    const d=await r.json();
    if(!r.ok) alert('Silinemedi: '+(d.error||r.status));
  }catch(e){ alert('Silinemedi: '+e); }
  await loadInventory();
}
const INVNOTE='\n\nÖnce veritabanının yedeği alınır. Tekrar bulunan varlık "yeni" görünür.';
$('#invDelSel').onclick=async()=>{
  const items=[...ISEL.values()]; if(!items.length) return;
  const list=items.slice(0,10).map(a=>a.host+' ('+a.label+')').join('\n')+(items.length>10?'\n… ve '+(items.length-10)+' varlık daha':'');
  if(!confirm('Seçilen '+items.length+' varlık envanterden silinsin mi?\n\n'+list+INVNOTE)) return;
  $('#invDelSel').disabled=true; await deleteInv({assets:items});
};
$('#invDelLabel').onclick=async()=>{
  const l=$('#invLabel').value; if(!l) return; const s=INV.stats||{};
  if(!confirm('"'+l+'" hedefinin TÜM kayıtları silinsin mi?\n\n'+(s.assets||0)+' varlık, '+(s.scans||0)+' tarama ve değişiklik günlüğü.'+INVNOTE)) return;
  $('#invDelLabel').disabled=true; await deleteInv({label:l});
};
function renderInvEvents(){
  const evs=INV.events||[];
  if(!evs.length){ $('#invEvents').innerHTML='<span class="mut">Henüz değişiklik kaydı yok.</span>'; return; }
  $('#invEvents').innerHTML='<div class="evlist">'+evs.map(e=>
    `<div class="ev"><span class="evt evt-${esc(e.type)}">${esc(EVLBL[e.type]||e.type)}</span>
      <span class="host">${esc(e.host)}</span>
      <span class="mut">${esc(e.detail||'')}</span>
      <span class="when">${esc((e.ts||'').replace('T',' ').slice(0,16))} · ${esc(e.label||'')}</span></div>`).join('')+'</div>';
}
$('#invRefresh').onclick=loadInventory;
$('#invLabel').addEventListener('change',loadInventory);
['#invQ','#invSev','#invPresent'].forEach(s=>{
  const el=$(s); el&&el.addEventListener('input',renderInvAssets);
});

// --- Geçmiş taramalar -------------------------------------------------------
let HIST=[]; const HSEL=new Set();  // seçili dosya adları
const fmtSize=n=>n<1024?n+' B':n<1048576?(n/1024).toFixed(1)+' KB':(n/1048576).toFixed(1)+' MB';
async function loadHistory(){
  try{
    const r=await fetch('/api/files'); const d=await r.json(); HIST=d.files||[];
  }catch(e){ HIST=[]; }
  renderHistory();
  const b=$('#histCount'); b.textContent=HIST.length; b.style.display=HIST.length?'inline-block':'none';
}
function renderHistory(){
  const q=$('#histQ').value.trim().toLowerCase();
  const rows=HIST.filter(f=>!q||f.name.toLowerCase().indexOf(q)>=0);
  // Görünmeyen (filtrelenmiş/silinmiş) dosya seçili kalmasın: yanlışlıkla silinmesin.
  const vis=new Set(rows.map(f=>f.name)); [...HSEL].forEach(n=>{ if(!vis.has(n)) HSEL.delete(n); });
  const tb=$('#histTbl tbody'); tb.innerHTML='';
  if(!rows.length){ tb.innerHTML='<tr><td colspan="6"><div class="empty">Kayıtlı çıktı yok.</div></td></tr>'; }
  rows.forEach(f=>{
    const tr=document.createElement('tr');
    tr.innerHTML=`<td><input type="checkbox" data-sel="${esc(f.name)}" aria-label="Seç: ${esc(f.name)}" ${HSEL.has(f.name)?'checked':''}></td>
      <td class="host"><a href="/api/file?name=${encodeURIComponent(f.name)}" target="_blank" rel="noopener">${esc(f.name)}</a></td>
      <td class="st">${esc((f.ext||'').toUpperCase())}</td>
      <td class="st">${esc(fmtSize(f.size||0))}</td>
      <td class="st">${esc(f.mtime||'')}</td>
      <td><button class="danger sm" style="color:#fff" data-del="${esc(f.name)}">Sil</button></td>`;
    tb.appendChild(tr);
  });
  tb.querySelectorAll('button[data-del]').forEach(btn=>{
    btn.onclick=async()=>{
      const name=btn.getAttribute('data-del');
      if(!confirm('Diskten silinsin mi?\n'+name))return;
      btn.disabled=true; await deleteFiles([name]);
    };
  });
  tb.querySelectorAll('input[data-sel]').forEach(c=>{
    c.onchange=()=>{ c.checked?HSEL.add(c.dataset.sel):HSEL.delete(c.dataset.sel); updateHistSel(); };
  });
  $('#histCnt').textContent=rows.length+' / '+HIST.length+' dosya';
  updateHistSel();
}
function updateHistSel(){
  const n=HSEL.size, total=document.querySelectorAll('#histTbl input[data-sel]').length, all=$('#histAll');
  $('#histDelSel').disabled=!n;
  $('#histDelSel').textContent='Seçilenleri sil'+(n?' ('+n+')':'');
  all.disabled=!total; all.checked=total>0&&n===total; all.indeterminate=n>0&&n<total;
}
async function deleteFiles(names){
  try{
    const r=await fetch('/api/delete',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({names})});
    const d=await r.json();
    if(!r.ok) alert('Silinemedi: '+(d.error||r.status));
    else if((d.errors||[]).length) alert('Silinemeyen dosyalar:\n'+d.errors.join('\n'));
  }catch(e){ alert('Silinemedi: '+e); }
  await loadHistory();
}
$('#histAll').onchange=()=>{
  const on=$('#histAll').checked;
  document.querySelectorAll('#histTbl input[data-sel]').forEach(c=>{
    c.checked=on; on?HSEL.add(c.dataset.sel):HSEL.delete(c.dataset.sel); });
  updateHistSel();
};
$('#histDelSel').onclick=async()=>{
  const names=[...HSEL]; if(!names.length) return;
  const list=names.slice(0,10).join('\n')+(names.length>10?'\n… ve '+(names.length-10)+' dosya daha':'');
  if(!confirm('Seçilen '+names.length+' dosya diskten silinsin mi?\n\n'+list)) return;
  $('#histDelSel').disabled=true; $('#histDelSel').textContent='Siliniyor…';
  await deleteFiles(names);
};
$('#histRefresh').onclick=loadHistory;
$('#histQ').addEventListener('input',renderHistory);
$('#histDelAll').onclick=async()=>{
  if(!HIST.length){alert('Silinecek dosya yok');return;}
  if(!confirm('TÜM tarama çıktıları ('+HIST.length+' dosya) diskten silinsin mi?'))return;
  $('#histDelAll').disabled=true; $('#histDelAll').textContent='Siliniyor…';
  await deleteFiles(HIST.map(f=>f.name));
  $('#histDelAll').disabled=false; $('#histDelAll').textContent='Tümünü sil';
};
</script></body></html>"""


def _serve(port: int, host: str = "127.0.0.1") -> ThreadingHTTPServer | None:
    """İstenen portu dener; doluysa sonraki birkaç portu dener."""
    for p in range(port, port + 20):
        try:
            return ThreadingHTTPServer((host, p), Handler)
        except OSError:
            print(f"[!] {p} dolu, sonraki deneniyor...")
    return None


def main():
    global AUTH_TOKEN, RATE_PER_MIN
    srv_cfg = CONFIG.get("server", {})
    p = argparse.ArgumentParser(description="telco-asm-recon web panel / API mikroservisi")
    p.add_argument("--port", type=int, default=int(srv_cfg.get("port", 8765)))
    p.add_argument("--host", default=srv_cfg.get("host", "127.0.0.1"),
                   help="Bind adresi (varsayılan 127.0.0.1). 0.0.0.0 gibi ağa açık bind "
                        "için --token ZORUNLUdur.")
    p.add_argument("--token", default=None,
                   help="API Bearer token. Boşsa TELCO_ASM_TOKEN ortam değişkenine bakılır. "
                        "Ayarlıysa /api/* uçları token ister.")
    p.add_argument("--rate-limit", type=int, default=int(srv_cfg.get("rate_limit_per_min", 120)),
                   help="IP başına dakikadaki azami /api isteği (varsayılan 120)")
    args = p.parse_args()

    # Token: CLI > ortam değişkeni (config'e/gite yazılmaz).
    AUTH_TOKEN = args.token or os.environ.get("TELCO_ASM_TOKEN") or None
    RATE_PER_MIN = max(1, args.rate_limit)

    # Fail-closed: localhost dışına bind edilirken token ZORUNLU.
    if _bind_refused(args.host, AUTH_TOKEN):
        print("[x] GÜVENLİK: --host localhost dışında ama token yok. Ağa açık, kimliksiz "
              "API'yi reddediyorum. --token <değer> ver ya da TELCO_ASM_TOKEN ayarla.")
        return

    _install_log_bridge()
    srv = _serve(args.port, args.host)
    if srv is None:
        print("[x] Boş port bulunamadı. --port ile başka bir değer verin.")
        return
    actual = srv.server_address[1]
    shown = args.host if args.host not in ("0.0.0.0", "::") else "<bu-makinenin-ip'si>"
    print(f"[*] telco-asm-recon API/panel: http://{shown}:{actual}  (Ctrl+C ile durdur)")
    if args.host in _LOCAL:
        print("[*] Yalnız localhost'a bağlı — ağa açık değil.")
    else:
        print(f"[*] AĞA AÇIK bind ({args.host}) — token zorunlu, hız sınırı {RATE_PER_MIN}/dk.")
    print(f"[*] API token: {'ETKİN (Bearer)' if AUTH_TOKEN else 'yok (yalnız yerel kullanım)'} · "
          f"sürüm {API_VERSION} · sağlık: /api/health")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Kapatılıyor.")
        srv.shutdown()


if __name__ == "__main__":
    main()
