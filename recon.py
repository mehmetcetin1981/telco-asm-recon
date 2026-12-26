"""
Uçtan uca ASM pipeline (tek komut):
  PeeringDB/ASN keşfi -> subdomain toplama (4 kaynak) -> wildcard eleme ->
  eşzamanlı DNS -> ASN eşleme -> eşzamanlı HTTP/HTTPS canlılık + TLS ->
  pasif risk skorlama -> birleşik HTML/CSV/JSON dashboard.

Kullanım:
  python recon.py "<operatör veya ülke>" --max-ops 1 --max-subs 500
  python recon.py "<operatör veya ülke>" --no-probe   # yalnız keşif, canlılık yok
"""
from __future__ import annotations

import argparse
import csv
import html
import json
import re
from datetime import datetime, timezone

import requests

from auto_probe import ReconEngine
from check_http_live import probe_host
from recon_common import (add_network_args, make_session, query_internetdb,
                          resolve_network, run_concurrent, setup_logging)
from recon_score import score_asset


def collect_candidates(report: list[dict]) -> list[dict]:
    """Rapordan (operatör bağlamıyla) analiz edilecek host listesini çıkarır."""
    items = []
    for entry in report:
        op = entry["operator"]
        for s in entry["subdomains_analyzed"]:
            if s.get("is_wildcard"):
                continue  # sahte-pozitif
            items.append({"operator": op["name"], "asn": op["asn"], "sub": s})
    return items


def select_operators_interactive(verbose: bool = False,
                                 proxy: str | None = None, user_agent: str | None = None):
    """Ülke seç -> o ülkenin operatörlerini listele -> taranacak(lar)ı seç.
    Döner: (etiket, seçili_operatör_listesi). Kullanıcının kendi terminalinde çalışır."""
    engine = ReconEngine(verbose=verbose, proxy=proxy, user_agent=user_agent)
    country = input("Ülke adı veya 2-harf ISO kodu (TR, FR, KW, DE, GB...): ").strip()
    if not country:
        return None, []
    if not engine.resolve_country_code(country):
        print(f"[not] '{country}' ülke olarak tanınmadı; operatör adı araması denenecek.")
    print("Operatörler çekiliyor...")
    ops = engine.find_operators_peeringdb(country)
    if not ops:
        print("Operatör bulunamadı.")
        return country, []
    ops.sort(key=lambda o: (o["name"] or "").lower())
    print(f"\n{len(ops)} operatör bulundu:\n")
    for i, o in enumerate(ops, 1):
        print(f"  [{i:>3}] AS{str(o['asn']):<8} {o['name']}  ({o['website'] or '-'})")
    sel = input("\nTaranacak numara(lar) [örn: 1,3,5  veya 'all']: ").strip().lower()
    if sel in ("all", "hepsi", "*"):
        chosen = ops
    else:
        idx = {int(x) for x in re.findall(r"\d+", sel)}
        chosen = [o for i, o in enumerate(ops, 1) if i in idx]
    print(f"Seçilen ({len(chosen)}): {', '.join(o['name'] for o in chosen) or '-'}\n")
    return country, chosen


def scan_assets(query: str, max_ops: int, max_subs: int, dns_workers: int,
                probe_workers: int, do_probe: bool, verbose: bool,
                operators: list[dict] | None = None, cancel_event=None,
                proxy: str | None = None, user_agent: str | None = None,
                api_docs: bool = False, shodan: bool = True,
                wellknown: bool = False,
                camara_archive: bool = False) -> tuple[list[dict], list[dict]]:
    """Keşif + canlılık + skorlamayı çalıştırır; (report, scored) döner. Dosya yazmaz.
    Web panel ve CLI pipeline'ı bu çekirdeği paylaşır.
    cancel_event (threading.Event) set edilirse iş mümkün olan en erken noktada durur;
    yoldaki istekler beklenmez.
    proxy verilirse tüm trafik (keşif + DNS/DoH + probe + TLS) o proxy'den geçer."""
    log = setup_logging(verbose)
    engine = ReconEngine(dns_workers=dns_workers, verbose=verbose,
                         proxy=proxy, user_agent=user_agent, cancel_event=cancel_event)
    if operators is None:
        operators = engine.find_operators_peeringdb(query)
        log.info("PeeringDB kayıt: %d | İşlenecek: %d", len(operators), min(len(operators), max_ops))
        operators = operators[:max_ops]
    else:
        log.info("Seçili operatör: %d", len(operators))

    report = []
    for op in operators:
        if cancel_event is not None and cancel_event.is_set():
            log.info("Tarama iptal edildi (operatör sırası).")
            break
        report.append(engine.process_operator(op, max_subs))

    candidates = collect_candidates(report)
    log.info("Toplam %d aday host (wildcard elendi).", len(candidates))

    live_by_host: dict[str, dict] = {}
    if do_probe and not (cancel_event is not None and cancel_event.is_set()):
        hosts = sorted({c["sub"]["host"] for c in candidates if c["sub"]["resolved_ips"]})
        log.info("%d çözülen host HTTP/HTTPS + TLS yönünden yoklanıyor (%d işçi)...",
                 len(hosts), probe_workers)
        requests.packages.urllib3.disable_warnings()
        session = make_session(retries=2, backoff=0.5, pool_size=probe_workers * 2,
                               user_agent=user_agent, proxy=proxy, cancel_event=cancel_event,
                               connect_retries=0 if proxy else None)
        for res in run_concurrent(lambda h: probe_host(session, h, proxy, api_docs, wellknown,
                                                       cancel_event=cancel_event), hosts,
                                  max_workers=probe_workers, desc="probe", logger=log,
                                  cancel_event=cancel_event):
            live_by_host[res["host"]] = res
        for scheme in ("https", "http"):
            n = sum(1 for r in live_by_host.values() if r[scheme].get("status") == "TIMEOUT")
            if n >= 5 and n > 0.8 * len(live_by_host):
                log.warning("  [!] %s: %d/%d host zaman aşımı — ağ/Tor yolu sorunlu olabilir, "
                            "sonuçlar eksik olabilir.", scheme.upper(), n, len(live_by_host))

    # Shodan InternetDB (pasif): çözülen IP'lerde açık port / bilinen CVE
    shodan_by_host: dict[str, dict] = {}
    if shodan and not (cancel_event is not None and cancel_event.is_set()):
        ips = sorted({ip for c in candidates for ip in c["sub"]["resolved_ips"]})
        if ips:
            log.info("%d IP Shodan InternetDB'den sorgulanıyor (pasif; port taraması yok)...", len(ips))
            ipinfo: dict[str, dict] = {}
            for info in run_concurrent(lambda ip: query_internetdb(engine.session, ip), ips,
                                       max_workers=10, desc="shodan", logger=log,
                                       cancel_event=cancel_event):
                if info:
                    ipinfo[info["ip"]] = info
            for c in candidates:
                merged = {"ports": set(), "vulns": set(), "tags": set(), "hostnames": set()}
                for ip in c["sub"]["resolved_ips"]:
                    d = ipinfo.get(ip)
                    if d:
                        merged["ports"].update(d["ports"]); merged["vulns"].update(d["vulns"])
                        merged["tags"].update(d["tags"]); merged["hostnames"].update(d["hostnames"])
                if any(merged.values()):
                    shodan_by_host[c["sub"]["host"]] = {
                        "ports": sorted(merged["ports"]), "vulns": sorted(merged["vulns"]),
                        "tags": sorted(merged["tags"]), "hostnames": sorted(merged["hostnames"])}

    # --- CAMARA birleştirme: canlı gözlem + (opt-in) Wayback arşiv korelasyonu ---
    cancelled = cancel_event is not None and cancel_event.is_set()
    camara_by_host: dict[str, dict] = {}
    live_cam = {h: set((r.get("camara") or {}).get("families", []))
                for h, r in live_by_host.items() if r.get("camara")}
    live_portal = {h for h, r in live_by_host.items()
                   if (r.get("camara") or {}).get("portal")}
    archive_cam: dict[str, set] = {}
    if camara_archive and not cancelled:
        from api_discovery import fetch_wayback
        roots = sorted({".".join(c["sub"]["host"].split(".")[-2:]) for c in candidates})
        log.info("CAMARA arşiv korelasyonu: %d kök alan Wayback CDX'ten taranıyor (pasif)...",
                 len(roots))
        for root in roots:
            if cancel_event is not None and cancel_event.is_set():
                break
            try:
                _, eps, _err = fetch_wayback(engine.session, root, log)
            except Exception as exc:  # bir kök hatası diğerlerini durdurmasın
                log.warning("Wayback hata (%s): %s", root, exc)
                continue
            for e in eps:
                fam = e.get("camara")
                if fam:
                    archive_cam.setdefault(e["host"], set()).add(fam)
    from api_discovery import correlate_camara
    for h in set(live_cam) | set(archive_cam) | live_portal:
        cam = correlate_camara(live_cam.get(h, set()), archive_cam.get(h, set()))
        if not cam and h in live_portal:
            cam = {"families": [], "source": "live_observed", "live": [], "archive": []}
        if h in live_portal:
            cam["portal"] = True
        if cam:
            camara_by_host[h] = cam
            if h in live_by_host:
                live_by_host[h]["camara"] = cam  # recon_score bunu okur

    scored = []
    for c in candidates:
        host = c["sub"]["host"]
        live = live_by_host.get(host)
        sh = shodan_by_host.get(host)
        scored.append({**c, "live": live, "shodan": sh, "camara": camara_by_host.get(host),
                       "risk": score_asset(c["sub"], live, sh)})
    scored.sort(key=lambda x: (-x["risk"]["score"], x["sub"]["host"]))

    hi = sum(1 for x in scored if x["risk"]["severity"] == "YÜKSEK")
    md = sum(1 for x in scored if x["risk"]["severity"] == "ORTA")
    log.info("Skorlama: YÜKSEK=%d ORTA=%d (toplam %d)", hi, md, len(scored))
    return report, scored


def build_slim_assets(report: list[dict], scored: list[dict]) -> list[dict]:
    """scored -> web/JSON için sadeleştirilmiş varlık listesi."""
    return [{"operator": x["operator"], "asn": x["asn"], "host": x["sub"]["host"],
             "classification": ("WILDCARD" if x["sub"].get("is_wildcard")
                                else "ANA-ASN" if x["sub"]["in_primary_asn"]
                                else "GRUP-ASN" if x["sub"]["in_related_asn"]
                                else "DIŞ/CDN" if x["sub"]["resolved_ips"] else "ÇÖZÜLEMEDİ"),
             "resolved_ips": x["sub"]["resolved_ips"],
             "matched_keywords": x["sub"]["matched_keywords"],
             "risk": x["risk"], "live": x["live"], "shodan": x.get("shodan"),
             "camara": x.get("camara")} for x in scored]


def run_pipeline(query: str, max_ops: int, max_subs: int, dns_workers: int,
                 probe_workers: int, do_probe: bool, verbose: bool,
                 operators: list[dict] | None = None,
                 proxy: str | None = None, user_agent: str | None = None,
                 api_docs: bool = False, shodan: bool = True,
                 alert_slack: str | None = None, alert_webhook: str | None = None,
                 alert_min: str | None = None, summary: bool = False,
                 wellknown: bool = False, camara_archive: bool = False) -> dict[str, str]:
    report, scored = scan_assets(query, max_ops, max_subs, dns_workers,
                                 probe_workers, do_probe, verbose, operators,
                                 proxy=proxy, user_agent=user_agent, api_docs=api_docs,
                                 shodan=shodan, wellknown=wellknown,
                                 camara_archive=camara_archive)
    # Uyarı/bildirim (hedef URL verildiyse): YÜKSEK/ORTA bulguları sink'e ilet
    try:
        from notify import notify_scan
        notify_scan([{**x, "host": x["sub"]["host"]} for x in scored], query,
                    slack=alert_slack, webhook=alert_webhook, min_severity=alert_min,
                    logger=setup_logging(verbose))
    except Exception as exc:  # bildirim hatası taramayı bozmasın
        setup_logging(verbose).warning("Bildirim atlandı: %s", str(exc)[:120])
    base = f"recon_{query.strip().lower().replace(' ', '_')}"
    paths = {
        "json": _write_json(query, report, scored, base + ".json"),
        "csv": _write_csv(scored, base + ".csv"),
        "html": _write_dashboard(query, report, scored, base + ".html"),
    }
    if summary:
        from report import build_summary
        data = {"query": query, "generated": datetime.now(timezone.utc).isoformat(),
                "operators": [e["operator"] for e in report],
                "assets": build_slim_assets(report, scored)}
        paths["summary"] = build_summary(data, base + "_ozet.html")
    setup_logging(verbose).info("Tamamlandı. Çıktılar: %s", " | ".join(paths.values()))
    return paths


def _write_json(query, report, scored, path) -> str:
    slim = build_slim_assets(report, scored)
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"query": query, "generated": datetime.now(timezone.utc).isoformat(),
                   "operators": [e["operator"] for e in report], "assets": slim}, f,
                  ensure_ascii=False, indent=2)
    return path


def _write_csv(scored, path) -> str:
    with open(path, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f)
        w.writerow(["score", "severity", "operator", "asn", "host", "resolved_ips",
                    "https_status", "http_status", "server", "title", "tls_issuer",
                    "tls_not_after", "open_ports", "cves", "camara_source",
                    "camara_families", "reasons"])
        for x in scored:
            s, live, risk = x["sub"], (x["live"] or {}), x["risk"]
            https, http = live.get("https", {}), live.get("http", {})
            tls = live.get("tls") or {}
            sh = x.get("shodan") or {}
            cam = x.get("camara") or {}
            w.writerow([risk["score"], risk["severity"], x["operator"], x["asn"], s["host"],
                        ";".join(s["resolved_ips"]), https.get("status"), http.get("status"),
                        https.get("server") or http.get("server", ""),
                        https.get("title") or http.get("title", ""),
                        tls.get("issuer", ""), tls.get("not_after", ""),
                        ";".join(str(p) for p in sh.get("ports", [])),
                        ";".join(sh.get("vulns", [])),
                        cam.get("source", ""), ";".join(cam.get("families", [])),
                        " | ".join(risk["reasons"])])
    return path


def _write_dashboard(query, report, scored, path) -> str:
    esc = html.escape
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    hi = sum(1 for x in scored if x["risk"]["severity"] == "YÜKSEK")
    md = sum(1 for x in scored if x["risk"]["severity"] == "ORTA")
    lo = sum(1 for x in scored if x["risk"]["severity"] == "DÜŞÜK")

    parts = [f"""<!doctype html><html lang="tr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ASM Dashboard — {esc(query)}</title>
<style>
 body{{font:14px/1.5 system-ui,sans-serif;margin:0;background:#0f1115;color:#e6e6e6}}
 header{{padding:22px 28px;background:#161a22;border-bottom:1px solid #2a2f3a}}
 h1{{margin:0;font-size:21px}} .sub{{color:#8a92a6;font-size:13px;margin-top:4px}}
 .kpis{{display:flex;gap:14px;margin:18px 28px;flex-wrap:wrap}}
 .kpi{{background:#161a22;border:1px solid #2a2f3a;border-radius:10px;padding:14px 20px;min-width:120px}}
 .kpi .n{{font-size:26px;font-weight:700}} .kpi .l{{color:#8a92a6;font-size:12px}}
 .high .n{{color:#f87171}} .med .n{{color:#fbbf24}} .low .n{{color:#60a5fa}}
 table{{width:calc(100% - 56px);margin:10px 28px 40px;border-collapse:collapse;font-size:13px;
   background:#161a22;border:1px solid #2a2f3a;border-radius:10px;overflow:hidden}}
 th,td{{padding:9px 12px;text-align:left;border-bottom:1px solid #222733;vertical-align:top}}
 th{{color:#8a92a6;font-weight:600;background:#1c2230}}
 .sev{{padding:2px 9px;border-radius:999px;font-size:11px;font-weight:700;white-space:nowrap}}
 .high{{background:#3a1d1d;color:#f87171}} .med{{background:#3a2f16;color:#fbbf24}}
 .low{{background:#1d2a3a;color:#60a5fa}} .info{{background:#2a2f3a;color:#9aa4b8}}
 .host{{font-weight:600}} .reasons{{color:#aeb6c7;font-size:12px}}
 .host a{{color:#60a5fa;text-decoration:none}} .host a:hover{{text-decoration:underline}}
 .st{{font-family:ui-monospace,monospace;font-size:12px}}
 .note{{margin:0 28px 24px;color:#8a92a6;font-size:12px;max-width:900px}}
 .filters{{display:flex;gap:10px;margin:0 28px 14px;flex-wrap:wrap;align-items:center}}
 .filters input,.filters select{{background:#161a22;color:#e6e6e6;border:1px solid #2a2f3a;
   border-radius:8px;padding:7px 10px;font-size:13px}}
 .filters input{{min-width:240px;flex:1}}
 .filters .cnt{{color:#8a92a6;font-size:12px;margin-left:auto}}
 tr.hide{{display:none}}
</style></head><body>
<header><h1>Saldırı Yüzeyi Dashboard — {esc(query)}</h1>
<div class="sub">Üretim: {now} · Operatör: {len(report)} · Varlık: {len(scored)}</div></header>
<div class="kpis">
 <div class="kpi high"><div class="n">{hi}</div><div class="l">YÜKSEK öncelik</div></div>
 <div class="kpi med"><div class="n">{md}</div><div class="l">ORTA öncelik</div></div>
 <div class="kpi low"><div class="n">{lo}</div><div class="l">DÜŞÜK öncelik</div></div>
 <div class="kpi"><div class="n">{len(scored)}</div><div class="l">Toplam varlık</div></div>
</div>
<div class="note">Skorlar yalnızca dışarıdan gözlemlenebilen pasif sinyallere dayanır
 (ortam adı, HTTP durum kodu, TLS doğrulama hatası, cleartext HTTP). Bunlar
 <b>inceleme önceliği</b>dir, zafiyet kanıtı değildir. Bulguları yetkili kapsamda
 ve sorumlu ifşa ile ele alın.</div>
<div class="filters">
 <input id="q" type="search" placeholder="Ara: host veya gerekçe...">
 <select id="fsev">
  <option value="">Öncelik: hepsi</option>
  <option value="YÜKSEK">YÜKSEK</option><option value="ORTA">ORTA</option>
  <option value="DÜŞÜK">DÜŞÜK</option><option value="BİLGİ">BİLGİ</option>
 </select>
 <select id="fcls">
  <option value="">Sınıf: hepsi</option>
  <option value="ANA">ANA-ASN</option><option value="GRUP">GRUP-ASN</option>
  <option value="DIŞ">DIŞ/CDN</option><option value="-">Çözülemedi</option>
 </select>
 <select id="flive">
  <option value="">Durum: hepsi</option>
  <option value="1">Canlı</option><option value="0">Kapalı</option>
 </select>
 <span class="cnt" id="cnt"></span>
</div>
<table id="tbl"><thead><tr><th>Skor</th><th>Öncelik</th><th>Host</th><th>Durum</th>
 <th>IP / ASN</th><th>Gerekçe</th></tr></thead><tbody>"""]

    for x in scored:
        s, live, risk = x["sub"], (x["live"] or {}), x["risk"]
        https, http = live.get("https", {}), live.get("http", {})
        st = f'HTTPS:{https.get("status","-")} HTTP:{http.get("status","-")}'
        cls = ("ANA" if s["in_primary_asn"] else "GRUP" if s["in_related_asn"]
               else "DIŞ" if s["resolved_ips"] else "-")
        ips = ", ".join(s["resolved_ips"]) or "-"
        # Host'u tıklanabilir yap: canlıysa son URL (yönlendirme sonrası), yoksa https://host.
        # Yeni sekmede açılır; link analistin tarayıcısından DOĞRUDAN gider (Tor'dan değil).
        link = (https.get("final_url") or http.get("final_url") or f"https://{s['host']}")
        host_cell = f'<a href="{esc(link)}" target="_blank" rel="noopener noreferrer">{esc(s["host"])}</a>'
        is_live = isinstance(https.get("status"), int) or isinstance(http.get("status"), int)
        search_txt = esc((s["host"] + " " + " ".join(risk["reasons"])).lower())
        parts.append(f"""<tr data-sev="{risk['severity']}" data-cls="{cls}" data-live="{1 if is_live else 0}" data-s="{search_txt}">
<td><b>{risk['score']}</b></td>
<td><span class="sev {risk['severity_css']}">{risk['severity']}</span></td>
<td class="host">{host_cell}</td>
<td class="st">{esc(st)}</td>
<td class="st">{esc(ips)} <span class="reasons">[{cls}]</span></td>
<td class="reasons">{esc(' · '.join(risk['reasons']) or '-')}</td></tr>""")
    parts.append("""</tbody></table>
<script>
(function(){
 var q=document.getElementById('q'),fsev=document.getElementById('fsev'),
     fcls=document.getElementById('fcls'),flive=document.getElementById('flive'),
     cnt=document.getElementById('cnt'),
     rows=[].slice.call(document.querySelectorAll('#tbl tbody tr'));
 function apply(){
  var t=q.value.trim().toLowerCase(),sv=fsev.value,cl=fcls.value,lv=flive.value,n=0;
  rows.forEach(function(r){
   var ok=(!t||r.getAttribute('data-s').indexOf(t)>=0)
        &&(!sv||r.getAttribute('data-sev')===sv)
        &&(!cl||r.getAttribute('data-cls')===cl)
        &&(!lv||r.getAttribute('data-live')===lv);
   r.classList.toggle('hide',!ok); if(ok)n++;
  });
  cnt.textContent=n+' / '+rows.length+' varlık';
 }
 [q,fsev,fcls,flive].forEach(function(el){el.addEventListener('input',apply);});
 apply();
})();
</script>
</body></html>""")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(parts))
    return path


def main():
    p = argparse.ArgumentParser(description="Uçtan uca Telekom ASM pipeline + risk skorlama")
    p.add_argument("query", nargs="?", help="Operatör veya ülke adı")
    p.add_argument("--max-ops", type=int, default=10)
    p.add_argument("--max-subs", type=int, default=500)
    p.add_argument("--dns-workers", type=int, default=40)
    p.add_argument("--probe-workers", type=int, default=30)
    p.add_argument("--no-probe", action="store_true", help="HTTP canlılık adımını atla (yalnız keşif)")
    p.add_argument("-i", "--interactive", action="store_true",
                   help="İnteraktif: ülke seç -> operatör listesinden seç -> tara")
    p.add_argument("-v", "--verbose", action="store_true")
    p.add_argument("--api-docs", action="store_true",
                   help="AKTİF: canlı host'larda bilinen API dokümanı yollarını yokla "
                        "(hedefe doğrudan istek gider — YALNIZ yetkili kapsamda).")
    p.add_argument("--no-shodan", action="store_true",
                   help="Shodan InternetDB zenginleştirmesini kapat (pasif açık port/CVE).")
    p.add_argument("--alert-slack", default=None, metavar="URL",
                   help="Tarama sonrası YÜKSEK/ORTA bulguları Slack incoming webhook'una gönder.")
    p.add_argument("--alert-webhook", default=None, metavar="URL",
                   help="Tarama sonrası bulguları genel JSON webhook'a gönder (SIEM/Teams vb.).")
    p.add_argument("--alert-min", default=None, metavar="SEV",
                   help="Bildirim eşiği: YÜKSEK/ORTA/DÜŞÜK/BİLGİ (varsayılan config).")
    p.add_argument("--summary", action="store_true",
                   help="Yönetici özeti (yazdırılabilir HTML/PDF) üret: recon_<sorgu>_ozet.html")
    p.add_argument("--wellknown", action="store_true",
                   help="Well-known dosyaları çek (security.txt/robots.txt/sitemap.xml/llms.txt): "
                        "yeni host/yol + sorumlu ifşa iletişimi.")
    p.add_argument("--camara-archive", action="store_true",
                   help="CAMARA/Open Gateway için Wayback arşiviyle korelasyon (pasif; hedefe "
                        "istek yok). Canlı gözlemle birleştirip corroborated/archive-only ayırır.")
    add_network_args(p)
    args = p.parse_args()

    log = setup_logging(args.verbose)
    proxy, ua, ok = resolve_network(args, log)
    if not ok:
        return
    if args.api_docs:
        log.warning("AKTİF MOD: API dokümanı ifşa kontrolü açık — canlı host'lara doğrudan "
                    "GET atılacak. Yalnız YETKİLİ kapsamda kullanın.")

    if args.interactive or not args.query:
        label, ops = select_operators_interactive(args.verbose, proxy=proxy, user_agent=ua)
        if not ops:
            print("Taranacak operatör seçilmedi, çıkılıyor.")
            return
        run_pipeline(label, args.max_ops, args.max_subs, args.dns_workers,
                     args.probe_workers, not args.no_probe, args.verbose, operators=ops,
                     proxy=proxy, user_agent=ua, api_docs=args.api_docs, shodan=not args.no_shodan,
                     alert_slack=args.alert_slack, alert_webhook=args.alert_webhook, alert_min=args.alert_min,
                     summary=args.summary, wellknown=args.wellknown, camara_archive=args.camara_archive)
    else:
        run_pipeline(args.query, args.max_ops, args.max_subs, args.dns_workers,
                     args.probe_workers, not args.no_probe, args.verbose,
                     proxy=proxy, user_agent=ua, api_docs=args.api_docs, shodan=not args.no_shodan,
                     alert_slack=args.alert_slack, alert_webhook=args.alert_webhook, alert_min=args.alert_min,
                     summary=args.summary, wellknown=args.wellknown, camara_archive=args.camara_archive)


if __name__ == "__main__":
    main()
