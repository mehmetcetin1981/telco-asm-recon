"""
Pasif API endpoint keşfi — operatörlerin dışa açılan API'lerini,
HEDEFE HİÇ DOKUNMADAN, yalnızca web arşivinden (Wayback Machine CDX) bulur.

Mantık: Internet Archive, yıllardır web'i tarayıp URL'leri saklar. Bir alan
adının arşivlenmiş URL'leri arasında `/api/`, `/v1/`, `/graphql`, `swagger`,
`openapi`, `.wsdl` gibi desenleri içerenler, o kurumun dışa açılmış API ve
servis uçlarını ele verir. İstek Internet Archive'a gider; operatör
altyapısına tek bir paket bile gönderilmez (tamamen pasif OSINT).

Bu modül:
  * bir kök alan adından (ya da auto_probe JSON çıktısından) endpoint toplar,
  * yol desenine göre süzüp sınıflandırır (API / doküman / auth / soap...),
  * her endpoint'in host'unu çıkarır (subdomain enum'un kaçırdığı host'lar
    burada ortaya çıkabilir),
  * JSON + CSV + bağımsız HTML rapor üretir.

ETİK: Yalnız keşif/sınıflandırma. Hiçbir endpoint ÇAĞRILMAZ, kimlik doğrulaması
denenmez, yol kaba kuvveti yapılmaz. Bulunan uçlar yalnız arşivde GÖRÜLDÜĞÜ
için listelenir; canlı olup olmadıklarını doğrulamak istersen host'ları
check_http_live.py'ye verebilirsin.
"""
from __future__ import annotations

import argparse
import csv
import html
import json
import re
from collections import defaultdict
from datetime import datetime, timezone
from urllib.parse import urlparse

from recon_common import (add_network_args, make_session, resolve_network,
                          run_concurrent, setup_logging)
from recon_config import CONFIG

_AD = CONFIG.get("api_discovery", {})
PATH_PATTERNS = [re.compile(p, re.I) for p in _AD.get("path_patterns", [])]
DOC_MARKERS = tuple(m.lower() for m in _AD.get("doc_markers", []))
CDX_LIMIT = int(_AD.get("cdx_limit", 20000))

# GSMA Open Gateway / CAMARA (telekoma özel)
_CAM = CONFIG.get("camara", {})
CAMARA_APIS: dict[str, str] = _CAM.get("apis", {})
PORTAL_KEYWORDS = tuple(k.lower() for k in _CAM.get("portal_keywords", []))
# slug'ı yol segmenti olarak yakala: /sim-swap/ , /sim-swap/v0/...
_CAMARA_RE = {slug: re.compile(r"(?:^|/)" + re.escape(slug) + r"(?:/|$)", re.I)
              for slug in CAMARA_APIS}


def camara_family(url: str) -> str | None:
    """URL yolu bir CAMARA API ailesine işaret ediyorsa okunur adını döndürür."""
    path = urlparse(url).path
    for slug, rx in _CAMARA_RE.items():
        if rx.search(path):
            return CAMARA_APIS[slug]
    return None


def is_portal_host(host: str) -> bool:
    """Host, bir geliştirici/Open Gateway portalını mı işaret ediyor?"""
    label = host.split(".")[0].lower()
    return any(k in label for k in PORTAL_KEYWORDS)


def camara_confidence(url: str, host: str | None = None) -> str:
    """
    Bir CAMARA eşleşmesinin GÜVEN düzeyi — false-positive azaltma.

    Not: Tüm bulgular Wayback ARŞİVİnden gelir → hiçbiri "canlı/çağrılabilir"
    kanıtı değildir (canlılık için check_http_live ile korele edilmeli). Bu
    fonksiyon yalnız "gerçek endpoint deseni" ile "portal/doküman" ayrımını yapar:
      - ""               : CAMARA değil
      - "portal/doküman" : CAMARA slug'ı ama doküman URL'si ya da portal host'u
                           (ör. developer.op.com/.../sim-swap) — düşük güven
      - "olası-endpoint" : arşivde gerçek endpoint deseni — yine de DOĞRULANMALI
    """
    fam = camara_family(url)
    if not fam:
        return ""
    h = host or urlparse(url).netloc.lower().split(":")[0]
    if is_doc_url(url) or is_portal_host(h):
        return "portal/doküman"
    return "olası-endpoint"

# Endpoint türü etiketleme (öncelik sırasıyla)
_TYPE_RULES: list[tuple[str, re.Pattern]] = [
    ("doküman", re.compile(r"swagger|openapi|api-docs|wsdl", re.I)),
    ("graphql", re.compile(r"/graphql", re.I)),
    ("soap", re.compile(r"/soap|\.asmx|\.svc", re.I)),
    ("auth/oauth", re.compile(r"/oauth|/token|/\.well-known/", re.I)),
    ("sürümlü-rest", re.compile(r"/v[0-9]+(?:/|$)", re.I)),
    ("rest/api", re.compile(r"/api(?:s)?(?:/|$)|/rest(?:/|$)", re.I)),
    ("gateway", re.compile(r"/gateway(?:/|$)|/gw(?:/|$)", re.I)),
    ("partner/b2b", re.compile(r"/partner|/b2b|/m2m", re.I)),
]


def classify_endpoint(url: str) -> str:
    if camara_family(url):
        return "camara"  # telekoma özel; en yüksek öncelik
    path = urlparse(url).path + ("?" + urlparse(url).query if urlparse(url).query else "")
    for label, rx in _TYPE_RULES:
        if rx.search(path):
            return label
    return "diğer"


def correlate_camara(live_families, archive_families) -> dict:
    """
    Bir host için CANLI gözlem ile ARŞİV (Wayback) CAMARA bulgularını birleştirir.

    Kaynak/güven düzeyi:
      - "corroborated"  : hem canlı hem arşivde var (en yüksek güven)
      - "live_observed" : yalnız canlı sinyalde
      - "archive_only"  : yalnız arşivde (geçmişte görülmüş; canlı kanıt yok)
    Not: Hiçbiri "çağrılabilir/yetkisiz açık uç" kanıtı değildir — CAMARA uçları
    OIDC/CIBA + token + çoğu zaman mTLS arkasındadır (DOĞRULANMALI, çağrı yapılmaz).

    Döner: {} ya da {families[], source, live[], archive[]}
    """
    live = set(live_families or [])
    arch = set(archive_families or [])
    if not live and not arch:
        return {}
    if live and arch:
        source = "corroborated"
    elif live:
        source = "live_observed"
    else:
        source = "archive_only"
    return {"families": sorted(live | arch), "source": source,
            "live": sorted(live), "archive": sorted(arch)}


def is_api_url(url: str) -> bool:
    parsed = urlparse(url)
    hay = parsed.path + ("?" + parsed.query if parsed.query else "")
    return bool(camara_family(url)) or any(p.search(hay) for p in PATH_PATTERNS)


def is_doc_url(url: str) -> bool:
    low = url.lower()
    return any(m in low for m in DOC_MARKERS)


def fetch_wayback(session, domain: str, logger) -> tuple[str, list[dict], str | None]:
    """
    Wayback CDX API: bir alan adının (ve alt alan adlarının) arşivlenmiş
    benzersiz URL'lerini çeker. matchType=domain -> subdomain'leri de kapsar.
    collapse=urlkey -> tekrarları eler. Dönen: (domain, kayıtlar, hata).
    """
    url = (
        "https://web.archive.org/cdx/search/cdx"
        f"?url={domain}&matchType=domain&output=json&collapse=urlkey"
        f"&fl=original,timestamp,statuscode,mimetype&limit={CDX_LIMIT}"
    )
    try:
        resp = session.get(url, timeout=90)
        resp.raise_for_status()
        rows = resp.json()
    except Exception as exc:
        return domain, [], str(exc)[:140]

    if not isinstance(rows, list) or len(rows) < 2:
        return domain, [], None  # arşivde kayıt yok

    header = rows[0]
    idx = {name: i for i, name in enumerate(header)}
    out: list[dict] = []
    for row in rows[1:]:
        try:
            orig = row[idx["original"]]
        except Exception:
            continue
        if not is_api_url(orig):
            continue
        out.append({
            "url": orig,
            "host": urlparse(orig).netloc.lower().split(":")[0],
            "type": classify_endpoint(orig),
            "is_doc": is_doc_url(orig),
            "camara": camara_family(orig) or "",
            "camara_confidence": camara_confidence(orig),
            "archived_status": row[idx["statuscode"]] if "statuscode" in idx else "",
            "mimetype": row[idx["mimetype"]] if "mimetype" in idx else "",
            "last_seen": row[idx["timestamp"]] if "timestamp" in idx else "",
        })
    logger.info("  [Wayback] %s: %d arşiv kaydı -> %d API endpoint deseni",
                domain, len(rows) - 1, len(out))
    return domain, out, None


# --------------------------------------------------------------------------- #
# Girdi: domain listesi
# --------------------------------------------------------------------------- #
def domains_from_json(path: str) -> list[str]:
    """auto_probe çıktısından kök alan adlarını toplar."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    doms = []
    for entry in data if isinstance(data, list) else []:
        d = entry.get("root_domain")
        if d and d not in doms:
            doms.append(d)
    return doms


# --------------------------------------------------------------------------- #
# Çıktı
# --------------------------------------------------------------------------- #
def write_outputs(results: dict[str, list[dict]], base: str, logger) -> dict[str, str]:
    # Düzleştirilmiş benzersiz endpoint listesi
    flat: list[dict] = []
    seen = set()
    for domain, eps in results.items():
        for e in eps:
            key = e["url"]
            if key in seen:
                continue
            seen.add(key)
            flat.append({**e, "domain": domain})
    flat.sort(key=lambda e: (not e["is_doc"], e["domain"], e["host"], e["url"]))

    hosts = sorted({e["host"] for e in flat})
    docs = [e for e in flat if e["is_doc"]]
    by_type: dict[str, int] = defaultdict(int)
    for e in flat:
        by_type[e["type"]] += 1

    # GSMA Open Gateway / CAMARA özeti (false-positive azaltma: güven kırılımı)
    camara_apis = sorted({e["camara"] for e in flat if e.get("camara")})
    camara_likely = sorted({e["camara"] for e in flat
                            if e.get("camara_confidence") == "olası-endpoint"})
    camara_portal_only = sorted(set(camara_apis) - set(camara_likely))
    portals = sorted({h for h in hosts if is_portal_host(h)})
    is_open_gateway = bool(camara_apis or portals)

    json_path = base + ".json"
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump({
            "generated": datetime.now(timezone.utc).isoformat(),
            "source": "web.archive.org CDX (pasif)",
            "domains": list(results.keys()),
            "summary": {
                "total_endpoints": len(flat),
                "unique_hosts": len(hosts),
                "doc_exposures": len(docs),
                "by_type": dict(by_type),
                "open_gateway": is_open_gateway,
                "camara_apis": camara_apis,
                "camara_likely_endpoint": camara_likely,     # olası gerçek endpoint
                "camara_portal_only": camara_portal_only,    # yalnız portal/doküman (düşük güven)
                "developer_portals": portals,
            },
            "hosts": hosts,
            "endpoints": flat,
        }, f, ensure_ascii=False, indent=2)

    csv_path = base + ".csv"
    with open(csv_path, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f)
        w.writerow(["domain", "host", "type", "camara_api", "is_doc", "archived_status",
                    "mimetype", "last_seen", "url"])
        for e in flat:
            w.writerow([e["domain"], e["host"], e["type"], e.get("camara", ""),
                        "evet" if e["is_doc"] else "hayır",
                        e["archived_status"], e["mimetype"], e["last_seen"], e["url"]])

    html_path = base + ".html"
    write_html(flat, hosts, docs, dict(by_type), html_path,
               camara_apis=camara_apis, portals=portals)

    if is_open_gateway:
        logger.info("  [GSMA Open Gateway/CAMARA] API'ler: %s | portallar: %s",
                    ", ".join(camara_apis) or "-", ", ".join(portals) or "-")
    logger.info("Özet: %d endpoint | %d host | %d doküman ifşası | CAMARA: %d | tipler: %s",
                len(flat), len(hosts), len(docs), len(camara_apis),
                ", ".join(f"{k}:{v}" for k, v in sorted(by_type.items())) or "-")
    return {"json": json_path, "csv": csv_path, "html": html_path}


def write_html(flat, hosts, docs, by_type, path, camara_apis=None, portals=None):
    esc = html.escape
    camara_apis = camara_apis or []
    portals = portals or []
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    type_chips = " ".join(f'<span class="chip">{esc(k)}: {v}</span>' for k, v in sorted(by_type.items()))
    og_banner = ""
    if camara_apis or portals:
        bits = []
        if camara_apis:
            bits.append("CAMARA API'leri: <b>" + esc(", ".join(camara_apis)) + "</b>")
        if portals:
            bits.append("Geliştirici portalı: <b>" + esc(", ".join(portals)) + "</b>")
        og_banner = ('<div class="og">📡 <b>GSMA Open Gateway / CAMARA tespit edildi.</b> '
                     + " · ".join(bits) + "</div>")
    type_opts = "".join(f'<option value="{esc(k)}">{esc(k)} ({v})</option>'
                        for k, v in sorted(by_type.items()))
    host_opts = "".join(f'<option value="{esc(h)}">{esc(h)}</option>' for h in hosts)
    parts = [f"""<!doctype html><html lang="tr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Pasif API Keşfi</title>
<style>
 body{{font:14px/1.5 system-ui,sans-serif;margin:0;background:#0f1115;color:#e6e6e6}}
 header{{padding:20px 28px;background:#161a22;border-bottom:1px solid #2a2f3a}}
 h1{{margin:0;font-size:20px}} .sub{{color:#8a92a6;font-size:13px;margin-top:4px}}
 .wrap{{margin:22px 28px}}
 .chip{{display:inline-block;background:#1c2230;border:1px solid #2a2f3a;border-radius:999px;
        padding:2px 10px;margin:2px;font-size:12px;color:#aeb6c7}}
 table{{width:100%;border-collapse:collapse;font-size:13px;margin-top:14px}}
 th,td{{padding:7px 12px;text-align:left;border-bottom:1px solid #222733;vertical-align:top}}
 th{{color:#8a92a6;font-weight:600;position:sticky;top:0;background:#1c2230}}
 .tag{{padding:1px 8px;border-radius:999px;font-size:11px;font-weight:600;background:#2a2f3a;color:#9aa4b8}}
 .doc{{background:#163a2b;color:#4ade80}}
 .cam{{background:#2a1d3a;color:#c084fc}}
 a{{color:#60a5fa;word-break:break-all}} .host{{color:#fbbf24}}
 .note{{color:#8a92a6;font-size:12px;margin-top:6px}}
 .og{{background:rgba(192,132,252,.1);border:1px solid rgba(192,132,252,.35);color:#d8b4fe;
   padding:11px 14px;border-radius:10px;font-size:13px;margin:12px 0}}
 .filters{{display:flex;gap:10px;margin:14px 0 4px;flex-wrap:wrap;align-items:center}}
 .filters input,.filters select{{background:#161a22;color:#e6e6e6;border:1px solid #2a2f3a;
   border-radius:8px;padding:7px 10px;font-size:13px}}
 .filters input{{min-width:260px;flex:1}}
 .filters label{{color:#aeb6c7;font-size:13px;display:flex;align-items:center;gap:5px}}
 .filters .cnt{{color:#8a92a6;font-size:12px;margin-left:auto}}
 tr.hide{{display:none}}
</style></head><body>
<header><h1>Pasif API Keşfi — web arşivinden</h1>
<div class="sub">Üretim: {now} · Kaynak: web.archive.org CDX (hedefe istek YOK) ·
 {len(flat)} endpoint · {len(hosts)} host · {len(docs)} doküman ifşası</div></header>
<div class="wrap">
{og_banner}
<div>{type_chips}</div>
<div class="note">⚠ Bu uçlar yalnızca web arşivinde GÖRÜLDÜĞÜ için listelenir; canlılık
 doğrulanmamıştır. Yetkili kapsamda canlılık için host'ları check_http_live.py'ye verin.</div>
<div class="filters">
 <input id="q" type="search" placeholder="Ara: host, URL, tip...">
 <select id="ftype"><option value="">Tip: hepsi</option>{type_opts}</select>
 <select id="fhost"><option value="">Host: hepsi</option>{host_opts}</select>
 <label><input id="fdoc" type="checkbox"> Yalnız doküman ifşası</label>
 <label><input id="fcam" type="checkbox"> Yalnız CAMARA</label>
 <span class="cnt" id="cnt"></span>
</div>
<table id="tbl"><thead><tr><th>Tip</th><th>CAMARA API</th><th>Host</th><th>Endpoint (arşiv URL)</th>
<th>Arşiv durum</th><th>MIME</th></tr></thead><tbody>"""]
    for e in flat:
        tcls = "tag doc" if e["is_doc"] else ("tag cam" if e.get("camara") else "tag")
        tlabel = ("DOKÜMAN · " + e["type"]) if e["is_doc"] else e["type"]
        cam = e.get("camara", "")
        cam_cell = f'<span class="tag cam">{esc(cam)}</span>' if cam else '<span class="note">–</span>'
        stxt = esc((e["host"] + " " + e["url"] + " " + e["type"] + " " + cam).lower())
        parts.append(
            f'<tr data-type="{esc(e["type"])}" data-host="{esc(e["host"])}" '
            f'data-doc="{1 if e["is_doc"] else 0}" data-cam="{1 if cam else 0}" data-s="{stxt}">'
            f'<td><span class="{tcls}">{esc(tlabel)}</span></td>'
            f'<td>{cam_cell}</td>'
            f'<td class="host">{esc(e["host"])}</td>'
            f'<td><a href="{esc(e["url"])}" target="_blank" rel="noopener noreferrer">{esc(e["url"][:160])}</a></td>'
            f'<td>{esc(str(e["archived_status"]))}</td>'
            f'<td>{esc(str(e["mimetype"]))}</td></tr>')
    parts.append("""</tbody></table></div>
<script>
(function(){
 var q=document.getElementById('q'),ft=document.getElementById('ftype'),
     fh=document.getElementById('fhost'),fd=document.getElementById('fdoc'),
     fc=document.getElementById('fcam'),cnt=document.getElementById('cnt'),
     rows=[].slice.call(document.querySelectorAll('#tbl tbody tr'));
 function apply(){
  var t=q.value.trim().toLowerCase(),ty=ft.value,ho=fh.value,doc=fd.checked,cam=fc.checked,n=0;
  rows.forEach(function(r){
   var ok=(!t||r.getAttribute('data-s').indexOf(t)>=0)
        &&(!ty||r.getAttribute('data-type')===ty)
        &&(!ho||r.getAttribute('data-host')===ho)
        &&(!doc||r.getAttribute('data-doc')==='1')
        &&(!cam||r.getAttribute('data-cam')==='1');
   r.classList.toggle('hide',!ok); if(ok)n++;
  });
  cnt.textContent=n+' / '+rows.length+' endpoint';
 }
 [q,ft,fh,fd,fc].forEach(function(el){el.addEventListener('input',apply);});
 apply();
})();
</script>
</body></html>""")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(parts))


def main():
    parser = argparse.ArgumentParser(
        description="Pasif API endpoint keşfi (Wayback Machine arşivinden; hedefe istek yok)")
    g = parser.add_mutually_exclusive_group(required=True)
    g.add_argument("domain", nargs="?", help="Kök alan adı (örn. example.com)")
    g.add_argument("--from-json", help="auto_probe çıktısı JSON (kök alan adlarını oradan al)")
    parser.add_argument("--workers", type=int, default=4, help="Eşzamanlı arşiv sorgusu (nazik olun)")
    parser.add_argument("--out", default=None, help="Çıktı taban adı (varsayılan: api_discovery_<ad>)")
    parser.add_argument("-v", "--verbose", action="store_true")
    add_network_args(parser)
    args = parser.parse_args()

    log = setup_logging(args.verbose)
    proxy, ua, ok = resolve_network(args, log)
    if not ok:
        return
    session = make_session(retries=2, backoff=0.8, user_agent=ua, proxy=proxy)

    if args.from_json:
        domains = domains_from_json(args.from_json)
        label = args.from_json.rsplit(".", 1)[0].replace("auto_probe_v3_", "")
    else:
        domains = [args.domain.strip().lower()]
        label = domains[0]

    if not domains:
        log.error("İşlenecek alan adı bulunamadı.")
        return

    log.info("%d alan adı için web arşivi taranıyor (pasif)...", len(domains))
    results: dict[str, list[dict]] = {}
    for domain, eps, err in run_concurrent(
        lambda d: fetch_wayback(session, d, log), domains,
        max_workers=args.workers, desc="wayback", logger=log):
        results[domain] = eps
        if err:
            log.warning("  [!] %s: %s", domain, err)

    base = args.out or ("api_discovery_" + re.sub(r"[^a-z0-9]+", "_", label.lower()).strip("_"))
    paths = write_outputs(results, base, log)
    log.info("Tamamlandı. Çıktılar: %s", " | ".join(paths.values()))


if __name__ == "__main__":
    main()
