"""
Well-known dosya keşfi — botlar için var olan standart dosyalardan (security.txt,
robots.txt, sitemap.xml, llms.txt) pasif istihbarat çıkarır: yeni host/alt alan
adları, ilginç yollar (robots Disallow) ve SORUMLU İFŞA iletişim noktası.

Opt-in'dir (check_http_live/recon --wellknown): bu dosyalar crawler için var
olsa da hedefe istek atar. Proxy/Tor verilirse oradan geçer.

Parse fonksiyonları saftır (ağsız) → birim testi kolay.
"""
from __future__ import annotations

import re
from urllib.parse import urlparse

from recon_config import CONFIG

WELLKNOWN_PATHS = tuple(CONFIG.get("wellknown", {}).get("paths", []))
_MAX_BYTES = 500_000  # sitemap büyük olabilir; üst sınır

_URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.I)
_LOC_RE = re.compile(r"<loc>\s*(.*?)\s*</loc>", re.I | re.S)


def parse_robots(text: str) -> dict:
    """robots.txt -> {disallow:[...], sitemaps:[...]}."""
    disallow, sitemaps = [], []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        low = line.lower()
        if low.startswith("disallow:"):
            p = line.split(":", 1)[1].strip()
            if p and p != "/":
                disallow.append(p)
        elif low.startswith("allow:"):
            p = line.split(":", 1)[1].strip()
            if p:
                disallow.append(p)  # Allow da ilginç yol olabilir
        elif low.startswith("sitemap:"):
            sitemaps.append(line.split(":", 1)[1].strip())
    # tekilleştir, sıra koru
    return {"disallow": list(dict.fromkeys(disallow)),
            "sitemaps": list(dict.fromkeys(sitemaps))}


def parse_sitemap(xml_text: str) -> list[str]:
    """sitemap.xml -> <loc> URL listesi (sitemap index dahil)."""
    return [u.strip() for u in _LOC_RE.findall(xml_text) if u.strip()]


def parse_security_txt(text: str) -> dict:
    """security.txt -> {contact:[...], policy:[...], encryption:[...], expires:[...]}."""
    out: dict[str, list[str]] = {"contact": [], "policy": [], "encryption": [], "expires": []}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        for key in out:
            if line.lower().startswith(key + ":"):
                out[key].append(line.split(":", 1)[1].strip())
    return {k: list(dict.fromkeys(v)) for k, v in out.items() if v}


def parse_llms(text: str) -> list[str]:
    """llms.txt (markdown) -> içindeki http(s) URL'ler."""
    return list(dict.fromkeys(_URL_RE.findall(text)))


def hosts_from_urls(urls: list[str], root_domain: str | None = None) -> list[str]:
    """URL listesinden host'ları çıkarır; root_domain verilirse onunla sınırlar."""
    hosts = set()
    for u in urls:
        h = urlparse(u).netloc.lower().split(":")[0]
        if not h:
            continue
        if root_domain and not (h == root_domain or h.endswith("." + root_domain)):
            continue
        hosts.add(h)
    return sorted(hosts)


# --------------------------------------------------------------------------- #
# Ağ tarafı (opt-in)
# --------------------------------------------------------------------------- #
def _get_text(session, url: str, timeout: int = 10) -> tuple[int | str, str]:
    try:
        r = session.get(url, timeout=timeout, allow_redirects=True, verify=False, stream=True)
        chunk = r.raw.read(_MAX_BYTES, decode_content=True) if hasattr(r, "raw") else next(r.iter_content(_MAX_BYTES), b"")
        r.close()
        return r.status_code, (chunk or b"").decode("utf-8", "ignore") if isinstance(chunk, (bytes, bytearray)) else str(chunk)
    except Exception as exc:
        return "ERR", str(exc)[:80]


def scan_wellknown(session, host: str, proxy: str | None = None, root_domain: str | None = None,
                   schemes: tuple[str, ...] = ("https", "http")) -> dict:
    """
    Host için well-known dosyaları çeker ve özet çıkarır.
    Döner: {found{path:status}, disallow[], sitemap_urls[], security[], llms_links[], new_hosts[]}
    (session proxied ise istekler proxy/Tor'dan geçer.)
    """
    root_domain = root_domain or (".".join(host.split(".")[-2:]) if "." in host else host)
    found: dict[str, int | str] = {}
    disallow: list[str] = []
    sitemap_urls: list[str] = []
    security: dict = {}
    llms_links: list[str] = []
    all_urls: list[str] = []

    for scheme in schemes:
        base = f"{scheme}://{host}"
        reachable = False
        for path in WELLKNOWN_PATHS:
            status, body = _get_text(session, base + path)
            if isinstance(status, int):
                reachable = True
            if not (isinstance(status, int) and status == 200 and body):
                continue
            found[path] = status
            low = path.lower()
            if low.endswith("robots.txt"):
                r = parse_robots(body)
                disallow += r["disallow"]
                sitemap_urls += r["sitemaps"]; all_urls += r["sitemaps"]
            elif low.endswith("sitemap.xml"):
                locs = parse_sitemap(body)
                sitemap_urls += locs; all_urls += locs
            elif low.endswith("security.txt"):
                sec = parse_security_txt(body)
                for k, v in sec.items():
                    security.setdefault(k, [])
                    security[k] += v
            elif low.endswith("llms.txt"):
                links = parse_llms(body)
                llms_links += links; all_urls += links
        if reachable:
            break  # https yanıt verdiyse http'yi tekrar deneme

    new_hosts = [h for h in hosts_from_urls(all_urls, root_domain) if h != host]
    return {
        "found": found,
        "disallow": list(dict.fromkeys(disallow))[:50],
        "sitemap_urls": list(dict.fromkeys(sitemap_urls))[:50],
        "security": {k: list(dict.fromkeys(v)) for k, v in security.items()},
        "llms_links": list(dict.fromkeys(llms_links))[:50],
        "new_hosts": new_hosts,
    }
