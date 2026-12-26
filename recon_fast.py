"""
Hızlı async ASM pipeline — dnspython (async DNS) + httpx (async HTTP/2).

recon.py ile aynı çıktıyı üretir ama DNS çözümleme ve HTTP canlılık adımları
asyncio ile yürütülür; thread havuzuna göre yüzlerce hedefte belirgin hızlanma
sağlar. Keşif (PeeringDB/RIPE/subdomain kaynakları) ve rapor yazımı için mevcut
senkron modüller yeniden kullanılır.

Bağımlılık: pip install httpx dnspython  (requirements.txt içinde)
Kullanım  : python recon_fast.py "<operatör veya ülke>" --max-subs 500
"""
from __future__ import annotations

import argparse
import asyncio
import ipaddress
import random
import re
import string

import dns.asyncresolver
import httpx

from auto_probe import DEFAULT_RELATED_ASNS, ReconEngine
from recon import (_write_csv, _write_dashboard, _write_json, collect_candidates,
                   select_operators_interactive)
from recon_common import (GENERIC_UA, add_network_args, fresh_circuit_proxy, resolve_network,
                          setup_logging)
from recon_config import CONFIG
from recon_score import score_asset

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)


# --------------------------------------------------------------------------- #
# Async DoH (anonim mod): DNS'i httpx üzerinden (proxy/Tor'dan) çözer -> sızıntı yok
# --------------------------------------------------------------------------- #
async def aresolve_doh(client, host: str, doh_url: str, sem: asyncio.Semaphore) -> tuple[str, list[str]]:
    ips: set[str] = set()
    async with sem:
        for rtype in ("A", "AAAA"):
            try:
                r = await client.get(doh_url, params={"name": host, "type": rtype},
                                     headers={"accept": "application/dns-json"})
                r.raise_for_status()
                for ans in r.json().get("Answer", []):
                    if ans.get("type") in (1, 28) and ans.get("data"):
                        ips.add(ans["data"].strip())
            except Exception:
                pass
    return host, sorted(ips)


async def detect_wildcard_doh(client, domain: str, doh_url: str, sem, samples: int = 3) -> set[str]:
    wildcard: set[str] = set()
    for _ in range(samples):
        rnd = "".join(random.choices(string.ascii_lowercase + string.digits, k=20))
        _, ips = await aresolve_doh(client, f"{rnd}.{domain}", doh_url, sem)
        wildcard |= set(ips)
    return wildcard


# --------------------------------------------------------------------------- #
# Async DNS
# --------------------------------------------------------------------------- #
def _make_resolver(timeout: float = 4.0) -> dns.asyncresolver.Resolver:
    r = dns.asyncresolver.Resolver()
    r.lifetime = timeout
    r.timeout = timeout
    return r


async def aresolve(resolver, host: str, sem: asyncio.Semaphore) -> tuple[str, list[str]]:
    ips: set[str] = set()
    async with sem:
        for rdtype in ("A", "AAAA"):
            try:
                ans = await resolver.resolve(host, rdtype)
                ips.update(rr.to_text() for rr in ans)
            except Exception:
                pass
    return host, sorted(ips)


async def detect_wildcard(resolver, domain: str, sem, samples: int = 3) -> set[str]:
    wildcard: set[str] = set()
    for _ in range(samples):
        rnd = "".join(random.choices(string.ascii_lowercase + string.digits, k=20))
        _, ips = await aresolve(resolver, f"{rnd}.{domain}", sem)
        wildcard |= set(ips)
    return wildcard


# --------------------------------------------------------------------------- #
# Async HTTP probe (httpx)
# --------------------------------------------------------------------------- #
async def _probe_scheme(client: httpx.AsyncClient, scheme: str, host: str) -> dict:
    url = f"{scheme}://{host}"
    try:
        resp = await client.head(url)
        if resp.status_code in (405, 501):
            resp = await client.get(url)
        title = ""
        try:
            async with client.stream("GET", url) as sresp:
                async for chunk in sresp.aiter_bytes():
                    m = TITLE_RE.search(chunk.decode("utf-8", "ignore"))
                    title = m.group(1).strip()[:120] if m else ""
                    break
        except Exception:
            pass
        return {"status": resp.status_code, "final_url": str(resp.url),
                "server": resp.headers.get("Server", ""), "title": title}
    except httpx.ConnectTimeout:
        return {"status": "TIMEOUT", "error": "ConnectTimeout"}
    except (httpx.ConnectError, httpx.TransportError) as exc:
        msg = str(exc)
        kind = "SSL_ERROR" if ("SSL" in msg or "certificate" in msg.lower()) else "CONN_ERROR"
        return {"status": kind, "error": msg[:100]}
    except Exception as exc:
        return {"status": "ERR", "error": str(exc)[:100]}


async def aprobe_host(client, host: str, sem: asyncio.Semaphore, proxy: str | None = None,
                      doc_session=None, retry_client=None) -> dict:
    async with sem:
        async def probe(scheme):
            res = await _probe_scheme(client, scheme, host)
            if res.get("status") == "TIMEOUT" and retry_client is not None:
                res = await _probe_scheme(retry_client, scheme, host)  # yeni Tor devresi
            return res
        https, http = await asyncio.gather(probe("https"), probe("http"))
    tls = None
    live = isinstance(https.get("status"), int) or isinstance(http.get("status"), int)
    if isinstance(https.get("status"), int):
        # TLS özeti senkron grab_tls; event loop'u bloklamadan thread'de çalıştır
        # (proxy verilirse ham TLS soketi de SOCKS/Tor üzerinden gider)
        from check_http_live import grab_tls
        tls = await asyncio.to_thread(grab_tls, host, 443, 12 if proxy else 5, proxy)
    docs = []
    if doc_session is not None and live:
        # API dokümanı ifşa kontrolü (opt-in, aktif) — proxied sync session ile
        from check_http_live import probe_api_docs
        docs = await asyncio.to_thread(probe_api_docs, doc_session, host, proxy)
    return {"host": host, "live": live, "api_docs": docs,
            "https": https, "http": http, "tls": tls}


# --------------------------------------------------------------------------- #
# Pipeline
# --------------------------------------------------------------------------- #
async def _run(query, max_ops, max_subs, dns_conc, http_conc, do_probe, verbose,
               operators=None, proxy=None, user_agent=None, api_docs=False, shodan=True):
    log = setup_logging(verbose)
    engine = ReconEngine(verbose=verbose, proxy=proxy, user_agent=user_agent)  # keşif (senkron, proxied)
    if operators is None:
        operators = engine.find_operators_peeringdb(query)
        log.info("PeeringDB kayıt: %d | İşlenecek: %d", len(operators), min(len(operators), max_ops))
        operators = operators[:max_ops]
    else:
        log.info("Seçili operatör: %d", len(operators))

    doh_url = CONFIG.get("network", {}).get("doh_url", "https://1.1.1.1/dns-query")
    resolver = None if proxy else _make_resolver()
    dns_sem = asyncio.Semaphore(dns_conc)
    # Anonim modda DNS'i Tor'dan geçirmek için httpx DoH istemcisi (aksi halde dnspython)
    doh_client = httpx.AsyncClient(proxy=proxy, timeout=httpx.Timeout(15.0),
                                   headers={"User-Agent": user_agent or GENERIC_UA}) if proxy else None

    async def resolve_one(h):
        if proxy:
            return await aresolve_doh(doh_client, h, doh_url, dns_sem)
        return await aresolve(resolver, h, dns_sem)

    report = []

    for op in operators:
        domain = engine.extract_root_domain(op["website"])
        log.info("-" * 60)
        log.info("Operatör: %s | AS%s | Domain: %s", op["name"], op["asn"], domain or "-")

        prefixes = engine.fetch_announced_prefixes(op["asn"])
        p4 = [ipaddress.ip_network(c) for c in prefixes["ipv4"]]
        p6 = [ipaddress.ip_network(c) for c in prefixes["ipv6"]]
        related = sorted(set(DEFAULT_RELATED_ASNS.get(op["asn"], []) + engine.extra_related_asns))
        rel_map = {}
        for r_asn in related:
            if r_asn == op["asn"]:
                continue
            rp = engine.fetch_announced_prefixes(r_asn)
            rel_map[r_asn] = ([ipaddress.ip_network(c) for c in rp["ipv4"]],
                              [ipaddress.ip_network(c) for c in rp["ipv6"]])

        sub_results, per_source, errors, total = [], {}, [], 0
        if domain:
            raw, per_source, errors = engine.fetch_all_subdomains(domain)
            total = len(raw)
            for e in errors:
                log.warning("  [!] %s", e)
            ordered = engine.prioritize_subdomains(raw, domain)[:max_subs]
            log.info("Subdomain: %d bulundu (%s) | %d analiz (async DNS, eşzamanlılık=%d)",
                     total, ", ".join(f"{k}:{v}" for k, v in per_source.items()) or "-",
                     len(ordered), dns_conc)

            if proxy:
                wildcard = await detect_wildcard_doh(doh_client, domain, doh_url, dns_sem)
            else:
                wildcard = await detect_wildcard(resolver, domain, dns_sem)
            if wildcard:
                log.warning("  [!] Wildcard DNS: %s", ", ".join(sorted(wildcard)))

            results = await asyncio.gather(*(resolve_one(h) for h in ordered))
            resolved_map = dict(results)
            for host in ordered:
                sub_results.append(engine.analyze_subdomain(
                    host, domain, p4, p6, rel_map, resolved_map.get(host, []), wildcard))

        api = [s for s in sub_results if s["is_api_candidate"] and not s["is_wildcard"]]
        report.append({
            "operator": op, "related_asns": related, "root_domain": domain,
            "summary": {
                "total_subdomains_discovered": total, "subdomains_analyzed": len(sub_results),
                "resolved_subdomains": sum(1 for s in sub_results if s["resolved_ips"]),
                "wildcard_subdomains": sum(1 for s in sub_results if s["is_wildcard"]),
                "primary_asn_matches": sum(1 for s in sub_results if s["in_primary_asn"]),
                "related_asn_matches": sum(1 for s in sub_results if s["in_related_asn"]),
                "api_candidates_count": len(api), "sources": per_source,
            },
            "prefixes": prefixes, "subdomain_errors": errors,
            "subdomains_analyzed": sub_results, "api_candidates": api,
        })

    if doh_client is not None:
        await doh_client.aclose()

    candidates = collect_candidates(report)
    log.info("Toplam %d aday host (wildcard elendi).", len(candidates))

    live_by_host = {}
    if do_probe:
        hosts = sorted({c["sub"]["host"] for c in candidates if c["sub"]["resolved_ips"]})
        log.info("%d host async HTTP/HTTPS + TLS yoklanıyor (eşzamanlılık=%d)...", len(hosts), http_conc)
        http_sem = asyncio.Semaphore(http_conc)
        limits = httpx.Limits(max_connections=http_conc, max_keepalive_connections=http_conc)
        timeout = httpx.Timeout(12.0 if proxy else 6.0)
        doc_session = engine.session if api_docs else None
        def new_client(px):
            return httpx.AsyncClient(verify=False, follow_redirects=True, http2=False,
                                     limits=limits, timeout=timeout, proxy=px,
                                     headers={"User-Agent": user_agent or GENERIC_UA})
        fresh = fresh_circuit_proxy(proxy)
        retry_client = new_client(fresh) if fresh else None
        try:
            async with new_client(proxy) as client:
                probes = await asyncio.gather(
                    *(aprobe_host(client, h, http_sem, proxy, doc_session, retry_client)
                      for h in hosts))
        finally:
            if retry_client is not None:
                await retry_client.aclose()
        live_by_host = {p["host"]: p for p in probes}

    # Shodan InternetDB (pasif): açık port / bilinen CVE
    shodan_by_host = {}
    if shodan:
        from recon_common import query_internetdb
        ips = sorted({ip for c in candidates for ip in c["sub"]["resolved_ips"]})
        if ips:
            log.info("%d IP Shodan InternetDB'den sorgulanıyor (pasif)...", len(ips))
            results = await asyncio.gather(
                *(asyncio.to_thread(query_internetdb, engine.session, ip) for ip in ips))
            ipinfo = {d["ip"]: d for d in results if d}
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

    scored = []
    for c in candidates:
        host = c["sub"]["host"]
        live = live_by_host.get(host)
        sh = shodan_by_host.get(host)
        scored.append({**c, "live": live, "shodan": sh, "risk": score_asset(c["sub"], live, sh)})
    scored.sort(key=lambda x: (-x["risk"]["score"], x["sub"]["host"]))

    hi = sum(1 for x in scored if x["risk"]["severity"] == "YÜKSEK")
    md = sum(1 for x in scored if x["risk"]["severity"] == "ORTA")
    log.info("Skorlama: YÜKSEK=%d ORTA=%d (toplam %d)", hi, md, len(scored))

    base = f"recon_{query.strip().lower().replace(' ', '_')}"
    paths = {"json": _write_json(query, report, scored, base + ".json"),
             "csv": _write_csv(scored, base + ".csv"),
             "html": _write_dashboard(query, report, scored, base + ".html")}
    log.info("Tamamlandı. Çıktılar: %s", " | ".join(paths.values()))
    return paths


def main():
    p = argparse.ArgumentParser(description="Hızlı async Telekom ASM pipeline (httpx + dnspython)")
    p.add_argument("query", nargs="?", help="Operatör veya ülke adı")
    p.add_argument("--max-ops", type=int, default=10)
    p.add_argument("--max-subs", type=int, default=500)
    p.add_argument("--dns-conc", type=int, default=100, help="Eşzamanlı DNS sorgu sayısı")
    p.add_argument("--http-conc", type=int, default=80, help="Eşzamanlı HTTP bağlantı sayısı")
    p.add_argument("--no-probe", action="store_true")
    p.add_argument("-i", "--interactive", action="store_true",
                   help="İnteraktif: ülke seç -> operatör listesinden seç -> tara")
    p.add_argument("-v", "--verbose", action="store_true")
    p.add_argument("--api-docs", action="store_true",
                   help="AKTİF: canlı host'larda bilinen API dokümanı yollarını yokla "
                        "(hedefe doğrudan istek gider — YALNIZ yetkili kapsamda).")
    p.add_argument("--no-shodan", action="store_true",
                   help="Shodan InternetDB zenginleştirmesini kapat (pasif açık port/CVE).")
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
        asyncio.run(_run(label, args.max_ops, args.max_subs, args.dns_conc,
                         args.http_conc, not args.no_probe, args.verbose, operators=ops,
                         proxy=proxy, user_agent=ua, api_docs=args.api_docs, shodan=not args.no_shodan))
    else:
        asyncio.run(_run(args.query, args.max_ops, args.max_subs, args.dns_conc,
                         args.http_conc, not args.no_probe, args.verbose,
                         proxy=proxy, user_agent=ua, api_docs=args.api_docs, shodan=not args.no_shodan))


if __name__ == "__main__":
    main()
