"""
Telekom OSINT & Saldırı Yüzeyi (ASM) Keşif Probu v3

Geliştirmeler (v2 -> v3):
  * Merkezi HTTP session (otomatik 429/5xx retry + backoff) -> elle retry yok
  * Eşzamanlı DNS çözümleme (ThreadPoolExecutor) -> 500 subdomain saniyeler içinde
  * 4 pasif subdomain kaynağı paralel: crt.sh, HackerTarget, Anubis(jldc), RapidDNS
  * logging modülü ile tek tip, zaman damgalı çıktı
  * JSON + CSV + bağımsız HTML rapor üretimi
"""
from __future__ import annotations

import argparse
import csv
import html
import ipaddress
import json
import random
import re
import socket
import string
import time
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests

from recon_common import (add_network_args, make_session, resolve_doh, resolve_network,
                          run_concurrent, run_one, safe_get_json, setup_logging)
from recon_config import CONFIG

# Yapılandırmadan (config.yaml üstüne biner) — bkz. recon_config.py
API_KEYWORDS = tuple(CONFIG["api_keywords"])
COUNTRY_MAP = CONFIG["country_map"]
# Grup/ilişkili ASN eşleştirmeleri: {ana_asn: [ilişkili_asn, ...]} (config.yaml'dan)
DEFAULT_RELATED_ASNS: dict[int, list[int]] = {int(k): v for k, v in CONFIG["related_asns"].items()}


# Aynı ülke tekrar sorulunca PeeringDB'ye gidilmez (istek sınırı ~2/saat). Bellekte tutulur.
OPERATOR_CACHE_SEC = 24 * 3600
_OPERATOR_CACHE: dict[str, tuple[float, list[dict]]] = {}


class OperatorLookupError(RuntimeError):
    """PeeringDB'den operatör listesi alınamadı (engelleme, zaman aşımı...)."""


class ReconEngine:
    def __init__(
        self,
        extra_related_asns: list[int] | None = None,
        dns_workers: int = 40,
        source_workers: int = 4,
        verbose: bool = False,
        proxy: str | None = None,
        user_agent: str | None = None,
        doh_url: str | None = None,
        cancel_event=None,
    ):
        self.cancel_event = cancel_event
        self.extra_related_asns = extra_related_asns or []
        self.ip_asn_cache: dict[str, list[str]] = {}
        self.dns_workers = dns_workers
        self.source_workers = source_workers
        self.log = setup_logging(verbose)
        # Anonim mod: proxy varsa tüm OSINT/HTTP istekleri oradan geçer ve
        # DNS çözümleme getaddrinfo yerine DoH (proxy üzerinden) ile yapılır.
        self.proxy = proxy
        self.doh_url = doh_url or CONFIG.get("network", {}).get("doh_url", "https://1.1.1.1/dns-query")
        from recon_common import DEFAULT_UA, GENERIC_UA
        ua = user_agent or (GENERIC_UA if proxy else DEFAULT_UA)
        self.session = make_session(retries=3, backoff=1.2, user_agent=ua, proxy=proxy,
                                    cancel_event=cancel_event)
        # PeeringDB: retry yok (429'da ~1 saatlik Retry-After veriyor; beklemek yerine
        # sebebi bildir). Doğrudan yedek oturum yalnız config izin verirse kurulur.
        self.peeringdb_session = make_session(retries=0, user_agent=ua, proxy=proxy,
                                              cancel_event=cancel_event)
        self.peeringdb_fallback = None
        if proxy and (CONFIG.get("network") or {}).get("peeringdb_direct_fallback"):
            self.peeringdb_fallback = make_session(retries=0, user_agent=ua,
                                                   cancel_event=cancel_event)
        self.peeringdb_used_direct = False

    def _cancelled(self) -> bool:
        return self.cancel_event is not None and self.cancel_event.is_set()

    # ------------------------------------------------------------------ #
    # Operatör / ASN / prefix keşfi
    # ------------------------------------------------------------------ #
    @staticmethod
    def resolve_country_code(query: str) -> str | None:
        """Sorgu bir ülkeyse ISO-2 kodunu döndürür (eşlemeden ya da 2-harf koddan)."""
        q = query.strip()
        code = COUNTRY_MAP.get(q.lower())
        if not code and len(q) == 2 and q.isalpha():
            code = q.upper()
        return code

    @staticmethod
    def _build_op(item: dict) -> dict | None:
        if not item.get("asn"):
            return None
        return {
            "peeringdb_id": item.get("id"),
            "name": item.get("name"),
            "aka": item.get("aka") or "",
            "asn": int(item.get("asn")),
            "website": item.get("website") or "",
            "irr_as_set": item.get("irr_as_set") or "",
            "info_type": item.get("info_type") or "",
            "prefixes4_declared": item.get("info_prefixes4", 0),
        }

    def _peeringdb_data(self, path: str) -> list[dict]:
        """PeeringDB API sorgusu; hatada gerçek sebebi taşıyan OperatorLookupError atar."""
        def get(session):
            try:
                return session.get(f"https://www.peeringdb.com/api/{path}", timeout=30)
            except requests.RequestException as exc:
                raise OperatorLookupError(
                    f"PeeringDB'ye ulaşılamadı ({type(exc).__name__})") from exc

        resp = get(self.peeringdb_fallback if self.peeringdb_used_direct else self.peeringdb_session)
        if resp.status_code == 403 and self.peeringdb_fallback and not self.peeringdb_used_direct:
            self.log.warning("PeeringDB Tor/proxy'yi engelledi; YALNIZ operatör listesi doğrudan "
                             "alınıyor (PeeringDB gerçek IP'yi görür).")
            self.peeringdb_used_direct = True
            resp = get(self.peeringdb_fallback)
        if resp.status_code == 403 and self.proxy and not self.peeringdb_used_direct:
            raise OperatorLookupError(
                "PeeringDB bu Tor/proxy çıkışını engelledi (403). Engellenince yalnız operatör "
                "listesini doğrudan almak için config.yaml: network.peeringdb_direct_fallback: "
                "true (PeeringDB gerçek IP'nizi görür).")
        if resp.status_code == 429:
            wait = str(resp.headers.get("Retry-After", ""))
            when = f"yaklaşık {int(wait) // 60 + 1} dakika" if wait.isdigit() else "biraz"
            raise OperatorLookupError(f"PeeringDB istek sınırı aşıldı (429); {when} sonra deneyin.")
        if resp.status_code != 200:
            raise OperatorLookupError(f"PeeringDB hata döndürdü (HTTP {resp.status_code}).")
        try:
            return resp.json().get("data", [])
        except (ValueError, AttributeError) as exc:
            raise OperatorLookupError("PeeringDB yanıtı okunamadı.") from exc

    def _fetch_country_operators(self, country_code: str) -> list[dict]:
        """
        PeeringDB /net nesnesinde ülke alanı YOKTUR; bu yüzden ?country= filtresi
        yoksayılır (tüm kayıtları döndürür). Doğru yol: önce /org?country=XX ile
        kuruluşları, sonra /net?org_id__in=... ile onların ASN'lerini çekmek.
        """
        org_data = self._peeringdb_data(f"org?country={country_code}")
        if not org_data:
            return []
        ids = ",".join(str(o["id"]) for o in org_data if o.get("id"))
        nets = self._peeringdb_data(f"net?org_id__in={ids}")
        return [op for item in nets if (op := self._build_op(item))]

    def find_operators_peeringdb(self, query: str, raise_errors: bool = False) -> list[dict]:
        """Operatörleri bulur. Hata loglanır ve [] döner; raise_errors ile çağırana iletilir."""
        key = query.strip().lower()
        hit = _OPERATOR_CACHE.get(key)
        if hit and time.monotonic() - hit[0] < OPERATOR_CACHE_SEC:
            return [dict(o) for o in hit[1]]
        try:
            ops = self._find_operators(query)
            if ops:
                _OPERATOR_CACHE[key] = (time.monotonic(), [dict(o) for o in ops])
            return ops
        except OperatorLookupError as exc:
            if raise_errors:
                raise
            self.log.error("%s", exc)
            return []

    def _find_operators(self, query: str) -> list[dict]:
        country_code = self.resolve_country_code(query)
        if country_code:
            return self._fetch_country_operators(country_code)

        nets = self._peeringdb_data(f"net?name__contains={requests.utils.quote(query.strip())}")
        return [op for item in nets if (op := self._build_op(item))]

    def fetch_announced_prefixes(self, asn: int) -> dict:
        url = f"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}"
        payload = run_one(lambda: safe_get_json(self.session, url), self.cancel_event)
        if not payload:
            return {"ipv4": [], "ipv6": []}

        ipv4_set, ipv6_set = set(), set()
        for p in payload.get("data", {}).get("prefixes", []):
            cidr = p.get("prefix")
            if not cidr:
                continue
            try:
                net = ipaddress.ip_network(cidr)
                (ipv4_set if net.version == 4 else ipv6_set).add(cidr)
            except ValueError:
                continue

        return {"ipv4": sorted(ipv4_set), "ipv6": sorted(ipv6_set)}

    @staticmethod
    def extract_root_domain(website: str) -> str | None:
        if not website:
            return None
        if not website.startswith(("http://", "https://")):
            website = "http://" + website
        host = urlparse(website).netloc.lower().split(":")[0]
        if host.startswith("www."):
            host = host[4:]
        return host or None

    # ------------------------------------------------------------------ #
    # Pasif subdomain kaynakları (her biri hata-izole)
    # ------------------------------------------------------------------ #
    def _valid_sub(self, host: str, domain: str) -> bool:
        return host == domain or (host.endswith("." + domain) and "." in host)

    def _src_crtsh(self, domain: str) -> tuple[str, set[str], str | None]:
        url = f"https://crt.sh/?q=%25.{domain}&output=json"
        try:
            resp = self.session.get(url, timeout=60)
            resp.raise_for_status()
            entries = resp.json()
            if not isinstance(entries, list):
                return "crt.sh", set(), "beklenmeyen format"
            subs = set()
            for entry in entries:
                for line in str(entry.get("name_value", "")).splitlines():
                    clean = line.strip().lstrip("*.").lower()
                    if self._valid_sub(clean, domain):
                        subs.add(clean)
            return "crt.sh", subs, None
        except Exception as exc:
            return "crt.sh", set(), str(exc)[:120]

    def _src_hackertarget(self, domain: str) -> tuple[str, set[str], str | None]:
        url = f"https://api.hackertarget.com/hostsearch/?q={domain}"
        try:
            resp = self.session.get(url, timeout=25)
            resp.raise_for_status()
            text = resp.text.strip()
            if not text or text.startswith("error") or "API count exceeded" in text:
                return "hackertarget", set(), f"limit/boş: {text[:80]}"
            subs = set()
            for line in text.splitlines():
                clean = line.split(",")[0].strip().lstrip("*.").lower()
                if self._valid_sub(clean, domain):
                    subs.add(clean)
            return "hackertarget", subs, None
        except Exception as exc:
            return "hackertarget", set(), str(exc)[:120]

    def _src_anubis(self, domain: str) -> tuple[str, set[str], str | None]:
        # jldc.me Anubis-DB: basit JSON dizisi
        url = f"https://jldc.me/anubis/subdomains/{domain}"
        try:
            resp = self.session.get(url, timeout=25)
            if resp.status_code == 404:
                return "anubis", set(), None  # kayıt yok, hata değil
            resp.raise_for_status()
            data = resp.json()
            if not isinstance(data, list):
                return "anubis", set(), "beklenmeyen format"
            subs = {str(h).strip().lstrip("*.").lower() for h in data}
            return "anubis", {s for s in subs if self._valid_sub(s, domain)}, None
        except Exception as exc:
            return "anubis", set(), str(exc)[:120]

    def _src_rapiddns(self, domain: str) -> tuple[str, set[str], str | None]:
        # rapiddns.io HTML tablosundan host çıkarımı (regex)
        url = f"https://rapiddns.io/subdomain/{domain}?full=1"
        try:
            resp = self.session.get(url, timeout=30)
            resp.raise_for_status()
            found = re.findall(r"<td>([A-Za-z0-9._-]+\.%s)</td>" % re.escape(domain), resp.text)
            subs = {h.strip().lstrip("*.").lower() for h in found}
            subs.add(domain)
            return "rapiddns", {s for s in subs if self._valid_sub(s, domain)}, None
        except Exception as exc:
            return "rapiddns", set(), str(exc)[:120]

    def fetch_all_subdomains(self, domain: str) -> tuple[list[str], dict[str, int], list[str]]:
        """Tüm kaynakları paralel çalıştırıp birleştirir. (hostlar, kaynak->sayı, hatalar)"""
        sources = [self._src_crtsh, self._src_hackertarget, self._src_anubis, self._src_rapiddns]
        all_subs: set[str] = set()
        per_source: dict[str, int] = {}
        errors: list[str] = []

        for name, subs, err in run_concurrent(
            lambda fn: fn(domain), sources, max_workers=self.source_workers,
            cancel_event=self.cancel_event,
        ):
            per_source[name] = len(subs)
            all_subs |= subs
            if err:
                errors.append(f"{name} ({domain}): {err}")
        return sorted(all_subs), per_source, errors

    # ------------------------------------------------------------------ #
    # IP / ASN eşleme
    # ------------------------------------------------------------------ #
    def lookup_ip_asns(self, ip_str: str) -> list[str]:
        if ip_str in self.ip_asn_cache:
            return self.ip_asn_cache[ip_str]
        url = f"https://stat.ripe.net/data/network-info/data.json?resource={ip_str}"
        payload = run_one(lambda: safe_get_json(self.session, url, timeout=15), self.cancel_event)
        asns = [str(a) for a in (payload or {}).get("data", {}).get("asns", [])]
        self.ip_asn_cache[ip_str] = asns
        return asns

    @staticmethod
    def match_networks(ip_str, ipv4_nets, ipv6_nets) -> str | None:
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            for net in (ipv4_nets if ip_obj.version == 4 else ipv6_nets):
                if ip_obj in net:
                    return str(net)
        except ValueError:
            return None
        return None

    def prioritize_subdomains(self, subdomains: list[str], root_domain: str) -> list[str]:
        """API/servis anahtar kelimesi içerenleri öne alır; kesilmeyi önler."""
        def score(host: str):
            sub_part = host[: -len(root_domain)].rstrip(".") if host.endswith("." + root_domain) else ""
            kw_hits = sum(1 for k in API_KEYWORDS if k in sub_part)
            depth = len(sub_part.split(".")) if sub_part else 0
            return (-kw_hits, depth, host)
        return sorted(subdomains, key=score)

    def resolve_host(self, host: str) -> list[str]:
        # Anonim mod: DoH (HTTPS) ile çöz -> istek proxied session'dan geçer,
        # yani DNS de Tor'dan gider; yerel getaddrinfo DNS sızıntısı olmaz.
        if self.proxy:
            return resolve_doh(self.session, host, self.doh_url)
        ips = set()
        try:
            for info in socket.getaddrinfo(host, None):
                ips.add(info[4][0])
        except socket.gaierror:
            pass
        return sorted(ips)

    def detect_wildcard_ips(self, domain: str, samples: int = 3) -> set[str]:
        """
        Rastgele, var olmayan alt alan adları çözümlenebiliyorsa domain
        wildcard DNS kullanıyordur. Bu IP'ler sahte-pozitif üretir; tespit
        edip işaretleriz. (Makale güvenilirliği için kritik.)
        """
        wildcard: set[str] = set()
        for _ in range(samples):
            if self._cancelled():
                break
            rnd = "".join(random.choices(string.ascii_lowercase + string.digits, k=20))
            wildcard |= set(run_one(lambda: self.resolve_host(f"{rnd}.{domain}"),
                                    self.cancel_event, default=[]))
        if wildcard:
            self.log.warning("  [!] Wildcard DNS tespit edildi (%s): %s",
                             domain, ", ".join(sorted(wildcard)))
        return wildcard

    def analyze_subdomain(self, host, root_domain, primary_v4, primary_v6,
                          related_prefixes_by_asn, resolved_ips, wildcard_ips=frozenset()) -> dict:
        sub_part = host[: -len(root_domain)].rstrip(".") if host.endswith("." + root_domain) else ""
        depth = len(sub_part.split(".")) if sub_part else 0
        matched_keywords = [k for k in API_KEYWORDS if k in sub_part]

        # Wildcard: çözülen IP'lerin tümü wildcard havuzundaysa host muhtemelen sahte-pozitif
        is_wildcard = bool(resolved_ips) and set(resolved_ips).issubset(wildcard_ips)

        primary_matches, related_matches, external_ips = [], [], []
        for ip_str in resolved_ips:
            p_prefix = self.match_networks(ip_str, primary_v4, primary_v6)
            if p_prefix:
                primary_matches.append({"ip": ip_str, "prefix": p_prefix})
                continue
            rel_hit = None
            for rel_asn, (r4, r6) in related_prefixes_by_asn.items():
                r_prefix = self.match_networks(ip_str, r4, r6)
                if r_prefix:
                    related_matches.append({"ip": ip_str, "asn": rel_asn, "prefix": r_prefix})
                    rel_hit = r_prefix
                    break
            if not rel_hit:
                external_ips.append({"ip": ip_str, "asns": self.lookup_ip_asns(ip_str)})

        return {
            "host": host,
            "depth": depth,
            "is_api_candidate": len(matched_keywords) > 0,
            "matched_keywords": matched_keywords,
            "resolved_ips": resolved_ips,
            "is_wildcard": is_wildcard,
            "in_primary_asn": len(primary_matches) > 0,
            "in_related_asn": len(related_matches) > 0,
            "matched_prefixes": primary_matches,
            "related_matches": related_matches,
            "external_ips": external_ips,
        }

    # ------------------------------------------------------------------ #
    # Ana akış
    # ------------------------------------------------------------------ #
    def process_operator(self, op: dict, max_subdomains: int) -> dict:
        asn, name = op["asn"], op["name"]
        domain = self.extract_root_domain(op["website"])
        self.log.info("-" * 60)
        self.log.info("Operatör: %s (%s) | AS%s | Domain: %s", name, op["aka"] or "-", asn, domain or "-")

        prefixes = self.fetch_announced_prefixes(asn)
        primary_v4 = [ipaddress.ip_network(c) for c in prefixes["ipv4"]]
        primary_v6 = [ipaddress.ip_network(c) for c in prefixes["ipv6"]]

        related_asns = sorted(set(DEFAULT_RELATED_ASNS.get(asn, []) + self.extra_related_asns))
        related_prefixes_by_asn = {}
        for r_asn in related_asns:
            if r_asn == asn:
                continue
            r_pref = self.fetch_announced_prefixes(r_asn)
            related_prefixes_by_asn[r_asn] = (
                [ipaddress.ip_network(c) for c in r_pref["ipv4"]],
                [ipaddress.ip_network(c) for c in r_pref["ipv6"]],
            )
        self.log.info("Prefix: IPv4=%d IPv6=%d | İlişkili ASN=%s",
                      len(prefixes["ipv4"]), len(prefixes["ipv6"]), related_asns or "Yok")

        sub_results, sub_errors, per_source = [], [], {}
        total_found = 0
        if domain:
            raw_subs, per_source, sub_errors = self.fetch_all_subdomains(domain)
            total_found = len(raw_subs)
            for err in sub_errors:
                self.log.warning("  [!] %s", err)
            ordered = self.prioritize_subdomains(raw_subs, domain)[:max_subdomains]
            self.log.info("Subdomain: %d bulundu (%s) | %d analiz ediliyor (eşzamanlı DNS)",
                          total_found, ", ".join(f"{k}:{v}" for k, v in per_source.items()) or "-",
                          len(ordered))

            # 0) Wildcard DNS tespiti (sahte-pozitif eleme)
            wildcard_ips = self.detect_wildcard_ips(domain)

            # 1) Eşzamanlı DNS çözümleme
            resolved_map: dict[str, list[str]] = {}
            for host, ips in run_concurrent(
                lambda h: (h, self.resolve_host(h)), ordered,
                max_workers=self.dns_workers, desc="DNS", logger=self.log,
                cancel_event=self.cancel_event,
            ):
                resolved_map[host] = ips

            # 2) ASN eşleme + sınıflandırma (seri; RIPE cache'li)
            for host in ordered:
                info = self.analyze_subdomain(host, domain, primary_v4, primary_v6,
                                              related_prefixes_by_asn, resolved_map.get(host, []),
                                              wildcard_ips)
                if self._cancelled():
                    break  # yarım kalan ASN sorgusu yanlış sınıflandırma üretmesin
                sub_results.append(info)
                if info["resolved_ips"]:
                    tag = ("WILDCARD" if info["is_wildcard"]
                           else "ANA-ASN" if info["in_primary_asn"]
                           else "GRUP-ASN" if info["in_related_asn"] else "DIŞ/CDN")
                    kw = f" [kw:{','.join(info['matched_keywords'])}]" if info["matched_keywords"] else ""
                    self.log.debug("  - %s (d%d) -> %s [%s]%s", host, info["depth"],
                                   ", ".join(info["resolved_ips"]), tag, kw)

        # Wildcard hostlar sahte-pozitif -> API adayı listesinden çıkarılır
        api_results = [s for s in sub_results if s["is_api_candidate"] and not s["is_wildcard"]]
        summary = {
            "total_subdomains_discovered": total_found,
            "subdomains_analyzed": len(sub_results),
            "resolved_subdomains": sum(1 for s in sub_results if s["resolved_ips"]),
            "wildcard_subdomains": sum(1 for s in sub_results if s["is_wildcard"]),
            "primary_asn_matches": sum(1 for s in sub_results if s["in_primary_asn"]),
            "related_asn_matches": sum(1 for s in sub_results if s["in_related_asn"]),
            "api_candidates_count": len(api_results),
            "sources": per_source,
        }
        self.log.info("Özet: API Adayı=%d | Ana ASN=%d | Grup ASN=%d",
                      summary["api_candidates_count"], summary["primary_asn_matches"],
                      summary["related_asn_matches"])

        return {
            "operator": op, "related_asns": related_asns, "root_domain": domain,
            "summary": summary, "prefixes": prefixes, "subdomain_errors": sub_errors,
            "subdomains_analyzed": sub_results, "api_candidates": api_results,
        }

    def run(self, query: str, max_operators: int = 10, max_subdomains_per_op: int = 500) -> dict[str, str]:
        self.log.info("Gelişmiş otomatik keşif başlatıldı: '%s'", query)
        operators = self.find_operators_peeringdb(query)
        self.log.info("PeeringDB kayıt: %d | İşlenecek: %d", len(operators), min(len(operators), max_operators))

        report = [self.process_operator(op, max_subdomains_per_op) for op in operators[:max_operators]]

        base = f"auto_probe_v3_{query.strip().lower().replace(' ', '_')}"
        paths = {
            "json": write_json(report, base + ".json"),
            "csv": write_csv(report, base + ".csv"),
            "html": write_html(report, query, base + ".html"),
        }
        self.log.info("Tamamlandı. Çıktılar: %s", " | ".join(paths.values()))
        return paths


# --------------------------------------------------------------------------- #
# Çıktı üreticileri
# --------------------------------------------------------------------------- #
def write_json(report: list[dict], path: str) -> str:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    return path


def write_csv(report: list[dict], path: str) -> str:
    """Her subdomain için düz bir satır (BI/Excel'e uygun). utf-8-sig -> Excel Türkçe okur."""
    with open(path, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f)
        w.writerow(["operator", "asn", "root_domain", "host", "depth",
                    "api_candidate", "matched_keywords", "resolved_ips", "classification"])
        for entry in report:
            op = entry["operator"]
            for s in entry["subdomains_analyzed"]:
                cls = ("WILDCARD" if s.get("is_wildcard")
                       else "ANA-ASN" if s["in_primary_asn"]
                       else "GRUP-ASN" if s["in_related_asn"]
                       else "DIŞ/CDN" if s["resolved_ips"] else "ÇÖZÜLEMEDİ")
                w.writerow([op["name"], op["asn"], entry["root_domain"] or "", s["host"], s["depth"],
                            "evet" if s["is_api_candidate"] else "hayır",
                            ";".join(s["matched_keywords"]), ";".join(s["resolved_ips"]), cls])
    return path


def write_html(report: list[dict], query: str, path: str) -> str:
    """Bağımsız (tek dosya) HTML rapor — tarayıcıda açılır."""
    esc = html.escape
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    parts = [f"""<!doctype html><html lang="tr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ASM Raporu — {esc(query)}</title>
<style>
 body{{font:14px/1.5 system-ui,sans-serif;margin:0;background:#0f1115;color:#e6e6e6}}
 header{{padding:20px 28px;background:#161a22;border-bottom:1px solid #2a2f3a}}
 h1{{margin:0;font-size:20px}} .sub{{color:#8a92a6;font-size:13px}}
 .op{{margin:22px 28px;background:#161a22;border:1px solid #2a2f3a;border-radius:10px;overflow:hidden}}
 .op h2{{margin:0;padding:14px 18px;font-size:16px;background:#1c2230;border-bottom:1px solid #2a2f3a}}
 .meta{{padding:10px 18px;color:#aeb6c7;font-size:13px}}
 table{{width:100%;border-collapse:collapse;font-size:13px}}
 th,td{{padding:7px 12px;text-align:left;border-bottom:1px solid #222733}}
 th{{color:#8a92a6;font-weight:600;position:sticky;top:0;background:#1c2230}}
 .tag{{padding:1px 8px;border-radius:999px;font-size:11px;font-weight:600}}
 .ana{{background:#163a2b;color:#4ade80}} .grup{{background:#3a2f16;color:#fbbf24}}
 .dis{{background:#2a2f3a;color:#9aa4b8}} .yok{{background:#3a1d1d;color:#f87171}}
 .wild{{background:#2a1d3a;color:#c084fc}}
 .kw{{color:#60a5fa;font-size:12px}} .api{{color:#4ade80;font-weight:600}}
 td a{{color:inherit;text-decoration:none}} td a:hover{{text-decoration:underline}}
 .filters{{display:flex;gap:10px;margin:0 28px 10px;flex-wrap:wrap;align-items:center}}
 .filters input,.filters select{{background:#161a22;color:#e6e6e6;border:1px solid #2a2f3a;
   border-radius:8px;padding:7px 10px;font-size:13px}}
 .filters input{{min-width:240px;flex:1}}
 .filters label{{color:#aeb6c7;font-size:13px;display:flex;align-items:center;gap:5px}}
 .filters .cnt{{color:#8a92a6;font-size:12px;margin-left:auto}}
 tr.hide{{display:none}}
</style></head><body>
<header><h1>Saldırı Yüzeyi Raporu — {esc(query)}</h1>
<div class="sub">Üretim: {now} · Operatör sayısı: {len(report)}</div></header>
<div class="filters">
 <input id="q" type="search" placeholder="Ara: host veya anahtar kelime...">
 <select id="fcls">
  <option value="">Sınıf: hepsi</option>
  <option value="ANA-ASN">ANA-ASN</option><option value="GRUP-ASN">GRUP-ASN</option>
  <option value="DIŞ/CDN">DIŞ/CDN</option><option value="WILDCARD">WILDCARD</option>
  <option value="ÇÖZÜLEMEDİ">ÇÖZÜLEMEDİ</option>
 </select>
 <label><input id="fapi" type="checkbox"> Yalnız API adayı</label>
 <span class="cnt" id="cnt"></span>
</div>"""]

    for entry in report:
        op, summ = entry["operator"], entry["summary"]
        parts.append(f"""<div class="op"><h2>{esc(op['name'])} · AS{op['asn']}</h2>
<div class="meta">Domain: {esc(entry['root_domain'] or '-')} ·
 Bulunan: {summ['total_subdomains_discovered']} · Çözülen: {summ['resolved_subdomains']} ·
 Wildcard: {summ.get('wildcard_subdomains', 0)} ·
 API adayı: <span class="api">{summ['api_candidates_count']}</span> ·
 Ana ASN: {summ['primary_asn_matches']} · Grup ASN: {summ['related_asn_matches']} ·
 Kaynaklar: {esc(', '.join(f'{k}:{v}' for k,v in summ.get('sources',{}).items()) or '-')}</div>
<table><thead><tr><th>Host</th><th>Sınıf</th><th>IP(ler)</th><th>Anahtar kelime</th></tr></thead><tbody>""")
        rows = sorted(entry["subdomains_analyzed"],
                      key=lambda s: (s.get("is_wildcard", False),
                                     not s["is_api_candidate"], not s["resolved_ips"], s["host"]))
        for s in rows:
            if s.get("is_wildcard"):
                cls, label = "wild", "WILDCARD"
            elif s["in_primary_asn"]:
                cls, label = "ana", "ANA-ASN"
            elif s["in_related_asn"]:
                cls, label = "grup", "GRUP-ASN"
            elif s["resolved_ips"]:
                cls, label = "dis", "DIŞ/CDN"
            else:
                cls, label = "yok", "ÇÖZÜLEMEDİ"
            inner = f'<span class="api">{esc(s["host"])}</span>' if s["is_api_candidate"] else esc(s["host"])
            # Tıklanınca yeni sekmede açılır (analistin tarayıcısından doğrudan gider)
            host_html = (f'<a href="https://{esc(s["host"])}" target="_blank" '
                         f'rel="noopener noreferrer">{inner}</a>')
            stxt = esc((s["host"] + " " + " ".join(s["matched_keywords"])).lower())
            parts.append(f"""<tr data-cls="{label}" data-api="{1 if s['is_api_candidate'] else 0}" data-s="{stxt}"><td>{host_html}</td><td><span class="tag {cls}">{label}</span></td>
<td>{esc(', '.join(s['resolved_ips']) or '-')}</td>
<td class="kw">{esc(', '.join(s['matched_keywords']) or '-')}</td></tr>""")
        parts.append("</tbody></table></div>")

    parts.append("""<script>
(function(){
 var q=document.getElementById('q'),fcls=document.getElementById('fcls'),
     fapi=document.getElementById('fapi'),cnt=document.getElementById('cnt'),
     rows=[].slice.call(document.querySelectorAll('.op tbody tr'));
 function apply(){
  var t=q.value.trim().toLowerCase(),cl=fcls.value,api=fapi.checked,n=0;
  rows.forEach(function(r){
   var ok=(!t||r.getAttribute('data-s').indexOf(t)>=0)
        &&(!cl||r.getAttribute('data-cls')===cl)
        &&(!api||r.getAttribute('data-api')==='1');
   r.classList.toggle('hide',!ok); if(ok)n++;
  });
  cnt.textContent=n+' / '+rows.length+' host';
 }
 [q,fcls,fapi].forEach(function(el){el.addEventListener('input',apply);});
 apply();
})();
</script>
</body></html>""")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(parts))
    return path


def main():
    parser = argparse.ArgumentParser(description="Telekom OSINT & ASM Keşif Probu v3")
    parser.add_argument("query", nargs="?", help="Operatör adı veya ülke adı/kodu")
    parser.add_argument("--max-ops", type=int, default=10, help="İşlenecek maksimum operatör sayısı")
    parser.add_argument("--max-subs", type=int, default=500, help="Operatör başına analiz edilecek alt alan adı sayısı")
    parser.add_argument("--related-asns", type=int, nargs="*", default=[], help="Ek grup/ilişkili ASN numaraları")
    parser.add_argument("--dns-workers", type=int, default=40, help="Eşzamanlı DNS çözümleme işçi sayısı")
    parser.add_argument("-v", "--verbose", action="store_true", help="Her host için ayrıntılı (DEBUG) çıktı")
    add_network_args(parser)
    args = parser.parse_args()

    log = setup_logging(args.verbose)
    proxy, ua, ok = resolve_network(args, log)
    if not ok:
        return

    target = args.query or input("Operatör veya ülke girin: ")
    engine = ReconEngine(extra_related_asns=args.related_asns, dns_workers=args.dns_workers,
                         verbose=args.verbose, proxy=proxy, user_agent=ua)
    engine.run(target, max_operators=args.max_ops, max_subdomains_per_op=args.max_subs)


if __name__ == "__main__":
    main()
