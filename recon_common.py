"""
Ortak yardımcılar: merkezi HTTP session (retry/backoff), logging ve
eşzamanlı çalıştırma kolaylıkları. auto_probe.py ve check_http_live.py
bu modülü paylaşır.
"""
from __future__ import annotations

import logging
import queue
import secrets
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from typing import Callable, Iterable, Iterator, TypeVar
from urllib.parse import urlparse

import requests
from requests.adapters import HTTPAdapter

try:
    # urllib3 v1/v2 uyumluluğu (allowed_methods vs method_whitelist)
    from urllib3.util.retry import Retry
except Exception:  # pragma: no cover
    from requests.packages.urllib3.util.retry import Retry  # type: ignore

T = TypeVar("T")
R = TypeVar("R")

MAX_RETRY_WAIT = 30  # sn; tek bir yeniden deneme öncesi azami bekleme

DEFAULT_UA = "SS7Secure-AutoProbe/3.0 (+https://ss7secure.com)"
# Anonim modda kimlik açığa çıkmasın diye jenerik tarayıcı UA
GENERIC_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36")


# --------------------------------------------------------------------------- #
# İptal
# --------------------------------------------------------------------------- #
class ScanCancelled(Exception):
    """Tarama durduruldu; yeni ağ isteği başlatılmaz."""


class CancelToken(threading.Event):
    """İptal işareti + o an çalışan görev sayısı (`inflight`)."""

    def __init__(self):
        super().__init__()
        self._lock = threading.Lock()
        self.inflight = 0

    @contextmanager
    def track(self):
        with self._lock:
            self.inflight += 1
        try:
            yield
        finally:
            with self._lock:
                self.inflight -= 1


# --------------------------------------------------------------------------- #
# Anonimlik / proxy
# --------------------------------------------------------------------------- #
def resolve_proxy(proxy: str | None = None, tor: bool = False) -> str | None:
    """CLI/config'ten gelen proxy/tor seçimini tek bir proxy URL'sine indirger."""
    if proxy:
        return proxy
    if tor:
        return "socks5h://127.0.0.1:9050"  # Tor varsayılan SOCKS portu (uzak DNS)
    return None


def fresh_circuit_proxy(proxy: str | None) -> str | None:
    """
    Yerel Tor için AYRI devre kullanan proxy URL'si (rastgele SOCKS kimliği; Tor'un
    varsayılan IsolateSOCKSAuth davranışı). Tor değilse None. Takılan bir çıkış
    düğümünde aynı yoldan tekrar denemek yerine yeni yol açmak için kullanılır.
    """
    u = urlparse(proxy or "")
    if (u.scheme not in ("socks5", "socks5h") or u.username
            or u.hostname not in ("127.0.0.1", "localhost") or u.port not in (9050, 9150)):
        return None
    return f"{u.scheme}://asm{secrets.token_hex(6)}:x@{u.hostname}:{u.port}"


def connect_socket(host: str, port: int, timeout: float, proxy: str | None = None):
    """
    (host, port) için bağlı bir soket döndürür. proxy verilirse PySocks ile
    SOCKS/HTTP proxy üzerinden bağlanır; SOCKS5h/SOCKS4a ve http proxy'de uzak
    DNS kullanılır (rdns=True) — yani hedef host adı YEREL olarak çözülmez,
    DNS sızıntısı olmaz. proxy yoksa düz TCP bağlantısı kurulur.
    """
    if not proxy:
        return socket.create_connection((host, port), timeout=timeout)
    try:
        import socks  # PySocks
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError(
            "Proxy/Tor için PySocks gerekli: pip install PySocks  (veya requests[socks])") from exc

    u = urlparse(proxy)
    scheme = (u.scheme or "").lower()
    s = socks.socksocket()
    s.settimeout(timeout)
    if scheme in ("socks5", "socks5h"):
        s.set_proxy(socks.SOCKS5, u.hostname, u.port or 1080,
                    rdns=(scheme == "socks5h"), username=u.username, password=u.password)
    elif scheme in ("socks4", "socks4a"):
        s.set_proxy(socks.SOCKS4, u.hostname, u.port or 1080, rdns=(scheme == "socks4a"))
    elif scheme in ("http", "https"):
        s.set_proxy(socks.HTTP, u.hostname, u.port or 8080,
                    username=u.username, password=u.password)
    else:
        raise ValueError(f"Desteklenmeyen proxy şeması: {scheme!r}")
    s.connect((host, port))
    return s


def resolve_doh(session: requests.Session, host: str,
                doh_url: str = "https://1.1.1.1/dns-query", timeout: int = 10) -> list[str]:
    """
    DNS-over-HTTPS (RFC 8484 JSON) ile A/AAAA kaydı çözer. İstek `session`
    üzerinden gider; session proxied ise (Tor) DNS de Tor'dan geçer ve yerel
    çözümleyiciye sızmaz. Hata/boş durumda [] döner.
    """
    ips: set[str] = set()
    for rtype in ("A", "AAAA"):
        try:
            resp = session.get(doh_url, params={"name": host, "type": rtype},
                               headers={"accept": "application/dns-json"}, timeout=timeout)
            resp.raise_for_status()
            for ans in resp.json().get("Answer", []):
                # type 1 = A, 28 = AAAA (CNAME=5 atlanır; zincir sonundaki IP alınır)
                if ans.get("type") in (1, 28) and ans.get("data"):
                    ips.add(ans["data"].strip())
        except Exception:
            continue
    return sorted(ips)


def verify_anonymity(session: requests.Session, logger: logging.Logger | None = None,
                     timeout: int = 20) -> tuple[bool, str]:
    """
    Tarama ÖNCESİ gerçekten Tor/proxy üzerinden çıkıldığını doğrular.
    check.torproject.org IsTor bayrağını ve görünen çıkış IP'sini döndürür.
    Döner: (is_tor, çıkış_ip). Ağ hatasında (False, "").
    """
    try:
        r = session.get("https://check.torproject.org/api/ip", timeout=timeout)
        r.raise_for_status()
        data = r.json()
        is_tor = bool(data.get("IsTor"))
        ip = str(data.get("IP", ""))
        if logger:
            logger.info("Anonimlik kontrolü: IsTor=%s | görünen çıkış IP=%s", is_tor, ip or "?")
        return is_tor, ip
    except Exception as exc:
        if logger:
            logger.warning("Anonimlik kontrolü yapılamadı: %s", str(exc)[:120])
        return False, ""


def add_network_args(parser) -> None:
    """Giriş noktalarına ortak anonimlik bayraklarını ekler (--tor/--proxy)."""
    g = parser.add_argument_group("anonimlik")
    g.add_argument("--tor", action="store_true",
                   help="Tüm trafiği (HTTP+TLS+DNS) Tor'dan geçir (socks5h://127.0.0.1:9050)")
    g.add_argument("--proxy", default=None,
                   help="Özel proxy URL'si (socks5h://host:port veya http://host:port). --tor yerine.")
    g.add_argument("--no-verify-anon", action="store_true",
                   help="Tarama öncesi Tor/anonimlik doğrulamasını atla (önerilmez)")


def resolve_network(args, logger: logging.Logger) -> tuple[str | None, str, bool]:
    """
    CLI argümanları + config'ten etkin proxy'yi ve User-Agent'ı belirler; proxy
    varsa (ve kapatılmadıysa) tarama öncesi anonimliği DOĞRULAR.
    Döner: (proxy, user_agent, ok). ok=False -> çağıran taramayı İPTAL etmeli.
    """
    from recon_config import CONFIG  # döngüsel importu önlemek için yerel
    net = CONFIG.get("network", {})
    proxy = resolve_proxy(
        getattr(args, "proxy", None) or net.get("proxy") or None,
        getattr(args, "tor", False) or net.get("tor", False),
    )
    ua = net.get("user_agent") or (GENERIC_UA if proxy else DEFAULT_UA)
    if not proxy:
        return None, ua, True

    logger.info("Anonim mod ETKİN: tüm trafik %s üzerinden geçecek (UA: jenerik).", proxy)
    verify = net.get("verify_anonymity", True) and not getattr(args, "no_verify_anon", False)
    if verify:
        try:
            chk = make_session(retries=2, backoff=0.5, user_agent=ua, proxy=proxy)
        except RuntimeError as exc:
            logger.error("%s", exc)
            return None, ua, False
        is_tor, ip = verify_anonymity(chk, logger)
        if not is_tor:
            logger.error(
                "Anonimlik DOĞRULANAMADI (IsTor=false, görünen IP=%s). Kaynak IP'niz "
                "sızabileceği için tarama iptal edildi. Tor çalışıyor mu (ör. Tor Browser "
                "ya da `tor` servisi)? Doğrulamayı atlamak için --no-verify-anon.", ip or "?")
            return None, ua, False
    return proxy, ua, True


# --------------------------------------------------------------------------- #
# Logging
# --------------------------------------------------------------------------- #
def setup_logging(verbose: bool = False) -> logging.Logger:
    """Konsola renksiz, zaman damgalı tek tip log üretir."""
    level = logging.DEBUG if verbose else logging.INFO
    logger = logging.getLogger("recon")
    if logger.handlers:  # tekrar kurulumda handler çoğalmasını önle
        logger.setLevel(level)
        return logger

    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s %(message)s", "%H:%M:%S"))
    logger.addHandler(handler)
    logger.setLevel(level)
    logger.propagate = False
    return logger


# --------------------------------------------------------------------------- #
# HTTP Session
# --------------------------------------------------------------------------- #
def make_session(
    retries: int = 3,
    backoff: float = 1.0,
    user_agent: str = DEFAULT_UA,
    pool_size: int = 50,
    proxy: str | None = None,
    cancel_event=None,
    connect_retries: int | None = None,
) -> requests.Session:
    """
    429/5xx durumlarında otomatik retry + exponential backoff yapan,
    bağlantı havuzu büyütülmüş tek bir requests.Session döndürür.

    Böylece her fonksiyonda elle yazılan retry döngülerine gerek kalmaz.

    proxy verilirse (örn. 'socks5h://127.0.0.1:9050') tüm HTTP(S) istekleri
    o proxy'den geçer; socks5h'de DNS de uzaktan (proxy üzerinden) çözülür.

    cancel_event verilirse; set edildikten sonra yeni istek, yönlendirme ya da
    yeniden deneme başlamaz (ScanCancelled), retry beklemeleri hemen kesilir.
    """
    def check_cancel():
        if cancel_event is not None and cancel_event.is_set():
            raise ScanCancelled("tarama durduruldu")

    class _Retry(Retry):
        def increment(self, *args, **kwargs):
            check_cancel()
            return super().increment(*args, **kwargs)

        def sleep(self, response=None):
            # Sunucu saatlerce Retry-After verebilir (ör. PeeringDB ~1 saat): tarama
            # takılmasın diye bekleme MAX_RETRY_WAIT ile sınırlı.
            delay = None
            if self.respect_retry_after_header and response is not None:
                delay = self.get_retry_after(response)
            delay = min(delay or self.get_backoff_time(), MAX_RETRY_WAIT)
            if cancel_event is None:
                time.sleep(delay)
            else:
                cancel_event.wait(delay)
                check_cancel()

    class _Adapter(HTTPAdapter):
        def send(self, *args, **kwargs):  # her yönlendirme adımı da buradan geçer
            check_cancel()
            return super().send(*args, **kwargs)

    session = requests.Session()
    session.headers.update({"User-Agent": user_agent})
    if proxy:
        session.proxies.update({"http": proxy, "https": proxy})

    retry_cfg = _Retry(
        total=retries,
        connect=retries if connect_retries is None else connect_retries,
        read=retries,
        status=retries,
        backoff_factor=backoff,
        status_forcelist=(429, 500, 502, 503, 504),
        respect_retry_after_header=True,
        raise_on_status=False,
    )
    # urllib3 v2 'allowed_methods', v1 'method_whitelist' kullanır.
    try:
        retry_cfg.allowed_methods = frozenset(["GET", "HEAD"])
    except Exception:
        pass

    adapter = _Adapter(max_retries=retry_cfg, pool_connections=pool_size, pool_maxsize=pool_size)
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    return session


def safe_get_json(session: requests.Session, url: str, timeout: int = 30):
    """GET + .json(); herhangi bir hata/parse sorununda None döner."""
    try:
        resp = session.get(url, timeout=timeout)
        resp.raise_for_status()
        return resp.json()
    except Exception:
        return None


def query_internetdb(session: requests.Session, ip: str, timeout: int = 15) -> dict | None:
    """
    Shodan InternetDB (ücretsiz, anahtarsız, PASİF): bir IP için Shodan'ın
    ZATEN taradığı açık portları, hostname'leri, etiketleri ve bilinen CVE'leri
    döndürür. Biz hedefe port taraması YAPMAYIZ — yalnız Shodan'ın veritabanını
    okuruz. İstek `session` üzerinden gider (proxy/Tor varsa oradan).

    Döner: {ip, ports, cpes, hostnames, tags, vulns} | kayıt yoksa boş alanlar |
    hata/zaman aşımında None.
    """
    try:
        r = session.get(f"https://internetdb.shodan.io/{ip}", timeout=timeout)
        if r.status_code == 404:
            return {"ip": ip, "ports": [], "cpes": [], "hostnames": [], "tags": [], "vulns": []}
        r.raise_for_status()
        d = r.json()
        return {
            "ip": ip,
            "ports": d.get("ports", []) or [],
            "cpes": d.get("cpes", []) or [],
            "hostnames": d.get("hostnames", []) or [],
            "tags": d.get("tags", []) or [],
            "vulns": d.get("vulns", []) or [],
        }
    except Exception:
        return None


# --------------------------------------------------------------------------- #
# Eşzamanlılık
# --------------------------------------------------------------------------- #
def run_concurrent(
    func: Callable[[T], R],
    items: Iterable[T],
    max_workers: int = 20,
    desc: str | None = None,
    logger: logging.Logger | None = None,
    cancel_event=None,
) -> Iterator[R]:
    """
    func'ı items üzerinde thread pool ile çalıştırır, sonuçları
    tamamlandıkça (sırasız) üretir. İstisnalar yutulmaz; func kendi
    içinde yakalamalı. None dönen sonuçlar atlanır.

    cancel_event verilir (threading.Event / CancelToken) ve set edilirse; bekleyen
    görevler iptal edilir ve döngü ~0,2 sn içinde sonlanır. Çalışmakta olanlar
    BEKLENMEZ: arka planda kendi zaman aşımlarıyla biter, sonuçları atılır.
    """
    items = list(items)
    if not items:
        return

    def cancelled() -> bool:
        return cancel_event is not None and cancel_event.is_set()

    def task(item):
        if cancelled():
            raise ScanCancelled()
        if isinstance(cancel_event, CancelToken):
            with cancel_event.track():
                return func(item)
        return func(item)

    done = 0
    total = len(items)
    finished: queue.SimpleQueue = queue.SimpleQueue()
    pool = ThreadPoolExecutor(max_workers=max_workers)
    try:
        futures = {}
        for it in items:
            fut = pool.submit(task, it)
            futures[fut] = it
            fut.add_done_callback(finished.put)
        while done < total:
            try:
                fut = finished.get(timeout=0.2)  # iptal işaretine sık sık bak
            except queue.Empty:
                fut = None
            if cancelled():
                if logger:
                    logger.info("  %s: iptal edildi (%d/%d)", desc or "görev", done, total)
                break
            if fut is None:
                continue
            done += 1
            try:
                result = fut.result()
            except Exception as exc:  # pragma: no cover
                if logger:
                    logger.debug("görev hatası (%s): %s", futures[fut], exc)
                continue
            if desc and logger and (done % 25 == 0 or done == total):
                logger.info("  %s: %d/%d tamam", desc, done, total)
            if result is not None:
                yield result
    finally:
        stop = cancelled()
        pool.shutdown(wait=not stop, cancel_futures=stop)


def run_one(func: Callable[[], R], cancel_event=None, default=None):
    """Tek bir bloklayan çağrı; iptal gelirse bitmesini beklemeden `default` döner."""
    if cancel_event is None:
        return func()
    return next(run_concurrent(lambda _: func(), [None], 1, cancel_event=cancel_event), default)
