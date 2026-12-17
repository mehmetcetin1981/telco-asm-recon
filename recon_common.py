"""
Ortak yardımcılar: merkezi HTTP session (retry/backoff), logging ve
eşzamanlı çalıştırma kolaylıkları. auto_probe.py ve check_http_live.py
bu modülü paylaşır.
"""
from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, Iterable, Iterator, TypeVar

import requests
from requests.adapters import HTTPAdapter

try:
    # urllib3 v1/v2 uyumluluğu (allowed_methods vs method_whitelist)
    from urllib3.util.retry import Retry
except Exception:  # pragma: no cover
    from requests.packages.urllib3.util.retry import Retry  # type: ignore

T = TypeVar("T")
R = TypeVar("R")

DEFAULT_UA = "SS7Secure-AutoProbe/3.0 (+https://ss7secure.com)"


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
) -> requests.Session:
    """
    429/5xx durumlarında otomatik retry + exponential backoff yapan,
    bağlantı havuzu büyütülmüş tek bir requests.Session döndürür.

    Böylece her fonksiyonda elle yazılan retry döngülerine gerek kalmaz.
    """
    session = requests.Session()
    session.headers.update({"User-Agent": user_agent})

    retry_cfg = Retry(
        total=retries,
        connect=retries,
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

    adapter = HTTPAdapter(max_retries=retry_cfg, pool_connections=pool_size, pool_maxsize=pool_size)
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

    cancel_event verilirse (threading.Event) ve set edilirse; bekleyen görevler
    iptal edilir ve döngü erken sonlanır (çalışmakta olanlar biter).
    """
    items = list(items)
    if not items:
        return

    done = 0
    total = len(items)
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {pool.submit(func, it): it for it in items}
        for fut in as_completed(futures):
            if cancel_event is not None and cancel_event.is_set():
                for f in futures:
                    f.cancel()
                if logger:
                    logger.info("  %s: iptal edildi (%d/%d)", desc or "görev", done, total)
                break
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
