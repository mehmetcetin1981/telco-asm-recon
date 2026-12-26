"""Durdurma davranışı — yalnız yerel (127.0.0.1) yavaş sunucu, dış ağ yok."""
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import auto_probe
import webpanel
from recon_common import (CancelToken, ScanCancelled, make_session, run_concurrent, run_one)


def _cancel_after(token, sec):
    threading.Timer(sec, token.set).start()


def test_run_concurrent_does_not_wait_for_running_tasks():
    token, release, started = CancelToken(), threading.Event(), []

    def slow(i):
        started.append(i)
        release.wait(10)
        return i
    _cancel_after(token, 0.2)
    t0 = time.monotonic()
    try:
        assert list(run_concurrent(slow, range(50), max_workers=4, cancel_event=token)) == []
        assert time.monotonic() - t0 < 2
        assert token.inflight == 4
    finally:
        release.set()
    for _ in range(100):
        if token.inflight == 0:
            break
        time.sleep(0.02)
    assert token.inflight == 0
    assert len(started) == 4  # sıradakiler hiç başlamadı


def test_run_concurrent_and_run_one_without_cancel():
    assert sorted(run_concurrent(lambda x: x * 2, range(100), max_workers=8)) == list(range(0, 200, 2))
    assert sorted(run_concurrent(lambda x: 1 // x or 1, [0, 1, 2], cancel_event=CancelToken())) == [1, 1]
    assert run_one(lambda: 7) == 7
    assert run_one(lambda: 7, CancelToken()) == 7


@pytest.fixture
def server():
    hits = []

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            self.send_response(503)
            self.send_header("Retry-After", "30")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *a):
            pass
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}", hits
    srv.shutdown()
    srv.server_close()


def test_session_stops_retries_and_new_requests(server):
    url, hits = server
    token = CancelToken()
    s = make_session(cancel_event=token)
    s.trust_env = False
    _cancel_after(token, 0.3)
    t0 = time.monotonic()
    with pytest.raises(ScanCancelled):
        s.get(url + "/a", timeout=5)      # Retry-After: 30 beklemesi kesilmeli
    assert time.monotonic() - t0 < 3
    with pytest.raises(ScanCancelled):
        s.get(url + "/b", timeout=5)
    assert hits == ["/a"]


def test_job_cancels_during_subdomain_collection(monkeypatch):
    """Eskiden en uzun beklenen aşama: crt.sh yanıt vermezken durdurma."""
    release, entered = threading.Event(), threading.Event()
    monkeypatch.setitem(webpanel.CONFIG, "network", {"proxy": "", "tor": False})
    monkeypatch.setattr(auto_probe, "safe_get_json", lambda *a, **k: None)

    def stuck(self, domain):
        entered.set()
        release.wait(20)
        return "x", set(), None
    for n in ("_src_crtsh", "_src_hackertarget", "_src_anubis", "_src_rapiddns"):
        monkeypatch.setattr(auto_probe.ReconEngine, n, stuck)
    monkeypatch.setattr(auto_probe.ReconEngine, "resolve_host", lambda self, h: pytest.fail("DNS"))

    op = {"asn": 64500, "name": "T", "aka": "", "website": "https://example.com"}
    jobs = {}
    for jid in ("a", "b"):
        jobs[jid] = {"status": "queued", "log": [], "result": None, "cancel": CancelToken()}
        monkeypatch.setitem(webpanel.JOBS, jid, jobs[jid])
    ths = {j: threading.Thread(target=webpanel._run_job, args=(j, {"operators": [op]}), daemon=True)
           for j in jobs}
    try:
        ths["a"].start()
        assert entered.wait(5)
        ths["b"].start()                   # sırada bekleyen iş de durdurulabilmeli
        jobs["b"]["cancel"].set()
        ths["b"].join(2)
        assert jobs["b"]["status"] == "cancelled"
        t0 = time.monotonic()
        jobs["a"]["cancel"].set()
        ths["a"].join(3)
        assert not ths["a"].is_alive() and time.monotonic() - t0 < 3
        assert jobs["a"]["status"] == "cancelled"
        assert jobs["a"]["cancel"].inflight == 4
        assert jobs["a"]["result"]["files"] == {}
    finally:
        release.set()
    assert webpanel._SCAN_LOCK.acquire(timeout=1)
    webpanel._SCAN_LOCK.release()
