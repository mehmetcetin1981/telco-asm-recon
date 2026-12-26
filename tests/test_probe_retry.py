"""Tor'da takılan yol: yeni devreden tek tekrar + yalnız yanıt veren şemada devam — ağ yok."""
import check_http_live as chl
import wellknown
from recon_common import fresh_circuit_proxy, make_session
from recon_score import score_asset

TOR = "socks5h://127.0.0.1:9050"
OK = {"status": 200, "final_url": "http://h/", "server": "", "title": "", "content_type": "",
      "signals": {}, "body_sample": ""}
DEAD = {"status": "TIMEOUT", "error": "ConnectTimeout"}


def test_fresh_circuit_proxy():
    a, b = fresh_circuit_proxy(TOR), fresh_circuit_proxy(TOR)
    assert a != b and a.startswith("socks5h://asm") and a.endswith("@127.0.0.1:9050")
    for other in (None, "", "http://127.0.0.1:8080", "socks5h://u:p@127.0.0.1:9050",
                  "socks5h://proxy.example:9050", "socks5h://127.0.0.1:1080"):
        assert fresh_circuit_proxy(other) is None


def _run(monkeypatch, proxy, good):
    """good(is_fresh, scheme) -> yanıt verir mi. Döner: (sonuç, çağrılar, doc/wk kayıtları)"""
    calls, later = [], []
    base = make_session(proxy=proxy, user_agent="UA-X")

    def fake(session, scheme, host, timeout):
        fresh = session is not base
        calls.append((scheme, fresh, timeout, session.headers["User-Agent"]))
        return dict(OK) if good(fresh, scheme) else dict(DEAD)
    monkeypatch.setattr(chl, "probe_scheme", fake)
    monkeypatch.setattr(chl, "grab_tls", lambda *a, **k: later.append(("tls", k["proxy"])))
    monkeypatch.setattr(chl, "probe_api_docs",
                        lambda s, h, p, **k: later.append(("docs", s is base, k["schemes"])) or [])
    monkeypatch.setattr(wellknown, "scan_wellknown",
                        lambda s, h, p, **k: later.append(("wk", s is base, k["schemes"])) or {})
    return chl.probe_host(base, "h.example", proxy, True, True), calls, later


def test_stalled_http_recovers_on_new_circuit(monkeypatch):
    res, calls, later = _run(monkeypatch, TOR, lambda fresh, s: fresh and s == "http")
    assert res["live"] and res["http"]["status"] == 200 and res["https"]["status"] == "TIMEOUT"
    assert len(calls) == 4 and {c[3] for c in calls} == {"UA-X"}  # UA korunur
    assert {c[2] for c in calls} == {chl.PROXY_TIMEOUT}
    # ölü https yolları tek tek beklenmez; çalışan (yeni) oturum kullanılır
    assert later == [("docs", False, ("http",)), ("wk", False, ("http",))]


def test_no_retry_when_ok_or_direct(monkeypatch):
    _, calls, later = _run(monkeypatch, TOR, lambda fresh, s: True)
    assert len(calls) == 2 and later[0] == ("tls", TOR)
    res, calls, later = _run(monkeypatch, None, lambda fresh, s: False)
    assert len(calls) == 2 and not res["live"] and later == []
    assert {c[2] for c in calls} == {chl.TIMEOUT}


def test_timeout_is_not_reported_as_closed_port():
    sub = {"host": "h.example", "resolved_ips": ["192.0.2.1"], "in_primary_asn": True}
    r = score_asset(sub, {"live": False, "https": DEAD, "http": DEAD}, None)
    assert r["reasons"] == ["yanıt yok (zaman aşımı)"]
    closed = {"status": "CONN_ERROR"}
    assert score_asset(sub, {"live": False, "https": closed, "http": closed}, None)["reasons"] == ["port kapalı"]
