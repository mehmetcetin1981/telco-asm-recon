"""PeeringDB operatör sorgusu: Tor önce, engelde doğrudan yedek, hata iletimi — ağ yok."""
import pytest

import auto_probe
import recon_common
from auto_probe import OperatorLookupError, ReconEngine
from recon_config import DEFAULTS

TOR = "socks5h://127.0.0.1:9050"


class _Resp:
    def __init__(self, code, data=None, headers=None):
        self.status_code, self._data, self.headers = code, data, headers or {}

    def json(self):
        return {"data": self._data or []}


def _ok(url, **k):
    return _Resp(200, [{"id": 1}] if "/org?" in url else [{"id": 9, "asn": 64500, "name": "T"}])


@pytest.fixture(autouse=True)
def _clean_cache():
    auto_probe._OPERATOR_CACHE.clear()
    yield
    auto_probe._OPERATOR_CACHE.clear()


def _engine(monkeypatch, fallback, proxy=TOR):
    monkeypatch.setitem(auto_probe.CONFIG, "network", {"peeringdb_direct_fallback": fallback})
    return ReconEngine(proxy=proxy)


def _fail(*a, **k):
    pytest.fail("bu oturum kullanılmamalıydı")


def test_sessions_and_default(monkeypatch):
    assert DEFAULTS["network"]["peeringdb_direct_fallback"] is False
    e = _engine(monkeypatch, True)
    assert e.peeringdb_session.proxies["https"] == e.session.proxies["https"] == TOR
    assert e.peeringdb_fallback.proxies == {}
    assert _engine(monkeypatch, False).peeringdb_fallback is None
    assert _engine(monkeypatch, True, proxy=None).peeringdb_fallback is None


def test_tor_first_direct_not_used_when_it_works(monkeypatch):
    e = _engine(monkeypatch, True)
    monkeypatch.setattr(e.peeringdb_session, "get", _ok)
    monkeypatch.setattr(e.peeringdb_fallback, "get", _fail)
    assert len(e.find_operators_peeringdb("NL", raise_errors=True)) == 1
    assert e.peeringdb_used_direct is False


def test_blocked_tor_falls_back_only_if_allowed(monkeypatch):
    e = _engine(monkeypatch, True)
    monkeypatch.setattr(e.peeringdb_session, "get", lambda *a, **k: _Resp(403))
    monkeypatch.setattr(e.peeringdb_fallback, "get", _ok)
    assert len(e.find_operators_peeringdb("NL", raise_errors=True)) == 1
    assert e.peeringdb_used_direct is True
    e = _engine(monkeypatch, False)
    monkeypatch.setattr(e.peeringdb_session, "get", lambda *a, **k: _Resp(403))
    with pytest.raises(OperatorLookupError, match="engelledi"):
        e.find_operators_peeringdb("DE", raise_errors=True)


@pytest.mark.parametrize("resp,text", [
    (_Resp(429, headers={"Retry-After": "3556"}), "60 dakika"), (_Resp(500), "500")])
def test_other_errors_reported_without_going_direct(monkeypatch, resp, text):
    e = _engine(monkeypatch, True)
    monkeypatch.setattr(e.peeringdb_session, "get", lambda *a, **k: resp)
    monkeypatch.setattr(e.peeringdb_fallback, "get", _fail)
    with pytest.raises(OperatorLookupError, match=text):
        e.find_operators_peeringdb("NL", raise_errors=True)
    assert e.find_operators_peeringdb("NL") == []  # CLI: loglanır, çökmez


def test_cache_hits_and_empty_not_cached(monkeypatch):
    e = _engine(monkeypatch, False)
    monkeypatch.setattr(e.peeringdb_session, "get", lambda *a, **k: _Resp(200, []))
    assert e.find_operators_peeringdb("NL", raise_errors=True) == []
    monkeypatch.setattr(e.peeringdb_session, "get", _ok)
    first = e.find_operators_peeringdb("NL")
    first[0]["name"] = "bozuldu"
    monkeypatch.setattr(e.peeringdb_session, "get", _fail)
    assert e.find_operators_peeringdb(" nl ")[0]["name"] == "T"


def test_huge_retry_after_is_capped(monkeypatch):
    slept = []
    monkeypatch.setattr(recon_common.time, "sleep", slept.append)
    retry = recon_common.make_session().get_adapter("https://x").max_retries

    class R:
        headers = {"Retry-After": "3556"}
    retry.sleep(R())
    assert slept == [recon_common.MAX_RETRY_WAIT]
