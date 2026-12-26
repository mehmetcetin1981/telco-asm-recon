"""webpanel güvenlik birim testleri — ağ yok, saf mantık.

Dosya adı doğrulaması (traversal reddi) ve /api/operators'ın kullandığı
proxy çözümleme sözleşmesi (Tor/proxy seçiliyse PeeringDB sorgusu da
proxy'den gitmeli).
"""
from webpanel import FILE_RE, resolve_proxy


def test_file_re_accepts_valid():
    for name in ("recon_tr.json", "recon_tr.csv", "recon_tr.html",
                 "recon_kw zain.json", "recon_a-b.csv"):
        assert FILE_RE.match(name), name


def test_file_re_rejects_traversal_and_abs():
    bad = ["../recon_tr.json", "recon_../x.json", "/etc/passwd",
           "C:/x/recon_tr.json", "recon_tr.txt", "recon_tr.exe",
           "foo_recon.json", "recon_tr.json.exe", "recon_/tr.json"]
    for name in bad:
        assert not FILE_RE.match(name), name


def test_operators_proxy_resolution_tor():
    # Tor seçiliyse PeeringDB keşfi socks5h (uzak DNS) proxy'sinden gider
    assert resolve_proxy(None, tor=True) == "socks5h://127.0.0.1:9050"


def test_operators_proxy_custom_overrides_tor():
    assert resolve_proxy("http://127.0.0.1:8080", tor=True) == "http://127.0.0.1:8080"


def test_operators_no_proxy_when_direct():
    # Tor/proxy yoksa doğrudan (None) — mevcut davranış korunur
    assert resolve_proxy(None, tor=False) is None
    assert resolve_proxy("", tor=False) is None


# --- PR8: API sertleştirme (token auth / rate limit / bind güvenliği) ---
import webpanel


def test_auth_ok_no_token_is_open():
    webpanel.AUTH_TOKEN = None
    assert webpanel._auth_ok(None) is True
    assert webpanel._auth_ok("Bearer anything") is True


def test_auth_ok_with_token():
    webpanel.AUTH_TOKEN = "s3cr3t-token"
    try:
        assert webpanel._auth_ok("Bearer s3cr3t-token") is True
        assert webpanel._auth_ok("Bearer wrong") is False
        assert webpanel._auth_ok("s3cr3t-token") is False   # Bearer şeması yok
        assert webpanel._auth_ok(None) is False
    finally:
        webpanel.AUTH_TOKEN = None


def test_bind_refused_fail_closed():
    # localhost dışı + token yok -> reddet
    assert webpanel._bind_refused("0.0.0.0", None) is True
    assert webpanel._bind_refused("10.0.0.5", "") is True
    # localhost -> token gerekmez
    assert webpanel._bind_refused("127.0.0.1", None) is False
    assert webpanel._bind_refused("localhost", None) is False
    # localhost dışı ama token var -> izin
    assert webpanel._bind_refused("0.0.0.0", "tok") is False


def test_rate_limit_window():
    webpanel.RATE_PER_MIN = 3
    webpanel._RATE.clear()
    try:
        assert all(webpanel._rate_ok("9.9.9.9") for _ in range(3))
        assert webpanel._rate_ok("9.9.9.9") is False          # 4. istek reddedilir
        assert webpanel._rate_ok("8.8.8.8") is True           # farklı IP bağımsız
    finally:
        webpanel.RATE_PER_MIN = 120
        webpanel._RATE.clear()


# --- Tor/proxy: config.yaml tabanı ---
def test_config_tor_applies_when_request_omits_it(monkeypatch):
    monkeypatch.setitem(webpanel.CONFIG, "network", {"tor": True})
    assert webpanel._effective_network() == ("socks5h://127.0.0.1:9050", webpanel.GENERIC_UA)
    assert webpanel._effective_network("", False)[0] == "socks5h://127.0.0.1:9050"
    assert webpanel._anonymity_forced() is True


def test_config_proxy_and_ua_apply(monkeypatch):
    monkeypatch.setitem(webpanel.CONFIG, "network",
                        {"proxy": "http://127.0.0.1:8080", "user_agent": "X"})
    assert webpanel._effective_network() == ("http://127.0.0.1:8080", "X")


def test_direct_when_config_and_request_off(monkeypatch):
    monkeypatch.setitem(webpanel.CONFIG, "network", {"proxy": "", "tor": False})
    assert webpanel._effective_network() == (None, None)
    assert webpanel._effective_network(tor=True)[0] == "socks5h://127.0.0.1:9050"
    assert webpanel._anonymity_forced() is False


def test_scan_aborts_when_config_tor_unverified(monkeypatch):
    """config tor açık + doğrulama başarısız -> istek tor=false dese de tarama yok."""
    monkeypatch.setitem(webpanel.CONFIG, "network", {"tor": True})
    monkeypatch.setattr(webpanel, "make_session", lambda **k: None)
    monkeypatch.setattr(webpanel, "verify_anonymity", lambda *a: (False, ""))
    called = []
    monkeypatch.setattr(webpanel, "scan_assets", lambda *a, **k: called.append(1))
    monkeypatch.setitem(webpanel.JOBS, "t", {"status": "queued", "log": [], "result": None,
                                             "cancel": webpanel.CancelToken()})
    webpanel._run_job("t", {"operators": [{"asn": 1}], "tor": False})
    assert webpanel.JOBS["t"]["status"] == "error"
    assert not called
