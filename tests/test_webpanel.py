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
