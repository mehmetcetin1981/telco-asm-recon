"""recon_common yardımcıları + notify eşik mantığı — ağ yok (monkeypatch)."""
import notify
from recon_common import resolve_proxy
from recon_config import _merge, DEFAULTS


def test_resolve_proxy():
    assert resolve_proxy(None, True) == "socks5h://127.0.0.1:9050"
    assert resolve_proxy("http://127.0.0.1:8080", False) == "http://127.0.0.1:8080"
    assert resolve_proxy(None, False) is None
    # özel proxy, tor'u ezer
    assert resolve_proxy("socks5h://x:9150", True) == "socks5h://x:9150"


def test_config_deep_merge():
    merged = _merge({"a": {"x": 1, "y": 2}, "b": 3}, {"a": {"y": 9}, "c": 4})
    assert merged["a"] == {"x": 1, "y": 9}  # derin birleşme
    assert merged["b"] == 3 and merged["c"] == 4


def test_defaults_have_expected_sections():
    for key in ("api_keywords", "score", "api_discovery", "camara", "alerts", "network", "api_docs"):
        assert key in DEFAULTS


def _capture(monkeypatch):
    calls = []
    monkeypatch.setattr(notify, "_post", lambda url, payload, logger, timeout=15: calls.append((url, payload)) or True)
    return calls


def test_notify_scan_threshold(monkeypatch):
    calls = _capture(monkeypatch)
    scored = [
        {"host": "a", "risk": {"severity": "YÜKSEK", "score": 75, "reasons": ["r"]}},
        {"host": "b", "risk": {"severity": "BİLGİ", "score": 0, "reasons": []}},
    ]
    n = notify.notify_scan(scored, "q", webhook="http://sink/x", min_severity="ORTA")
    assert n == 1 and len(calls) == 1
    assert calls[0][1]["counts"]["total"] == 1  # BİLGİ elendi


def test_notify_scan_no_target(monkeypatch):
    _capture(monkeypatch)
    scored = [{"host": "a", "risk": {"severity": "YÜKSEK", "score": 75, "reasons": []}}]
    assert notify.notify_scan(scored, "q") == 0  # hedef yok


def test_notify_scan_below_threshold(monkeypatch):
    _capture(monkeypatch)
    scored = [{"host": "a", "risk": {"severity": "DÜŞÜK", "score": 15, "reasons": []}}]
    assert notify.notify_scan(scored, "q", webhook="http://sink/x", min_severity="ORTA") == 0


def test_notify_diff_only_on_change(monkeypatch):
    calls = _capture(monkeypatch)
    nochange = {"counts": {"added": 0, "escalated": 0, "newly_live": 0, "new_tls_err": 0}}
    assert notify.notify_diff(nochange, "q", webhook="http://sink/x") == 0
    change = {"counts": {"added": 1, "escalated": 0, "newly_live": 0, "new_tls_err": 0},
              "added": [{"host": "n", "risk": {"severity": "ORTA", "score": 40}}],
              "escalated": [], "new_tls_err": []}
    assert notify.notify_diff(change, "q", webhook="http://sink/x") == 1
    assert calls[-1][1]["event"] == "diff"
