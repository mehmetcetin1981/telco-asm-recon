"""inventory SQLite deposu — ağsız, :memory: ile saf mantık."""
import inventory


def _asset(host, sev="DÜŞÜK", score=20, live=True, cls="ANA-ASN", tls_err=None):
    a = {"host": host, "operator": "Op", "asn": 111, "classification": cls,
         "resolved_ips": ["1.2.3.4"], "matched_keywords": [],
         "risk": {"severity": sev, "score": score, "reasons": []},
         "live": {}}
    if live:
        a["live"]["https"] = {"status": 200}
    if tls_err:
        a["live"]["tls"] = {"verify_error": tls_err}
    return a


def _conn():
    return inventory.connect(":memory:")


def test_first_scan_all_new():
    c = _conn()
    r = inventory.record_scan(c, "TR", [_asset("a.tr", "ORTA", 45), _asset("b.tr", "DÜŞÜK", 20)])
    assert r["scan_id"] == 1
    d = r["diff"]
    assert d["counts"]["added"] == 2 and d["counts"]["old"] == 0
    assets = inventory.list_assets(c, "TR")
    assert {a["host"] for a in assets} == {"a.tr", "b.tr"}
    # ilk tur -> hepsi "new" olayı
    evs = inventory.recent_events(c, "TR", types=["new"])
    assert len(evs) == 2


def test_escalation_new_and_removed():
    c = _conn()
    inventory.record_scan(c, "TR", [_asset("a.tr", "DÜŞÜK", 20), _asset("b.tr", "ORTA", 45)])
    # a yükseldi, c yeni geldi, b kayboldu
    r = inventory.record_scan(c, "TR", [_asset("a.tr", "YÜKSEK", 80), _asset("c.tr", "ORTA", 50)])
    d = r["diff"]
    assert d["counts"]["added"] == 1          # c.tr
    assert d["counts"]["escalated"] == 1      # a.tr DÜŞÜK->YÜKSEK
    assert d["counts"]["removed"] == 1        # b.tr
    esc = {e["host"] for e in d["escalated"]}
    assert esc == {"a.tr"}
    # kaybolan b artık present değil, ama kayıtta kalır
    present = {a["host"] for a in inventory.list_assets(c, "TR", present_only=True)}
    assert present == {"a.tr", "c.tr"}
    allh = {a["host"] for a in inventory.list_assets(c, "TR", present_only=False)}
    assert "b.tr" in allh


def test_first_seen_preserved():
    c = _conn()
    inventory.record_scan(c, "TR", [_asset("a.tr", "DÜŞÜK", 20)])
    first = inventory.list_assets(c, "TR")[0]["first_seen"]
    inventory.record_scan(c, "TR", [_asset("a.tr", "YÜKSEK", 80)])
    row = inventory.list_assets(c, "TR")[0]
    assert row["first_seen"] == first        # ilk görülme korunur
    assert row["severity"] == "YÜKSEK"       # son durum güncellenir


def test_newly_live_and_tls_event():
    c = _conn()
    inventory.record_scan(c, "TR", [_asset("a.tr", live=False)])
    r = inventory.record_scan(c, "TR", [_asset("a.tr", live=True, tls_err="hostname mismatch")])
    assert r["diff"]["counts"]["newly_live"] == 1
    assert r["diff"]["counts"]["new_tls_err"] == 1
    types = {e["type"] for e in inventory.recent_events(c, "TR")}
    assert {"newly_live", "new_tls_err"}.issubset(types)


def test_label_isolation():
    c = _conn()
    inventory.record_scan(c, "TR", [_asset("x.tr")])
    inventory.record_scan(c, "FR", [_asset("x.tr")])  # aynı host, farklı label
    # FR için x.tr YENİ sayılmalı (TR'den bağımsız)
    r = inventory.record_scan(c, "FR", [_asset("x.tr"), _asset("y.fr")])
    assert r["diff"]["counts"]["added"] == 1  # yalnız y.fr
    assert inventory.stats(c, "TR")["present"] == 1
    assert inventory.stats(c, "FR")["present"] == 2


def test_stats_and_min_severity_filter():
    c = _conn()
    inventory.record_scan(c, "TR", [_asset("a.tr", "YÜKSEK", 80),
                                    _asset("b.tr", "ORTA", 45),
                                    _asset("c.tr", "DÜŞÜK", 20, live=False)])
    s = inventory.stats(c, "TR")
    assert s["present"] == 3 and s["high"] == 1 and s["med"] == 1 and s["live"] == 2
    hi = inventory.list_assets(c, "TR", min_severity="ORTA")
    assert {a["host"] for a in hi} == {"a.tr", "b.tr"}
