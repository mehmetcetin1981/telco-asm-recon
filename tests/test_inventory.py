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
    # a yükseldi, c yeni geldi, b kayboldu (grace=1 -> anında kayıp)
    r = inventory.record_scan(c, "TR", [_asset("a.tr", "YÜKSEK", 80), _asset("c.tr", "ORTA", 50)],
                              grace_misses=1)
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


def test_grace_period_flapping_not_new():
    """Kaynak kesintisi: host 1 tur kaybolur (stale), geri gelince YENİ sayılmaz."""
    c = _conn()
    inventory.record_scan(c, "TR", [_asset("a.tr"), _asset("b.tr")], grace_misses=2)
    # Tur2: b kaybolur ama grace=2 -> henüz 'gone' değil, 'stale'
    r2 = inventory.record_scan(c, "TR", [_asset("a.tr")], grace_misses=2)
    assert r2["diff"]["counts"]["removed"] == 0
    brow = [a for a in inventory.list_assets(c, "TR", present_only=False) if a["host"] == "b.tr"][0]
    assert brow["status"] == "stale" and brow["present"] == 1
    # Tur3: b geri gelir -> churn önleme sayesinde "new" DEĞİL (stale old'da vardı)
    r3 = inventory.record_scan(c, "TR", [_asset("a.tr"), _asset("b.tr")], grace_misses=2)
    assert r3["diff"]["counts"]["added"] == 0
    brow = [a for a in inventory.list_assets(c, "TR") if a["host"] == "b.tr"][0]
    assert brow["status"] == "active" and brow["miss_count"] == 0


def test_grace_period_gone_after_threshold():
    """Ardışık grace_misses tur görülmezse 'gone' + removed olayı."""
    c = _conn()
    inventory.record_scan(c, "TR", [_asset("a.tr"), _asset("b.tr")], grace_misses=2)
    r2 = inventory.record_scan(c, "TR", [_asset("a.tr")], grace_misses=2)  # b miss=1 stale
    assert r2["diff"]["counts"]["removed"] == 0
    r3 = inventory.record_scan(c, "TR", [_asset("a.tr")], grace_misses=2)  # b miss=2 gone
    assert r3["diff"]["counts"]["removed"] == 1
    assert r3["diff"]["removed"][0]["host"] == "b.tr"
    present = {a["host"] for a in inventory.list_assets(c, "TR", present_only=True)}
    assert present == {"a.tr"}
    assert "removed" in {e["type"] for e in inventory.recent_events(c, "TR")}


def test_retention_prune_events():
    c = _conn()
    inventory.record_scan(c, "TR", [_asset("a.tr"), _asset("b.tr")])
    assert len(inventory.recent_events(c, "TR")) >= 2
    # 0 gün -> tüm geçmiş olaylar silinir (hepsi "şimdiden" eski sayılır değil;
    # prune_events gelecekteki kesim: days=0 hiçbirini silmemeli -> sınırsız)
    removed = inventory.prune_events(c, days=0)
    assert removed == 0 and len(inventory.recent_events(c, "TR")) >= 2


def test_wal_concurrent_read_write(tmp_path):
    """Dosya DB'de WAL açık; bir bağlantı yazarken diğeri kilit hatasız okur."""
    db = str(tmp_path / "t.db")
    c1 = inventory.connect(db)
    assert c1.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
    inventory.record_scan(c1, "TR", [_asset("a.tr")])
    c2 = inventory.connect(db)  # ikinci eşzamanlı bağlantı
    inventory.record_scan(c1, "TR", [_asset("a.tr"), _asset("b.tr")], grace_misses=2)
    rows = inventory.list_assets(c2, "TR")  # c2 kilitlenmeden c1'in yazdığını görür
    assert any(a["host"] == "b.tr" for a in rows)
    c1.close(); c2.close()


def test_stats_and_min_severity_filter():
    c = _conn()
    inventory.record_scan(c, "TR", [_asset("a.tr", "YÜKSEK", 80),
                                    _asset("b.tr", "ORTA", 45),
                                    _asset("c.tr", "DÜŞÜK", 20, live=False)])
    s = inventory.stats(c, "TR")
    assert s["present"] == 3 and s["high"] == 1 and s["med"] == 1 and s["live"] == 2
    hi = inventory.list_assets(c, "TR", min_severity="ORTA")
    assert {a["host"] for a in hi} == {"a.tr", "b.tr"}


def test_camara_persisted_in_inventory():
    c = _conn()
    a = _asset("api.tr", "ORTA", 45)
    a["camara"] = {"families": ["SIM Swap"], "source": "corroborated"}
    b = _asset("dev.tr", "DÜŞÜK", 20)
    b["camara"] = {"families": ["QoD"], "source": "archive_only"}
    inventory.record_scan(c, "TR", [a, b])
    rows = {r["host"]: r for r in inventory.list_assets(c, "TR")}
    assert rows["api.tr"]["camara_source"] == "corroborated"
    assert rows["api.tr"]["camara_families"] == "SIM Swap"
    assert rows["dev.tr"]["camara_source"] == "archive_only"
    s = inventory.stats(c, "TR")
    assert s["cam_corroborated"] == 1 and s["cam_archive_only"] == 1 and s["cam_live_observed"] == 0
