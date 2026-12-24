"""report.build_summary — ağ yok, geçici dosyaya yazar."""
from report import build_summary, _stats, _is_live


def _assets():
    return [
        {"host": "glpi.ex.com", "classification": "ANA-ASN", "resolved_ips": ["1.2.3.4"],
         "risk": {"severity": "YÜKSEK", "score": 75, "reasons": ["200 OK", "açıkta yönetim paneli: GLPI"]},
         "live": {"https": {"status": 200}, "api": {"verdict": "API", "confidence": "kesin"},
                  "tech": [{"name": "GLPI", "sensitive": True}], "api_docs": []},
         "shodan": {"vulns": ["CVE-2023-1"], "ports": [3389]}},
        {"host": "dev.ex.com", "classification": "DIŞ/CDN", "resolved_ips": ["5.6.7.8"],
         "risk": {"severity": "ORTA", "score": 45, "reasons": ["cleartext HTTP"]},
         "live": {"http": {"status": 200}}, "shodan": None},
        {"host": "x.ex.com", "classification": "ÇÖZÜLEMEDİ", "resolved_ips": [],
         "risk": {"severity": "BİLGİ", "score": 0, "reasons": ["çözülemedi"]}, "live": None},
    ]


def test_stats_counts():
    s = _stats(_assets())
    assert s["total"] == 3 and s["live"] == 2
    assert len(s["high"]) == 1 and len(s["med"]) == 1
    assert len(s["api"]) == 1 and len(s["panels"]) == 1 and len(s["cves"]) == 1


def test_is_live():
    assert _is_live({"live": {"https": {"status": 200}}})
    assert not _is_live({"live": None})


def test_build_summary_writes_html(tmp_path):
    out = tmp_path / "ozet.html"
    data = {"query": "Türkiye", "generated": "2026-12-24T00:00:00+00:00",
            "operators": [{"name": "Op A"}], "assets": _assets()}
    path = build_summary(data, str(out))
    html = out.read_text(encoding="utf-8")
    assert "Yönetici Özeti" in html
    assert "glpi.ex.com" in html            # en öncelikli bulgu listelendi
    assert "Açık yönetim paneli" in html    # öne çıkan sinyal chip'i
    assert "window.print()" in html         # yazdır butonu
    assert "@media print" in html           # baskı stili
    assert "Türkiye" in html


def test_build_summary_empty(tmp_path):
    out = tmp_path / "bos.html"
    build_summary({"query": "x", "assets": []}, str(out))
    assert "Yüksek/orta öncelikli bulgu yok" in out.read_text(encoding="utf-8")
