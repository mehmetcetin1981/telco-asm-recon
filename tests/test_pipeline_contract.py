"""PR6 çıktı sözleşmesi — build_slim_assets ve CSV'de CAMARA alanları (ağsız)."""
import csv

from recon import build_slim_assets, _write_csv


def _scored(camara=None):
    return [{
        "operator": "Op", "asn": 111,
        "sub": {"host": "api.op.com", "is_wildcard": False, "in_primary_asn": True,
                "in_related_asn": False, "resolved_ips": ["1.2.3.4"], "matched_keywords": ["api"]},
        "risk": {"score": 25, "severity": "DÜŞÜK", "severity_css": "low", "reasons": ["x"]},
        "live": {"https": {"status": 200}, "http": {}, "tls": {}},
        "shodan": None,
        "camara": camara,
    }]


def test_slim_assets_include_camara():
    cam = {"families": ["SIM Swap"], "source": "corroborated"}
    slim = build_slim_assets([], _scored(cam))
    assert slim[0]["camara"] == cam
    # camara yoksa alan None olarak var (sözleşme korunur)
    slim2 = build_slim_assets([], _scored(None))
    assert "camara" in slim2[0] and slim2[0]["camara"] is None


def test_csv_has_camara_columns(tmp_path):
    cam = {"families": ["SIM Swap", "QoD"], "source": "live_observed"}
    path = str(tmp_path / "out.csv")
    _write_csv(_scored(cam), path)
    with open(path, encoding="utf-8-sig", newline="") as f:
        rows = list(csv.reader(f))
    header, row = rows[0], rows[1]
    assert "camara_source" in header and "camara_families" in header
    i_src = header.index("camara_source")
    i_fam = header.index("camara_families")
    assert row[i_src] == "live_observed"
    assert row[i_fam] == "SIM Swap;QoD"
