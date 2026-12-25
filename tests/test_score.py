"""Risk skorlama (recon_score) birim testleri — ağ yok, saf mantık."""
from recon_score import score_asset

LIVE200 = {"https": {"status": 200}, "http": {}, "tls": {}}


def _sub(host="x.ex.com", primary=True, ips=("1.2.3.4",)):
    return {"host": host, "in_primary_asn": primary, "in_related_asn": False,
            "resolved_ips": list(ips)}


def test_not_live_no_shodan_is_info():
    r = score_asset(_sub(ips=[]), None)
    assert r["score"] == 0 and r["severity"] == "BİLGİ"


def test_200_only_is_low():
    r = score_asset(_sub(), LIVE200)
    assert r["score"] == 15 and r["severity"] == "DÜŞÜK"


def test_nonprod_plus_200_is_med():
    r = score_asset(_sub(host="dev.ex.com"), LIVE200)
    assert r["score"] == 50 and r["severity"] == "ORTA"
    assert any("non-prod" in x for x in r["reasons"])


def test_401_does_not_add_200():
    r = score_asset(_sub(), {"https": {"status": 401}, "http": {}, "tls": {}})
    assert r["score"] == 0
    assert any("401/403" in x for x in r["reasons"])


def test_cleartext_http_adds():
    live = {"https": {}, "http": {"status": 200, "final_url": "http://x.ex.com"}, "tls": {}}
    r = score_asset(_sub(), live)
    assert any("cleartext" in x for x in r["reasons"])


def test_tls_verify_error_adds():
    live = {"https": {"status": 200}, "http": {}, "tls": {"verify_error": "self-signed"}}
    r = score_asset(_sub(), live)
    assert any("TLS" in x for x in r["reasons"])


def test_api_doc_exposed_adds_25():
    live = {**LIVE200, "api_docs": [{"kind": "openapi", "path": "/openapi.json"}]}
    r = score_asset(_sub(), live)
    assert r["score"] == 40  # 200(15) + api_doc(25)
    assert any("doküman" in x for x in r["reasons"])


def test_shodan_risky_port_when_not_live():
    r = score_asset(_sub(), None, {"ports": [3389, 443], "vulns": []})
    assert r["score"] == 15
    assert any("RDP" in x for x in r["reasons"])


def test_shodan_cve_when_not_live():
    r = score_asset(_sub(), None, {"ports": [3389], "vulns": ["CVE-2021-1"]})
    assert r["score"] == 40  # port(15) + cve(25)


def test_shodan_combines_with_live():
    r = score_asset(_sub(), LIVE200, {"ports": [6379], "vulns": []})
    assert r["score"] == 30  # 200(15) + risky port(15)


def test_shadow_it_when_external():
    r = score_asset(_sub(primary=False), LIVE200)
    assert any("ASN" in x for x in r["reasons"])


def test_telco_gateway_auth_discount():
    # auth portalı + bilinen gateway: operatörde beklenen -> indirim
    live = {**LIVE200, "api": {"verdict": "API", "gateway": "Kong"}}
    r = score_asset(_sub(host="login.ex.com"), live)
    # auth_portal(20) + status_200(15) = 35, gateway indirim -10 => 25
    assert r["score"] == 25
    assert any("gateway" in x.lower() for x in r["reasons"])


def test_telco_api_401_good_posture_discount():
    # non-prod + API 401/403: auth mevcut -> indirim
    live = {"https": {"status": 401}, "http": {}, "tls": {}, "api": {"verdict": "API"}}
    r = score_asset(_sub(host="api-test.ex.com"), live)
    # nonprod(35) - api_auth(10) = 25
    assert r["score"] == 25
    assert any("iyi duruş" in x for x in r["reasons"])


def test_telco_no_effect_without_api():
    # live.api yoksa telco indirimi uygulanmaz (geriye uyumluluk)
    r = score_asset(_sub(host="login.ex.com"), LIVE200)
    assert r["score"] == 35  # auth(20)+200(15), indirim YOK


def test_weak_cors_wildcard_scored():
    live = {**LIVE200, "api": {"verdict": "API", "cors": "*"}}
    r = score_asset(_sub(), live)
    assert r["score"] == 30  # 200(15) + weak_cors(15)
    assert any("CORS" in x and "wildcard" in x for x in r["reasons"])


def test_specific_cors_not_scored():
    live = {**LIVE200, "api": {"verdict": "API", "cors": "https://app.ex.com"}}
    r = score_asset(_sub(), live)
    assert r["score"] == 15  # yalnız 200; belirli origin ceza değil


def test_openid_config_informational_not_serious():
    # OIDC discovery standart -> +25 ciddi doküman SAYILMAZ, yalnız bilgilendirme
    live = {**LIVE200, "api_docs": [{"kind": "openid-config", "path": "/.well-known/openid-configuration"}]}
    r = score_asset(_sub(), live)
    assert r["score"] == 15  # yalnız 200; openid-config +25 EKLEMEZ
    assert any("OIDC" in x for x in r["reasons"])


def test_openapi_still_serious():
    # gerçek şema ifşası hâlâ ciddi (+25)
    live = {**LIVE200, "api_docs": [{"kind": "openapi", "path": "/openapi.json"}]}
    r = score_asset(_sub(), live)
    assert r["score"] == 40


# --- PR6: CAMARA kaynak ağırlıkları + CORS ek not + yanlış-pozitif regresyonu ---
def test_camara_corroborated_scored():
    live = {**LIVE200, "camara": {"families": ["SIM Swap"], "source": "corroborated"}}
    r = score_asset(_sub(), live)
    assert r["score"] == 25  # 200(15) + corroborated(10)
    assert any("doğrulanmış" in x for x in r["reasons"])


def test_camara_live_observed_scored():
    live = {**LIVE200, "camara": {"families": ["SIM Swap"], "source": "live_observed"}}
    r = score_asset(_sub(), live)
    assert r["score"] == 20  # 200(15) + live(5)


def test_camara_archive_only_is_info():
    live = {**LIVE200, "camara": {"families": ["SIM Swap"], "source": "archive_only"}}
    r = score_asset(_sub(), live)
    assert r["score"] == 15  # arşiv-only skor eklemez
    assert any("arşiv-only" in x for x in r["reasons"])


def test_camara_portal_is_info():
    live = {**LIVE200, "camara": {"families": [], "portal": True, "source": "live_observed"}}
    r = score_asset(_sub(), live)
    assert r["score"] == 15
    assert any("portal" in x for x in r["reasons"])


def test_gateway_403_with_camara_no_false_positive():
    # Gateway arkası 403 + CAMARA eşleşmesi "doğrulanmış sızıntı" gibi patlamamalı
    live = {"https": {"status": 403}, "http": {}, "tls": {},
            "api": {"verdict": "API", "gateway": "Apigee"},
            "camara": {"families": ["SIM Swap"], "source": "live_observed"}}
    r = score_asset(_sub(host="api.op.com"), live)
    assert r["score"] == 0  # 403(0) - api_auth(10) + camara_live(5) -> max(0,..)=0
    assert any("iyi duruş" in x for x in r["reasons"])


def test_weak_cors_credentials_note():
    live = {**LIVE200, "api": {"verdict": "API", "cors": "*",
            "cors_credentials": True, "cors_vary_origin": True}}
    r = score_asset(_sub(), live)
    assert r["score"] == 30  # 200(15)+weak_cors(15); ek sinyaller SKORU patlatmaz
    assert any("ACAC:true" in x and "Vary:Origin" in x for x in r["reasons"])
