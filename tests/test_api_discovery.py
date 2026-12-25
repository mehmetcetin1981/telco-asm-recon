"""api_discovery sınıflandırma + CAMARA birim testleri — ağ yok."""
from api_discovery import (is_api_url, classify_endpoint, is_doc_url,
                           camara_family, is_portal_host, camara_confidence,
                           correlate_camara)


def test_is_api_url():
    assert is_api_url("https://api.ex.com/v2/users")
    assert is_api_url("https://ex.com/swagger.json")
    assert is_api_url("https://ex.com/graphql")
    assert not is_api_url("https://ex.com/about-us")
    assert not is_api_url("https://ex.com/logo.png")


def test_classify_endpoint():
    assert classify_endpoint("https://ex.com/openapi.json") == "doküman"
    assert classify_endpoint("https://ex.com/v1/users") == "sürümlü-rest"
    assert classify_endpoint("https://ex.com/api/users") == "rest/api"
    assert classify_endpoint("https://ex.com/.well-known/x") == "auth/oauth"


def test_is_doc_url():
    assert is_doc_url("https://ex.com/swagger-ui/index.html")
    assert is_doc_url("https://ex.com/services/billing?wsdl")
    assert not is_doc_url("https://ex.com/api/v1/x")


def test_camara_family():
    assert camara_family("https://api.op.com/sim-swap/v0/check") == "SIM Swap"
    assert camara_family("https://op.com/number-verification/v1/verify") == "Number Verification"
    assert camara_family("https://op.com/qod/v0/sessions") == "Quality on Demand"
    assert camara_family("https://op.com/about") is None
    # GSMA Open Gateway listesinden eklenenler
    assert camara_family("https://op.com/scam-signal/v0/signal") == "Scam Signal"
    assert camara_family("https://op.com/connectivity-insights/v0/x") == "Connectivity Insights"
    assert camara_family("https://op.com/device-identifier/v0/x") == "Device Identifier"
    # genel ödeme slug'ı CAMARA SAYILMAZ (yanlış-pozitif önleme)
    assert camara_family("https://shop.op.com/payment/checkout") is None


def test_camara_classified_as_camara_type():
    assert classify_endpoint("https://op.com/sim-swap/v0/check") == "camara"
    assert is_api_url("https://op.com/kyc-match/v0/match")


def test_portal_host():
    assert is_portal_host("developer.op.com")
    assert is_portal_host("apigee.op.com")
    assert not is_portal_host("www.op.com")


def test_camara_confidence():
    # gerçek endpoint deseni -> olası (yine de arşiv, doğrulanmalı)
    assert camara_confidence("https://api.op.com/sim-swap/v0/check") == "olası-endpoint"
    # portal host -> düşük güven
    assert camara_confidence("https://developer.op.com/catalog/sim-swap") == "portal/doküman"
    # doküman URL'si (CAMARA slug + openapi) -> düşük güven
    assert camara_confidence("https://api.op.com/sim-swap/openapi.json") == "portal/doküman"
    # CAMARA değil -> boş
    assert camara_confidence("https://shop.op.com/payment/checkout") == ""


def test_correlate_camara_sources():
    # yalnız canlı
    r = correlate_camara(["SIM Swap"], [])
    assert r["source"] == "live_observed" and r["families"] == ["SIM Swap"]
    # yalnız arşiv
    r = correlate_camara([], ["SIM Swap"])
    assert r["source"] == "archive_only"
    # her ikisi -> doğrulanmış/eşleşen, aileler birleşir
    r = correlate_camara(["SIM Swap"], ["SIM Swap", "Quality on Demand"])
    assert r["source"] == "corroborated"
    assert r["families"] == ["Quality on Demand", "SIM Swap"]
    assert r["live"] == ["SIM Swap"] and "Quality on Demand" in r["archive"]
    # hiçbiri
    assert correlate_camara([], []) == {}
