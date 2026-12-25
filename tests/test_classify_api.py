"""check_http_live.classify_api + _doc_exposed birim testleri — ağ yok."""
from check_http_live import classify_api, _doc_exposed, _detect_gateway


def _scheme(status=200, ct="text/html", signals=None, body=""):
    return {"status": status, "content_type": ct, "signals": signals or {}, "body_sample": body}


def test_json_content_type_is_sure_api():
    r = classify_api("api.ex.com", {"https": _scheme(ct="application/json",
                     signals={"content-type": "application/json"}, body='{"x":1}'), "http": {}})
    assert r["verdict"] == "API" and r["confidence"] == "kesin"


def test_bearer_is_sure_api():
    r = classify_api("x.ex.com", {"https": _scheme(status=401,
                     signals={"www-authenticate": "Bearer realm=x"}), "http": {}})
    assert r["verdict"] == "API" and r["confidence"] == "kesin"


def test_gateway_kong_detected():
    assert _detect_gateway({"via": "kong/3.4"}) == "Kong"
    r = classify_api("gw.ex.com", {"https": _scheme(signals={"via": "kong/3.4"}), "http": {}})
    assert r["gateway"] == "Kong" and r["confidence"] == "kesin"


def test_cors_only_is_maybe():
    r = classify_api("cdn.ex.com", {"https": _scheme(ct="image/png",
                     signals={"access-control-allow-origin": "*"}), "http": {}})
    assert r["verdict"] == "API" and r["confidence"] == "olası"


def test_cors_wildcard_captured():
    r = classify_api("cdn.ex.com", {"https": _scheme(
        signals={"access-control-allow-origin": "*"}), "http": {}})
    assert r["cors"] == "*"
    assert any("wildcard" in s for s in r["signals"])


def test_cors_specific_not_wildcard():
    r = classify_api("cdn.ex.com", {"https": _scheme(
        signals={"access-control-allow-origin": "https://app.ex.com"}), "http": {}})
    assert r["cors"] == "https://app.ex.com"
    assert not any("wildcard" in s for s in r["signals"])


def test_host_keyword_is_maybe():
    r = classify_api("portal.ex.com", {"https": _scheme(body="<!doctype html><html>"), "http": {}})
    assert r["verdict"] == "API" and r["confidence"] == "olası"


def test_plain_web_is_web():
    r = classify_api("www.ex.com", {"https": _scheme(signals={"server": "nginx"},
                     body="<!doctype html><html>hi"), "http": {}})
    assert r["verdict"] == "Web"


def test_doc_exposed_openapi():
    assert _doc_exposed("openapi", 200, "application/json", '{"openapi":"3.0.0","paths":{}}')
    assert not _doc_exposed("openapi", 200, "text/html", "<!doctype html>404")


def test_doc_exposed_openid_and_graphql():
    assert _doc_exposed("openid-config", 200, "application/json",
                        '{"issuer":"x","authorization_endpoint":"y"}')
    assert _doc_exposed("graphql", 400, "application/json",
                        '{"errors":[{"message":"Must provide query string"}]}')


def test_doc_not_exposed_random():
    assert not _doc_exposed("openapi", 200, "text/html", "<html>hoşgeldiniz</html>")


def test_doc_exposed_odoo():
    assert _doc_exposed("odoo-db-manager", 200, "text/html",
                        "<html>Odoo — Set a master password to manage databases</html>")
    assert _doc_exposed("odoo", 200, "text/html", '<script>odoo.define("x")</script>')
    assert not _doc_exposed("odoo", 200, "text/html", "<html>sıradan site</html>")


# --- PR6: CORS ek sinyalleri + canlı CAMARA tespiti ---
def test_cors_credentials_and_vary_captured():
    r = classify_api("api.ex.com", {"https": _scheme(signals={
        "access-control-allow-origin": "*",
        "access-control-allow-credentials": "true",
        "vary": "Origin, Accept-Encoding"}), "http": {}})
    assert r["cors"] == "*" and r["cors_credentials"] is True and r["cors_vary_origin"] is True
    assert any("ACAC:true" in s and "Vary:Origin" in s for s in r["signals"])


def test_live_camara_from_portal_and_path():
    from check_http_live import _live_camara
    # portal host -> families boş ama portal True
    r = _live_camara("developer.op.com", {}, {}, {})
    assert r["portal"] is True and r["source"] == "live_observed"
    # final_url path CAMARA -> aile
    r = _live_camara("api.op.com", {"final_url": "https://api.op.com/sim-swap/v0/check"}, {}, {})
    assert "SIM Swap" in r["families"]
    # wellknown disallow yolundan CAMARA
    r = _live_camara("op.com", {}, {}, {"disallow": ["/number-verification/v1/verify"]})
    assert "Number Verification" in r["families"]
    # sıradan host -> boş
    assert _live_camara("www.op.com", {"final_url": "https://www.op.com/"}, {}, {}) == {}
