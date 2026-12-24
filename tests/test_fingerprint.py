"""fingerprint.detect_tech + hassas-teknoloji skoru — ağ yok."""
from fingerprint import detect_tech
from recon_score import score_asset


def test_glpi_by_title_is_sensitive():
    t = detect_tech({}, title="GLPI - Authentication")
    assert any(x["name"] == "GLPI" and x["sensitive"] for x in t)


def test_grafana_by_cookie():
    t = detect_tech({"set-cookie": "grafana_session=abc; Path=/"})
    assert any(x["name"] == "Grafana" for x in t)


def test_nginx_server_not_sensitive():
    t = detect_tech({"server": "nginx/1.25"})
    assert any(x["name"] == "nginx" and not x["sensitive"] for x in t)


def test_php_powered_by():
    t = detect_tech({"x-powered-by": "PHP/8.2"})
    assert any(x["name"] == "PHP" for x in t)


def test_jenkins_header():
    t = detect_tech({"x-jenkins": "2.400"})
    assert any(x["name"] == "Jenkins" and x["sensitive"] for x in t)


def test_plain_site_no_tech():
    assert detect_tech({"server": "cloudflare"}, title="Welcome", body="<html>hi</html>") == [] or \
        all(not x["sensitive"] for x in detect_tech({"server": "cloudflare"}, title="Welcome"))


def test_sensitive_tech_raises_score():
    sub = {"host": "glpi.ex.com", "in_primary_asn": True, "in_related_asn": False,
           "resolved_ips": ["1.2.3.4"]}
    live = {"https": {"status": 200}, "http": {}, "tls": {},
            "tech": [{"name": "GLPI", "sensitive": True}]}
    r = score_asset(sub, live)
    assert r["score"] == 35  # 200(15) + sensitive_tech(20)
    assert any("panel" in x for x in r["reasons"])
