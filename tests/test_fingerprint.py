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


def test_odoo_detected_sensitive():
    assert any(x["name"] == "Odoo" and x["sensitive"]
               for x in detect_tech({}, title="Odoo"))
    assert any(x["name"] == "Odoo"
               for x in detect_tech({}, body='<script>odoo.define("web")</script>'))


def test_odoo_login_only_scores_via_tech_not_doc():
    # Sadece Odoo login tespiti: api_doc +25 DEĞİL, sensitive_tech +20 almalı
    sub = {"host": "erp.ex.com", "in_primary_asn": True, "in_related_asn": False,
           "resolved_ips": ["1.2.3.4"]}
    live = {"https": {"status": 200}, "http": {}, "tls": {},
            "api_docs": [{"kind": "odoo", "path": "/web/login"}],
            "tech": [{"name": "Odoo", "sensitive": True}]}
    r = score_asset(sub, live)
    assert r["score"] == 35  # 200(15) + sensitive_tech(20); doc +25 YOK
    assert not any("doküman" in x for x in r["reasons"])


def test_odoo_db_manager_is_serious_doc():
    sub = {"host": "erp.ex.com", "in_primary_asn": True, "in_related_asn": False,
           "resolved_ips": ["1.2.3.4"]}
    live = {"https": {"status": 200}, "http": {}, "tls": {},
            "api_docs": [{"kind": "odoo-db-manager", "path": "/web/database/manager"}]}
    r = score_asset(sub, live)
    assert any("yönetim ucu" in x or "doküman" in x for x in r["reasons"])  # ciddi doc


def test_sensitive_tech_raises_score():
    sub = {"host": "glpi.ex.com", "in_primary_asn": True, "in_related_asn": False,
           "resolved_ips": ["1.2.3.4"]}
    live = {"https": {"status": 200}, "http": {}, "tls": {},
            "tech": [{"name": "GLPI", "sensitive": True}]}
    r = score_asset(sub, live)
    assert r["score"] == 35  # 200(15) + sensitive_tech(20)
    assert any("panel" in x for x in r["reasons"])
