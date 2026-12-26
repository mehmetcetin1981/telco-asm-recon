"""Bulgu tespiti, kurum ayrımı ve bildirim taslağı — ağ yok, e-posta gönderimi yok."""
import shlex

import pytest

import findings as F
import inventory
import webpanel

NOW = 1767225600  # 2026-01-01


def _a(host="www.example.com", cls="ANA-ASN", op="Op", **live):
    shodan = live.pop("shodan", None)
    return {"host": host, "operator": op, "classification": cls, "resolved_ips": ["192.0.2.7"],
            "shodan": shodan, "live": live, "risk": {"severity": "DÜŞÜK", "score": 5}}


def _kinds(a):
    return {f["kind"]: f for f in F.detect(a, NOW)}


def _http(url="http://www.example.com/", **k):
    return {"status": 200, "final_url": url, "title": "", "server": "", **k}


def test_real_world_speedtest_case():
    k = _kinds(_a(http=_http(title="Index of /", server="Apache/2.4.29 (Ubuntu)")))
    assert set(k) == {"dir_listing", "cleartext_http", "outdated"}
    assert k["dir_listing"]["confidence"] == F.SURE and k["outdated"]["confidence"] == F.MAYBE
    assert "18.04" in k["outdated"]["evidence"]


def test_clean_site_has_no_findings():
    ok = _http("https://www.example.com/", content_type="text/html",
               security_headers=list(F.SECURITY_HEADERS), server="nginx")
    assert F.detect(_a(https=ok, http=ok, tls={"not_after": "Dec 31 12:00:00 2026 GMT"}), NOW) == []
    assert F.detect(_a(https={"status": "TIMEOUT"}, http={"status": "TIMEOUT"}), NOW) == []
    # eski kayıtta alan yok -> "başlık eksik" denmez
    assert F.detect(_a(https=_http("https://www.example.com/", content_type="text/html")), NOW) == []


def test_login_tls_docs_panel():
    k = _kinds(_a(http=_http(password_field=True), tls={"verify_error": "certificate has expired"},
                  api_docs=[{"kind": "openapi", "url": "https://www.example.com/swagger.json"},
                            {"kind": "openid-config", "url": "x"}], tech=[{"name": "Grafana", "sensitive": True}]))
    assert set(k) == {"cleartext_login", "tls_expired", "api_docs", "admin_panel"}
    assert "location = /swagger.json { allow" in k["api_docs"]["example"]
    assert set(_kinds(_a(tls={"not_after": "Jan  5 12:00:00 2026 GMT"}))) == {"tls_expiring"}


def test_shodan_not_attributed_on_shared_ip():
    sh = {"vulns": ["CVE-2020-1"], "ports": [443, 3389]}
    assert set(_kinds(_a(shodan=sh))) == {"known_cve", "risky_port"}
    assert _kinds(_a(cls="DIŞ/CDN", shodan=sh)) == {}


@pytest.mark.parametrize("b,hit", [
    ("PHP/7.4.3", True), ("PHP/8.3.1", False), ("Microsoft-IIS/8.5", True), ("Microsoft-IIS/10.0", False),
    ("Apache/2.2.15", True), ("Apache/2.4.62 (Ubuntu)", False), ("Apache", False), ("nginx/1.18.0", False),
    ("Apache/2.4.6 OpenSSL/1.0.2k", True), ("Apache/2.4.63 (Rocky Linux) OpenSSL/3.5.10", False)])
def test_outdated(b, hit):
    assert bool(F.outdated_software(b)) is hit


def test_registrable_domain():
    for h, d in {"a.b.example.com": "example.com", "x.foo.com.tr": "foo.com.tr", "foo.com.tr": "foo.com.tr",
                 "a.example.gr": "example.gr", "x.bar.co.uk": "bar.co.uk"}.items():
        assert F.registrable_domain(h) == d


def test_commands_are_shell_safe():
    evil = "http://www.example.com/;rm -rf ~"
    f = F.howto("dir_listing", "www.example.com", evil)
    assert "rm -rf" not in f["check"]
    f = F.howto("dir_listing", "www.example.com", "http://www.example.com/$(id)'x")
    assert shlex.split(f["check"].split(" | ")[0])[-1] == "http://www.example.com/$(id)'x"
    assert F.howto("tls_expired", "a;id", "")["check"] == ""
    for kind in F.KINDS:  # her türün kontrol + düzeltmesi üretilebilir
        F.howto(kind, "h.example.com", "https://h.example.com/", "192.0.2.1", [3389])


def test_every_kind_is_fully_described():
    assert set(F.KINDS) == set(F.RISK) == set(F.HOWTO)


def test_contacts_are_validated():
    a = _a(wellknown={"security": {"contact": ["mailto:sec@example.com", "https://example.com/report",
           "mailto:x@example.com?bcc=evil@x.com", "javascript:alert(1)", "http://example.com/x"]}})
    assert [(c["type"], c["value"]) for c in F.security_contacts(a)] == [
        ("email", "sec@example.com"), ("url", "https://example.com/report")]


def _db():
    c = inventory.connect(":memory:")
    idx = _http(title="Index of /")
    inventory.record_scan(c, "TR", [
        _a("a.foo.com.tr", op="Foo", http=idx), _a("b.foo.com.tr", op="Foo", http=idx),
        _a("www.foo.com.tr", op="Foo", wellknown={"security": {"contact": ["mailto:sec@foo.com.tr"]}}),
        _a("a.bar.com.tr", op="Bar", http=idx)])
    return c


def test_groups_never_mix_organisations():
    c = _db()
    all_ = {(f["label"], f["host"], f["kind"]) for f in inventory.list_findings(c)}
    g = {x["domain"]: x for x in inventory.notice_groups(c, all_)}
    assert set(g) == {"foo.com.tr", "bar.com.tr"}
    assert [x["value"] for x in g["foo.com.tr"]["contacts"]] == ["sec@foo.com.tr"]
    assert g["bar.com.tr"]["contacts"] == []
    for lang in ("tr", "en"):
        d = F.build_draft("foo.com.tr", g["foo.com.tr"]["items"], lang)
        assert "bar.com.tr" not in d["subject"] + d["body"]
    one = inventory.notice_groups(c, {("TR", "a.foo.com.tr", "dir_listing"), ("TR", "yok", "dir_listing")})
    assert len(one) == 1 and len(one[0]["items"]) == 1


def test_draft_text_explains_where_how_and_fix():
    item = {**F.detect(_a(http=_http(title="Index of /\r\nBcc: x@y.z")), NOW)[0], "host": "www.example.com",
            "seen": "2026-12-26T18:00:00+00:00"}
    tr, en = F.build_draft("example.com", [item], "tr"), F.build_draft("example.com", [item], "en")
    for part in ("Nerede: http://www.example.com/", "Nasıl kötüye kullanılabilir: ", "Nasıl görürsünüz:", "curl -s ", "Nasıl kapatılır:", "Options -Indexes"):
        assert part in tr["body"]
    for part in ("Where:", "How it could be abused: ", "How to verify:", "How to fix:", "confirmed", "[Your name"):
        assert part in en["body"]
    assert "\r" not in tr["body"] and "\nBcc:" not in tr["body"]


def test_panel_has_no_mail_sending_code():
    src = open(webpanel.__file__, encoding="utf-8").read() + open(F.__file__, encoding="utf-8").read()
    assert "smtplib" not in src and "sendmail" not in src
