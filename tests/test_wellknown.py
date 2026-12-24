"""wellknown parse fonksiyonları — ağ yok, saf mantık."""
from wellknown import (parse_robots, parse_sitemap, parse_security_txt,
                       parse_llms, hosts_from_urls)


def test_parse_robots():
    txt = ("User-agent: *\nDisallow: /admin/\nDisallow: /\nAllow: /public\n"
           "Sitemap: https://ex.com/sitemap.xml\n# yorum\n")
    r = parse_robots(txt)
    assert "/admin/" in r["disallow"]
    assert "/" not in r["disallow"]          # kök atlanır
    assert "/public" in r["disallow"]        # Allow da ilginç
    assert r["sitemaps"] == ["https://ex.com/sitemap.xml"]


def test_parse_sitemap():
    xml = "<urlset><url><loc>https://a.ex.com/x</loc></url><url><loc>https://ex.com/y</loc></url></urlset>"
    locs = parse_sitemap(xml)
    assert locs == ["https://a.ex.com/x", "https://ex.com/y"]


def test_parse_security_txt():
    txt = "Contact: mailto:security@ex.com\nContact: https://ex.com/report\nPolicy: https://ex.com/vdp\nExpires: 2027-01-01T00:00:00Z\n"
    s = parse_security_txt(txt)
    assert "mailto:security@ex.com" in s["contact"]
    assert s["policy"] == ["https://ex.com/vdp"]
    assert "expires" in s


def test_parse_llms():
    txt = "# Site\n- [Docs](https://docs.ex.com/api)\n- plain https://api.ex.com/v1 link\n"
    links = parse_llms(txt)
    assert "https://docs.ex.com/api" in links
    assert any(u.startswith("https://api.ex.com/v1") for u in links)


def test_hosts_from_urls_root_filter():
    urls = ["https://a.ex.com/x", "https://b.ex.com/y", "https://other.com/z"]
    hosts = hosts_from_urls(urls, root_domain="ex.com")
    assert "a.ex.com" in hosts and "b.ex.com" in hosts
    assert "other.com" not in hosts          # root dışı elendi
