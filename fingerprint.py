"""
Teknoloji parmak izi — zaten çekilen HTTP yanıtından (Server/X-Powered-By/başka
header'lar, <title> ve ilk gövde parçası, çerez adları) çalışan yazılımları tanır.
Ek istek YOKTUR; check_http_live'in topladığı veriyi okur.

Özellikle yönetim/altyapı panelleri (GLPI, Grafana, phpMyAdmin, Jenkins, Zabbix,
Webmin, pfSense, Mikrotik...) "hassas teknoloji" olarak işaretlenir ve risk
skorunu yükseltir — bunlar dışarı açıldığında tipik yüksek-öncelikli hedeflerdir.
"""
from __future__ import annotations

import re

# (ad, nerede, regex, hassas_mı)
#   nerede: "server" | "powered" | "title" | "body" | "cookie" | "header:<ad>"
_S = [
    # --- Yönetim / altyapı panelleri (hassas) ---
    ("GLPI", "title", r"\bGLPI\b", True),
    ("GLPI", "cookie", r"glpi_", True),
    ("Grafana", "title", r"\bGrafana\b", True),
    ("Grafana", "cookie", r"grafana_session", True),
    ("Kibana", "title", r"\bKibana\b", True),
    ("phpMyAdmin", "title", r"phpMyAdmin", True),
    ("phpMyAdmin", "cookie", r"phpMyAdmin", True),
    ("Adminer", "title", r"\bAdminer\b", True),
    ("Jenkins", "header:x-jenkins", r".", True),
    ("Jenkins", "title", r"\[Jenkins\]|Dashboard \[Jenkins\]", True),
    ("Zabbix", "title", r"\bZabbix\b", True),
    ("Webmin", "title", r"\bWebmin\b", True),
    ("cPanel", "title", r"\bcPanel\b", True),
    ("Plesk", "title", r"\bPlesk\b", True),
    ("pfSense", "title", r"\bpfSense\b", True),
    ("OPNsense", "title", r"\bOPNsense\b", True),
    ("MikroTik RouterOS", "title", r"RouterOS|MikroTik", True),
    ("Fortinet", "title", r"FortiGate|Fortinet", True),
    ("Pulse Secure", "body", r"Pulse Secure|Pulse Connect", True),
    ("Citrix", "title", r"Citrix", True),
    ("GitLab", "title", r"\bGitLab\b", True),
    ("Jira", "title", r"\bJira\b", True),
    ("Confluence", "title", r"\bConfluence\b", True),
    ("SonarQube", "title", r"\bSonarQube\b", True),
    ("Portainer", "title", r"\bPortainer\b", True),
    ("Kubernetes Dashboard", "title", r"Kubernetes Dashboard", True),
    ("Proxmox", "title", r"Proxmox", True),
    ("VMware", "title", r"VMware (?:ESXi|vSphere)", True),
    ("Tomcat Manager", "title", r"Apache Tomcat/.*Manager|/manager/html", True),
    ("Spring Boot Actuator", "body", r'"_links":\s*{.*"health"', True),
    ("Odoo", "title", r"\bOdoo\b", True),
    ("Odoo", "server", r"Odoo", True),
    ("Odoo", "body", r"odoo\.define|odoo\.session_info|/web/static/|web\.assets|/web/login", True),
    # --- Çatı / sunucu / CMS (bilgi amaçlı) ---
    ("WordPress", "body", r"/wp-content/|/wp-includes/|WordPress", False),
    ("Drupal", "body", r"Drupal\.settings|/sites/default/files", False),
    ("Joomla", "body", r"/media/jui/|Joomla", False),
    ("nginx", "server", r"nginx", False),
    ("Apache", "server", r"Apache", False),
    ("IIS", "server", r"Microsoft-IIS", False),
    ("OpenResty", "server", r"openresty", False),
    ("LiteSpeed", "server", r"LiteSpeed", False),
    ("PHP", "powered", r"PHP", False),
    ("ASP.NET", "powered", r"ASP\.NET", False),
    ("Express", "powered", r"Express", False),
    ("Apache Tomcat", "server", r"Apache-Coyote|Tomcat", False),
    ("Java (JSESSIONID)", "cookie", r"JSESSIONID", False),
    ("PHP (PHPSESSID)", "cookie", r"PHPSESSID", False),
]

_COMPILED = [(name, where, re.compile(rx, re.I), sens) for name, where, rx, sens in _S]


def detect_tech(headers: dict, title: str = "", body: str = "", cookies: str = "") -> list[dict]:
    """
    Verilen yanıt parçalarından teknolojileri tanır. headers küçük harfli
    anahtarlı dict beklenir (ör. {"server": "...", "x-powered-by": "..."}).
    Döner: [{"name","sensitive"}] (benzersiz, hassaslar önce).
    """
    low = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    server = low.get("server", "")
    powered = low.get("x-powered-by", "")
    title = title or ""
    body = body or ""
    cookies = cookies or low.get("set-cookie", "")

    found: dict[str, bool] = {}
    for name, where, rx, sens in _COMPILED:
        if where == "server":
            hay = server
        elif where == "powered":
            hay = powered
        elif where == "title":
            hay = title
        elif where == "body":
            hay = body
        elif where == "cookie":
            hay = cookies
        elif where.startswith("header:"):
            hay = low.get(where.split(":", 1)[1], "")
        else:
            hay = ""
        if hay and rx.search(hay):
            found[name] = found.get(name, False) or sens

    return [{"name": n, "sensitive": s}
            for n, s in sorted(found.items(), key=lambda kv: (not kv[1], kv[0]))]
