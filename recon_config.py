"""
Merkezi yapılandırma. Varsayılanlar burada tanımlıdır; çalışma dizinindeki
(veya RECON_CONFIG ortam değişkeniyle verilen) `config.yaml` varsa üstüne biner.

Böylece anahtar kelimeler, ülke eşlemesi, grup-ASN ilişkileri ve skor ağırlıkları
kod değiştirmeden ayarlanabilir.
"""
from __future__ import annotations

import os
import pathlib

try:
    import yaml
except ImportError:  # yaml yoksa yalnız varsayılanlarla çalış
    yaml = None

DEFAULTS: dict = {
    # API/servis işaret eden subdomain anahtar kelimeleri (öncelik + aday tespiti)
    "api_keywords": [
        "api", "apigw", "m-gw", "gw", "gateway",
        "dev", "developer", "sandbox", "test", "stage", "staging", "preprod",
        "open", "partner", "b2b", "m2m",
        "portal", "sso", "oauth", "auth", "idm", "iam", "login",
        "sdk", "connect", "prov", "provisioning",
        "ws", "wss", "rest", "graphql", "grpc", "rpc",
        "service", "services", "svc", "webhook", "callback",
        "mobile", "pay", "payment", "billing", "iot", "sip", "ims",
    ],
    # Ülke adı -> ISO-2 kodu (2-harf kod doğrudan da verilebilir)
    "country_map": {
        "türkiye": "TR", "turkiye": "TR", "turkey": "TR",
        "fransa": "FR", "france": "FR",
        "kuveyt": "KW", "kuwait": "KW",
        "bae": "AE", "dubai": "AE", "uae": "AE",
        "almanya": "DE", "germany": "DE",
        "ingiltere": "GB", "uk": "GB",
    },
    # Grup/iştirak ASN eşleştirmeleri: {ana_asn: [ilişkili_asn, ...]}  (varsayılan boş)
    "related_asns": {},
    # --- Uyarı / bildirim (sürekli izleme) ---------------------------------
    # Tarama veya iki tarama arası diff sonrası YÜKSEK/ORTA bulgu çıkınca otomatik
    # bildirim. Hedef URL boşsa gönderilmez. CLI: --alert-slack / --alert-webhook.
    "alerts": {
        "slack_webhook": "",   # https://hooks.slack.com/services/...
        "webhook": "",         # genel JSON POST (SIEM/Teams/kendi servisi)
        "min_severity": "ORTA",  # bu önem ve üstü bildirilir (YÜKSEK/ORTA/DÜŞÜK/BİLGİ)
    },
    # --- Ağ / anonimlik ----------------------------------------------------
    # Tüm istekleri (OSINT kaynakları + HTTP probe + TLS + DNS) bir proxy'den
    # geçirip kaynak IP'yi gizler. CLI'de --tor / --proxy ile de verilebilir.
    "network": {
        "proxy": "",            # örn. "socks5h://127.0.0.1:9050" (Tor). Boş = doğrudan.
        "tor": False,           # True ve proxy boşsa -> socks5h://127.0.0.1:9050
        "user_agent": "",       # boş: anonim modda jenerik tarayıcı UA, aksi halde proje UA
        # DNS sızıntısını önlemek için yerel getaddrinfo yerine DoH (HTTPS) — proxy'den geçer
        "doh_url": "https://1.1.1.1/dns-query",
        # proxy/tor etkinse tarama öncesi gerçekten Tor'dan çıkıldığını doğrula
        "verify_anonymity": True,
        # PeeringDB bazı Tor çıkışlarını engeller (WAF 403). True: anonim modda engellenirse
        # YALNIZ operatör listesi doğrudan alınır (PeeringDB gerçek IP'yi görür).
        "peeringdb_direct_fallback": False,
    },
    # --- API keşfi (pasif) -------------------------------------------------
    # api_discovery.py: arşiv (Wayback CDX) URL'lerinden API endpoint'i işaret
    # eden yol desenleri. Büyük/küçük harf duyarsız regex (path üzerinde).
    "api_discovery": {
        "path_patterns": [
            r"/api(?:/|$)", r"/apis(?:/|$)", r"/rest(?:/|$)", r"/soap(?:/|$)",
            r"/graphql", r"/v[0-9]+(?:/|$)", r"/oauth", r"/token(?:/|$)",
            r"/\.well-known/", r"swagger", r"openapi", r"api-docs",
            r"\.wsdl", r"[?&]wsdl", r"/gateway(?:/|$)", r"/gw(?:/|$)",
            r"/mobile/", r"/partner", r"/b2b", r"/m2m", r"/sdk",
        ],
        # Endpoint "kesin API dokümanı" sayılan yollar (daha yüksek önem)
        "doc_markers": ["swagger", "openapi", "api-docs", "wsdl"],
        # Wayback CDX'ten çekilecek azami kayıt (host başına)
        "cdx_limit": 20000,
    },
    # --- Web panel / API mikroservisi (webpanel.py) ------------------------
    # Not: API token GÜVENLİK gereği buraya/gite YAZILMAZ — yalnız --token ya da
    # TELCO_ASM_TOKEN ortam değişkeni ile verilir. localhost dışı bind + token yoksa
    # sunucu başlamaz (fail-closed).
    "server": {
        "host": "127.0.0.1",
        "port": 8765,
        "rate_limit_per_min": 120,
    },
    # --- Zamanlı izleme (monitor.py) ---------------------------------------
    # Sürekli ASM: periyodik tarama + SQLite envanter + değişiklik bildirimi.
    # CLI --db/--interval bunları ezer. interval_seconds=0 -> tek tur (zamanlayıcı).
    "monitor": {
        "db": "asm_inventory.db",
        "interval_seconds": 86400,  # 24 saat
        # Churn önleme: bir host ardışık kaç tur görülmezse "kayboldu" sayılsın.
        # Pasif kaynak kesintileri (crt.sh timeout, anubis 403) sahte alarm üretmesin.
        "churn_grace_misses": 2,
        # Değişiklik günlüğü (events) için saklama süresi (gün). 0 = sınırsız.
        "retention_days": 0,
    },
    # --- Well-known dosya keşfi (opt-in, --wellknown) ----------------------
    # Botlar için var olan standart dosyalar; yeni host/yol ve sorumlu ifşa
    # iletişimi ortaya çıkarır. Hedefe istek atar (crawler-amaçlı dosyalar).
    "wellknown": {
        "paths": [
            "/.well-known/security.txt", "/security.txt",
            "/robots.txt", "/sitemap.xml", "/llms.txt",
        ],
    },
    # --- Telekoma özel: GSMA Open Gateway / CAMARA API tespiti -------------
    # Operatörlerin yayımladığı standart ağ API'leri (SIM Swap, Number
    # Verification, Device Location, QoD...). Yol/segment eşleşmesiyle tanınır.
    "camara": {
        # CAMARA API aile slug'ı -> okunur ad
        "apis": {
            "sim-swap": "SIM Swap",
            "number-verification": "Number Verification",
            "location-verification": "Location Verification",
            "location-retrieval": "Location Retrieval",
            "device-location": "Device Location",
            "geofencing": "Geofencing",
            "device-status": "Device Status",
            "device-reachability-status": "Device Reachability",
            "connected-network-type": "Connected Network Type",
            "roaming-status": "Roaming Status",
            "qod": "Quality on Demand",
            "qos-profiles": "QoS Profiles",
            "one-time-password-sms": "OTP SMS",
            "otp-validation": "OTP Validation",
            "carrier-billing": "Carrier Billing",
            "kyc-match": "KYC Match",
            "kyc-age-verification": "KYC Age Verification",
            "kyc-tenure": "KYC Tenure",
            "call-forwarding-signal": "Call Forwarding Signal",
            "home-devices-qod": "Home Devices QoD",
            "device-swap": "Device Swap",
            "population-density-data": "Population Density Data",
            # GSMA Open Gateway / CAMARA listesinden (apis.io) — CAMARA'ya özgü,
            # düşük yanlış-pozitif riskli slug'lar:
            "scam-signal": "Scam Signal",
            "kyc-fill-in": "KYC Fill-in",
            "device-identifier": "Device Identifier",
            "connectivity-insights": "Connectivity Insights",
            "traffic-influence": "Traffic Influence",
        },
        # Geliştirici/Open Gateway portalını işaret eden subdomain kelimeleri
        "portal_keywords": ["developer", "devportal", "apiportal", "api-portal",
                            "camara", "opengateway", "open-gateway", "devhub", "apigee"],
    },
    # --- API dokümanı ifşa kontrolü (AKTİF, varsayılan KAPALI) --------------
    # check_http_live --api-docs ile açılır. Her canlı host'ta SADECE bu bilinen
    # yollara tek GET atılır; yol kaba kuvveti / auth denemesi / fuzzing YOKTUR.
    # Yalnız YETKİLİ kapsamda kullanın (hedefe doğrudan istek gider).
    "api_docs": {
        "paths": [
            ["/swagger.json", "openapi"],
            ["/openapi.json", "openapi"],
            ["/openapi.yaml", "openapi"],
            ["/v2/api-docs", "openapi"],
            ["/v3/api-docs", "openapi"],
            ["/api-docs", "openapi"],
            ["/swagger/v1/swagger.json", "openapi"],
            ["/swagger-ui/index.html", "swagger-ui"],
            ["/swagger-ui.html", "swagger-ui"],
            ["/.well-known/openid-configuration", "openid-config"],
            ["/graphql", "graphql"],
            # Odoo ERP (açık DB yöneticisi = ciddi; login = Odoo tespiti)
            ["/web/database/manager", "odoo-db-manager"],
            ["/web/login", "odoo"],
        ],
    },
    # Risk skorlama
    "score": {
        "nonprod": ["dev", "test", "sandbox", "stage", "staging", "preprod", "uat", "qa", "demo"],
        "auth": ["sso", "oauth", "auth", "idm", "iam", "login", "portal", "admin"],
        "sensitive": ["pay", "payment", "billing", "prov", "provisioning", "b2b", "m2m", "partner"],
        # Shodan InternetDB'de açık görünürse riskli sayılan portlar (yönetim/DB/uzak masaüstü)
        "risky_ports": [21, 23, 135, 139, 445, 1433, 3306, 3389, 5432, 5900, 5901,
                        6379, 9200, 11211, 27017],
        "weights": {
            "nonprod_exposed": 35,
            "auth_portal": 20,
            "sensitive_fn": 20,
            "status_200": 15,
            "cleartext_http": 15,
            "tls_verify_error": 15,
            "shadow_it": 5,
            "api_doc_exposed": 25,   # açıkta OpenAPI/Swagger/OpenID dokümanı (tüm uç haritası)
            "shodan_risky_port": 15,  # Shodan'da açık riskli port (RDP/SMB/DB/VNC...)
            "shodan_known_cve": 25,   # Shodan'da IP'ye bağlı bilinen CVE
            "sensitive_tech": 20,     # açıkta yönetim/altyapı paneli (GLPI/Grafana/phpMyAdmin...)
            "weak_cors": 15,          # ACAO wildcard (*) — yetkisiz origin erişimi riski
        },
        # Telekoma özgü kalibrasyon: operatörde API gateway / auth portalı
        # BEKLENEN bir şeydir; tek başına yüksek risk sayılmamalı. Canlı API'nin
        # 401/403 vermesi ise DOĞRU DURUŞtur (auth çalışıyor) → skoru düşürür.
        # Yalnız live.api (classify_api: verdict/gateway) varken uygulanır.
        "telco": {
            "gateway_auth_discount": 10,      # bilinen gateway + auth portalı: beklenen
            "api_auth_present_discount": 10,  # API + 401/403: auth mevcut (iyi duruş)
            # CAMARA/Open Gateway kaynağına göre (çağrılmadığı için ölçülü ağırlık):
            "camara_corroborated": 10,        # canlı + arşiv eşleşmesi (en yüksek güven)
            "camara_live": 5,                 # yalnız canlı gözlem
            # archive_only ve portal = yalnız bilgilendirme (skor eklemez)
        },
        # (eşik, etiket, css) — büyükten küçüğe
        "bands": [[70, "YÜKSEK", "high"], [40, "ORTA", "med"], [15, "DÜŞÜK", "low"], [0, "BİLGİ", "info"]],
    },
}


def _merge(base: dict, override: dict) -> dict:
    out = dict(base)
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


def load_config(path: str | None = None) -> dict:
    path = path or os.environ.get("RECON_CONFIG", "config.yaml")
    p = pathlib.Path(path)
    if yaml and p.exists():
        try:
            user = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
            return _merge(DEFAULTS, user)
        except Exception:
            pass
    return dict(DEFAULTS)


CONFIG = load_config()
