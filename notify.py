"""
Uyarı/bildirim modülü — Slack incoming webhook ve genel (generic) JSON webhook.

Sürekli izlemeyi "nöbetçi"ye çevirir: tarama ya da iki tarama arası diff sonrası,
YÜKSEK/ORTA öncelikli yeni bulgular çıkınca bir Slack kanalına veya herhangi bir
webhook'a (SIEM, Teams, kendi servisi) otomatik bildirim gönderir.

Bildirim yalnızca bir hedef URL VERİLDİĞİNDE gönderilir (CLI bayrağı ya da
config `alerts`). Bildirim, hedefe değil KULLANICININ KENDİ sink'ine gider; bu
yüzden Tor/proxy'den geçirilmez (doğrudan, güvenilir).

Kullanım (kod içinden):
  from notify import notify_scan, notify_diff
  notify_scan(scored, query, slack="https://hooks.slack.com/...", min_severity="ORTA")
"""
from __future__ import annotations

from datetime import datetime, timezone

from recon_common import make_session, setup_logging
from recon_config import CONFIG

SEV_RANK = {"BİLGİ": 0, "DÜŞÜK": 1, "ORTA": 2, "YÜKSEK": 3}
_ALERTS = CONFIG.get("alerts", {})


def _resolve(slack: str | None, webhook: str | None, min_severity: str | None):
    """CLI argümanları yoksa config'ten doldurur."""
    slack = slack or _ALERTS.get("slack_webhook") or None
    webhook = webhook or _ALERTS.get("webhook") or None
    min_severity = (min_severity or _ALERTS.get("min_severity") or "ORTA").upper()
    return slack, webhook, min_severity


def _post(url: str, payload: dict, logger, timeout: int = 15) -> bool:
    """URL'ye JSON POST eder. Başarı/başarısızlığı döndürür (hata yutulur)."""
    try:
        s = make_session(retries=2, backoff=0.5)  # doğrudan (proxy yok)
        r = s.post(url, json=payload, timeout=timeout)
        r.raise_for_status()
        return True
    except Exception as exc:
        if logger:
            logger.warning("Bildirim gönderilemedi (%s): %s", url.split("/")[2] if "/" in url else url, str(exc)[:120])
        return False


def _dispatch(text: str, payload: dict, slack, webhook, logger) -> int:
    """Slack (text) ve/veya genel webhook (yapılandırılmış JSON) gönderir."""
    sent = 0
    if slack:
        if _post(slack, {"text": text}, logger):
            sent += 1
            if logger:
                logger.info("Slack bildirimi gönderildi.")
    if webhook:
        if _post(webhook, payload, logger):
            sent += 1
            if logger:
                logger.info("Webhook bildirimi gönderildi.")
    return sent


# --------------------------------------------------------------------------- #
# Tek tarama sonrası uyarı
# --------------------------------------------------------------------------- #
def notify_scan(scored: list[dict], query: str, slack: str | None = None,
                webhook: str | None = None, min_severity: str | None = None,
                logger=None, limit: int = 15) -> int:
    """Taramada min_severity ve üstü bulgu varsa bildirim gönderir. Gönderilen sayısını döndürür."""
    logger = logger or setup_logging(False)
    slack, webhook, min_sev = _resolve(slack, webhook, min_severity)
    if not slack and not webhook:
        return 0
    floor = SEV_RANK.get(min_sev, 2)

    def sev_of(x):
        return (x.get("risk") or {}).get("severity", "BİLGİ")

    hits = [x for x in scored if SEV_RANK.get(sev_of(x), 0) >= floor]
    if not hits:
        if logger:
            logger.info("Bildirim: %s ve üstü bulgu yok, gönderilmedi.", min_sev)
        return 0
    hits.sort(key=lambda x: -(x.get("risk") or {}).get("score", 0))

    hi = sum(1 for x in hits if sev_of(x) == "YÜKSEK")
    md = sum(1 for x in hits if sev_of(x) == "ORTA")
    lines = [f"🛡 *telco-asm-recon* — `{query}` taraması: {len(hits)} bulgu (≥{min_sev})",
             f"YÜKSEK: {hi} · ORTA: {md}"]
    findings = []
    for x in hits[:limit]:
        r = x.get("risk") or {}
        host = x.get("host") or (x.get("sub") or {}).get("host", "?")
        reasons = " · ".join((r.get("reasons") or [])[:3])
        lines.append(f"• [{r.get('severity','-')} {r.get('score',0)}] {host} — {reasons}")
        findings.append({"host": host, "severity": r.get("severity"),
                         "score": r.get("score"), "reasons": r.get("reasons", [])})
    if len(hits) > limit:
        lines.append(f"… ve {len(hits) - limit} bulgu daha")

    text = "\n".join(lines)
    payload = {"source": "telco-asm-recon", "event": "scan", "query": query,
               "generated": datetime.now(timezone.utc).isoformat(),
               "min_severity": min_sev, "counts": {"high": hi, "med": md, "total": len(hits)},
               "findings": findings}
    return _dispatch(text, payload, slack, webhook, logger)


# --------------------------------------------------------------------------- #
# Diff (iki tarama arası) sonrası uyarı
# --------------------------------------------------------------------------- #
def notify_diff(diff_result: dict, query: str, slack: str | None = None,
                webhook: str | None = None, logger=None, limit: int = 15) -> int:
    """Diff'te yeni varlık / önem artışı / yeni TLS hatası varsa bildirim gönderir."""
    logger = logger or setup_logging(False)
    slack, webhook, _ = _resolve(slack, webhook, None)
    if not slack and not webhook:
        return 0
    c = diff_result.get("counts", {})
    changed = c.get("added", 0) + c.get("escalated", 0) + c.get("newly_live", 0) + c.get("new_tls_err", 0)
    if not changed:
        if logger:
            logger.info("Bildirim: diff'te değişiklik yok, gönderilmedi.")
        return 0

    lines = [f"🔭 *telco-asm-recon* — `{query}` izleme: değişiklik var",
             f"+{c.get('added',0)} yeni · ↑{c.get('escalated',0)} önem-artışı · "
             f"*{c.get('newly_live',0)} yeni-canlı · ⚠{c.get('new_tls_err',0)} yeni-TLS-hatası"]
    for a in sorted(diff_result.get("added", []),
                    key=lambda x: -(x.get("risk") or {}).get("score", 0))[:limit]:
        r = a.get("risk") or {}
        lines.append(f"• [YENİ · {r.get('severity','-')} {r.get('score',0)}] {a.get('host','?')}")
    for e in diff_result.get("escalated", [])[:limit]:
        lines.append(f"• [↑] {e.get('host','?')} {e.get('from')}→{e.get('to')}")

    text = "\n".join(lines)
    payload = {"source": "telco-asm-recon", "event": "diff", "query": query,
               "generated": datetime.now(timezone.utc).isoformat(),
               "counts": c, "added": diff_result.get("added", []),
               "escalated": diff_result.get("escalated", []),
               "new_tls_err": diff_result.get("new_tls_err", [])}
    return _dispatch(text, payload, slack, webhook, logger)
