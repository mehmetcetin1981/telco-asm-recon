"""
Zamanlı izleme — sürekli ASM.

Bir hedef (ülke [+ operatör filtresi]) için taramayı periyodik çalıştırır,
sonucu SQLite envantere (inventory.py) işler, bir önceki duruma göre DEĞİŞİKLİK
(yeni varlık / önem artışı / yeni canlı / yeni TLS hatası) çıkarsa bildirim
(notify.py: Slack/webhook) gönderir.

Bu, projeyi "tek seferlik tarama"dan "izleme platformu"na çıkaran parçadır.

Kullanım:
  # Tek tur (Windows Görev Zamanlayıcı / cron için ideal):
  python monitor.py --country TR --once --alert-slack https://hooks.slack.com/...

  # Kendi döngüsünde (her 24 saatte bir):
  python monitor.py --country TR --interval 86400 --alert-slack ...

  # Operatör filtresi (ad içinde geçen kelime), Tor üzerinden, API dokümanı dahil:
  python monitor.py --country TR --operator turkcell --tor --api-docs --once

Güvenlik: yalnız keşif. --tor/--proxy anonimlik; doğrulama fail-closed
(resolve_network). Yalnız yetkili hedeflerde kullanın.
"""
from __future__ import annotations

import argparse
import time

import inventory
from auto_probe import ReconEngine
from notify import notify_diff, notify_scan
from recon import _write_csv, _write_dashboard, _write_json, build_slim_assets, scan_assets
from recon_common import add_network_args, resolve_network, setup_logging
from recon_config import CONFIG


def _select_operators(country: str, needle: str | None, logger, proxy=None, ua=None):
    """Ülkedeki operatörleri bulur; needle verilirse ada göre süzer."""
    ops = ReconEngine(proxy=proxy, user_agent=ua).find_operators_peeringdb(country)
    if needle:
        n = needle.lower()
        ops = [o for o in ops if n in (o.get("name") or "").lower()]
    logger.info("%s: %d operatör seçildi%s", country, len(ops),
                f" (filtre: {needle})" if needle else "")
    return ops


def run_cycle(args, logger) -> bool:
    """Tek izleme turu. Değişiklik bulunduysa True döner."""
    proxy, ua, ok = resolve_network(args, logger)
    if not ok:
        logger.error("Anonimlik doğrulanamadı — tur atlandı (gerçek IP sızmasın diye).")
        return False

    operators = None
    if args.operator or args.select_operators:
        operators = _select_operators(args.country, args.operator, logger, proxy, ua)
        if not operators:
            logger.warning("Eşleşen operatör yok — tur atlandı.")
            return False

    label = args.label or args.country
    logger.info("İzleme turu başlıyor: %s", label)
    report, scored = scan_assets(
        label, max_ops=args.max_ops, max_subs=args.max_subs,
        dns_workers=40, probe_workers=30, do_probe=not args.no_probe,
        verbose=args.verbose, operators=operators,
        proxy=proxy, user_agent=ua, api_docs=args.api_docs,
        shodan=not args.no_shodan, wellknown=args.wellknown,
        camara_archive=args.camara_archive)
    assets = build_slim_assets(report, scored)

    conn = inventory.connect(args.db)
    try:
        result = inventory.record_scan(conn, label, assets,
                                       params={"max_subs": args.max_subs,
                                               "api_docs": args.api_docs,
                                               "wellknown": args.wellknown,
                                               "tor": bool(proxy)},
                                       grace_misses=args.grace_misses)
        d = result["diff"]
        st = inventory.stats(conn, label)
        if args.retention_days:
            pruned = inventory.prune_events(conn, args.retention_days)
            if pruned:
                logger.info("Retention: %d eski değişiklik olayı budandı (> %d gün).",
                            pruned, args.retention_days)
    finally:
        conn.close()

    c = d["counts"]
    changed = c["added"] + c["escalated"] + c["newly_live"] + c["new_tls_err"]
    logger.info("Envanter #%d: +%d yeni · ↑%d önem-artışı · %d yeni-canlı · ⚠%d yeni-TLS "
                "(toplam %d host, %d canlı, %d YÜKSEK)",
                result["scan_id"], c["added"], c["escalated"], c["newly_live"],
                c["new_tls_err"], st["present"], st["live"], st["high"])

    if args.write:
        base = f"recon_{label.lower().replace(' ', '_')}"
        _write_json(label, report, scored, base + ".json")
        _write_csv(scored, base + ".csv")
        _write_dashboard(label, report, scored, base + ".html")
        logger.info("Çıktılar yazıldı: %s.{json,csv,html}", base)

    # Bildirim: ilk turda tam tarama özeti, sonraki turlarda yalnız değişiklik.
    if result["scan_id"] == 1 or c["old"] == 0:
        notify_scan(scored, label, slack=args.alert_slack, webhook=args.alert_webhook,
                    min_severity=args.alert_min, logger=logger)
    elif changed:
        notify_diff(d, label, slack=args.alert_slack, webhook=args.alert_webhook, logger=logger)
    else:
        logger.info("Değişiklik yok — bildirim gönderilmedi.")
    return bool(changed)


def main():
    mon = CONFIG.get("monitor", {})
    p = argparse.ArgumentParser(
        description="telco-asm-recon zamanlı izleme (SQLite envanter + değişiklik bildirimi)")
    p.add_argument("--country", required=True, help="Ülke adı veya ISO-2 kodu (TR, FR, DE…)")
    p.add_argument("--operator", default=None,
                   help="Operatör adı filtresi (ad içinde geçen kelime); boşsa ülkedeki ilk --max-ops")
    p.add_argument("--select-operators", action="store_true",
                   help="Operatörleri PeeringDB'den seç (filtre olmadan da)")
    p.add_argument("--label", default=None, help="Envanter etiketi (varsayılan: ülke)")
    p.add_argument("--db", default=mon.get("db", inventory.DEFAULT_DB), help="SQLite envanter dosyası")
    p.add_argument("--interval", type=int, default=mon.get("interval_seconds", 0),
                   help="Saniye cinsinden tur aralığı (0 veya --once: tek tur)")
    p.add_argument("--once", action="store_true", help="Tek tur çalış ve çık (zamanlayıcı için)")
    p.add_argument("--max-ops", type=int, default=10)
    p.add_argument("--max-subs", type=int, default=300)
    p.add_argument("--no-probe", action="store_true", help="HTTP canlılık/TLS adımını atla")
    p.add_argument("--no-shodan", action="store_true", help="Shodan InternetDB zenginleştirmesini kapat")
    p.add_argument("--api-docs", action="store_true", help="(AKTİF) API dokümanı ifşa kontrolü")
    p.add_argument("--wellknown", action="store_true", help="(AKTİF) well-known dosya keşfi")
    p.add_argument("--camara-archive", action="store_true",
                   help="CAMARA için Wayback arşiv korelasyonu (pasif); canlı gözlemle birleştirir")
    p.add_argument("--grace-misses", type=int, default=mon.get("churn_grace_misses", 2),
                   help="Churn önleme: host kaç ardışık tur görülmezse 'kayboldu' sayılsın (varsayılan 2)")
    p.add_argument("--retention-days", type=int, default=mon.get("retention_days", 0),
                   help="Değişiklik günlüğünü bu günden eski kayıtlardan buda (0 = sınırsız)")
    p.add_argument("--write", action="store_true", help="Her turda JSON/CSV/HTML çıktı da yaz")
    p.add_argument("--alert-slack", default=None, help="Slack incoming webhook URL")
    p.add_argument("--alert-webhook", default=None, help="Genel JSON webhook URL")
    p.add_argument("--alert-min", default=None, help="İlk tur bildirim eşiği (YÜKSEK/ORTA/DÜŞÜK)")
    p.add_argument("-v", "--verbose", action="store_true")
    add_network_args(p)
    args = p.parse_args()

    logger = setup_logging(args.verbose)
    interval = 0 if args.once else args.interval

    if interval <= 0:
        run_cycle(args, logger)
        return

    logger.info("Sürekli izleme: her %d sn'de bir (%s). Durdurmak için Ctrl+C.",
                interval, args.label or args.country)
    try:
        while True:
            start = time.time()
            try:
                run_cycle(args, logger)
            except Exception as exc:  # bir tur hata verse de izleme sürsün
                logger.error("Tur hatası: %s", exc)
            elapsed = time.time() - start
            sleep_for = max(5, interval - int(elapsed))
            logger.info("Sonraki tur %d sn sonra.", sleep_for)
            time.sleep(sleep_for)
    except KeyboardInterrupt:
        logger.info("İzleme durduruldu.")


if __name__ == "__main__":
    main()
