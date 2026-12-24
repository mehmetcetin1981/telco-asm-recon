"""
Diff / sürekli izleme modu — iki tarama çıktısını karşılaştırır.

Sürekli ASM (continuous attack surface monitoring) için: aynı hedefi düzenli
aralıklarla tara (örn. haftalık, cron/scheduler ile), ardından eski ve yeni
`recon_<sorgu>.json` çıktılarını bu araçla karşılaştır. Böylece İKİ tarama
arasında:
  * YENİ açılan varlıklar (yeni subdomain / yeni canlı uç)   -> en kritik
  * KAYBOLAN varlıklar (kapanmış / kaldırılmış)
  * ÖNEM ARTIŞI (severity yükselen, yeni TLS hatası, yeni 200 OK)
tespit edilir ve raporlanır.

Kullanım:
  python recon_diff.py ESKI.json YENI.json
  python recon_diff.py ESKI.json YENI.json --html diff.html
"""
from __future__ import annotations

import argparse
import html
import json
from datetime import datetime, timezone

SEV_RANK = {"BİLGİ": 0, "DÜŞÜK": 1, "ORTA": 2, "YÜKSEK": 3}


def _load_assets(path: str) -> dict[str, dict]:
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    assets = data.get("assets", data if isinstance(data, list) else [])
    return {a["host"]: a for a in assets if a.get("host")}


def _is_live(a: dict) -> bool:
    live = a.get("live") or {}
    return isinstance((live.get("https") or {}).get("status"), int) or \
           isinstance((live.get("http") or {}).get("status"), int)


def _sev(a: dict) -> str:
    return (a.get("risk") or {}).get("severity", "BİLGİ")


def diff(old: dict[str, dict], new: dict[str, dict]) -> dict:
    old_hosts, new_hosts = set(old), set(new)
    added = [new[h] for h in sorted(new_hosts - old_hosts)]
    removed = [old[h] for h in sorted(old_hosts - new_hosts)]

    escalated, newly_live, new_tls_err = [], [], []
    for h in sorted(new_hosts & old_hosts):
        o, n = old[h], new[h]
        if SEV_RANK.get(_sev(n), 0) > SEV_RANK.get(_sev(o), 0):
            escalated.append({"host": h, "from": _sev(o), "to": _sev(n),
                              "score_from": (o.get("risk") or {}).get("score", 0),
                              "score_to": (n.get("risk") or {}).get("score", 0)})
        if _is_live(n) and not _is_live(o):
            newly_live.append(n)
        o_err = ((o.get("live") or {}).get("tls") or {}).get("verify_error")
        n_err = ((n.get("live") or {}).get("tls") or {}).get("verify_error")
        if n_err and not o_err:
            new_tls_err.append({"host": h, "error": n_err})

    return {"added": added, "removed": removed, "escalated": escalated,
            "newly_live": newly_live, "new_tls_err": new_tls_err,
            "counts": {"old": len(old), "new": len(new), "added": len(added),
                       "removed": len(removed), "escalated": len(escalated),
                       "newly_live": len(newly_live), "new_tls_err": len(new_tls_err)}}


def print_report(d: dict):
    c = d["counts"]
    print(f"\n{'='*64}")
    print(f"DIFF OZET  eski={c['old']} yeni={c['new']}  "
          f"| +{c['added']} yeni  -{c['removed']} kayip  "
          f"^{c['escalated']} onem-artisi  *{c['newly_live']} yeni-canli  "
          f"!{c['new_tls_err']} yeni-TLS-hatasi")
    print('='*64)

    if d["added"]:
        print("\n[+] YENI VARLIKLAR (once bu incelensin):")
        for a in sorted(d["added"], key=lambda x: -(x.get("risk") or {}).get("score", 0)):
            r = a.get("risk") or {}
            print(f"  + {a['host']:42s} [{r.get('severity','-'):6s} {r.get('score',0):>3}] "
                  f"{', '.join(a.get('resolved_ips', [])[:2])}")
    if d["escalated"]:
        print("\n[^] ONEM ARTISI:")
        for e in d["escalated"]:
            print(f"  ^ {e['host']:42s} {e['from']}({e['score_from']}) -> {e['to']}({e['score_to']})")
    if d["newly_live"]:
        print("\n[*] YENI CANLI (onceden kapaliydi):")
        for a in d["newly_live"]:
            print(f"  * {a['host']}")
    if d["new_tls_err"]:
        print("\n[!] YENI TLS DOGRULAMA HATASI:")
        for e in d["new_tls_err"]:
            print(f"  ! {e['host']:42s} {e['error']}")
    if d["removed"]:
        print("\n[-] KAYBOLAN VARLIKLAR:")
        for a in d["removed"]:
            print(f"  - {a['host']}")
    print()


def write_html(d: dict, old_path: str, new_path: str, path: str) -> str:
    esc = html.escape
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    c = d["counts"]

    def rows_added(items):
        out = []
        for a in sorted(items, key=lambda x: -(x.get("risk") or {}).get("score", 0)):
            r = a.get("risk") or {}
            css = r.get("severity_css", "info")
            out.append(f"<tr><td class='host'>{esc(a['host'])}</td>"
                       f"<td><span class='sev {css}'>{esc(r.get('severity','-'))} {r.get('score',0)}</span></td>"
                       f"<td class='st'>{esc(', '.join(a.get('resolved_ips', [])) or '-')}</td></tr>")
        return "\n".join(out)

    parts = [f"""<!doctype html><html lang="tr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>ASM Diff</title>
<style>
 body{{font:14px/1.5 system-ui,sans-serif;margin:0;background:#0f1115;color:#e6e6e6}}
 header{{padding:22px 28px;background:#161a22;border-bottom:1px solid #2a2f3a}}
 h1{{margin:0;font-size:20px}} h2{{margin:22px 28px 8px;font-size:15px}}
 .sub{{color:#8a92a6;font-size:13px;margin-top:4px}}
 .kpis{{display:flex;gap:12px;margin:18px 28px;flex-wrap:wrap}}
 .kpi{{background:#161a22;border:1px solid #2a2f3a;border-radius:10px;padding:12px 18px;min-width:96px}}
 .kpi .n{{font-size:22px;font-weight:700}} .kpi .l{{color:#8a92a6;font-size:12px}}
 .add .n{{color:#4ade80}} .esc .n{{color:#fbbf24}} .rem .n{{color:#9aa4b8}} .tls .n{{color:#f87171}}
 table{{width:calc(100% - 56px);margin:4px 28px 18px;border-collapse:collapse;font-size:13px;
   background:#161a22;border:1px solid #2a2f3a;border-radius:10px;overflow:hidden}}
 th,td{{padding:8px 12px;text-align:left;border-bottom:1px solid #222733}}
 th{{color:#8a92a6;background:#1c2230}} .host{{font-weight:600}}
 .st{{font-family:ui-monospace,monospace;font-size:12px;color:#aeb6c7}}
 .sev{{padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700}}
 .high{{background:#3a1d1d;color:#f87171}} .med{{background:#3a2f16;color:#fbbf24}}
 .low{{background:#1d2a3a;color:#60a5fa}} .info{{background:#2a2f3a;color:#9aa4b8}}
 .muted{{color:#8a92a6;margin:0 28px 20px}}
</style></head><body>
<header><h1>ASM Diff Raporu</h1>
<div class="sub">{now} · eski: {esc(old_path)} → yeni: {esc(new_path)}</div></header>
<div class="kpis">
 <div class="kpi add"><div class="n">{c['added']}</div><div class="l">yeni varlık</div></div>
 <div class="kpi esc"><div class="n">{c['escalated']}</div><div class="l">önem artışı</div></div>
 <div class="kpi"><div class="n">{c['newly_live']}</div><div class="l">yeni canlı</div></div>
 <div class="kpi tls"><div class="n">{c['new_tls_err']}</div><div class="l">yeni TLS hatası</div></div>
 <div class="kpi rem"><div class="n">{c['removed']}</div><div class="l">kaybolan</div></div>
</div>"""]

    if d["added"]:
        parts.append("<h2>[+] Yeni Varlıklar</h2><table><thead><tr><th>Host</th><th>Önem</th><th>IP</th></tr></thead><tbody>"
                     + rows_added(d["added"]) + "</tbody></table>")
    if d["escalated"]:
        parts.append("<h2>[↑] Önem Artışı</h2><table><thead><tr><th>Host</th><th>Önce</th><th>Sonra</th></tr></thead><tbody>"
                     + "\n".join(f"<tr><td class='host'>{esc(e['host'])}</td><td class='st'>{esc(e['from'])} ({e['score_from']})</td>"
                                 f"<td class='st'>{esc(e['to'])} ({e['score_to']})</td></tr>" for e in d["escalated"])
                     + "</tbody></table>")
    if d["new_tls_err"]:
        parts.append("<h2>[⚠] Yeni TLS Doğrulama Hatası</h2><table><thead><tr><th>Host</th><th>Hata</th></tr></thead><tbody>"
                     + "\n".join(f"<tr><td class='host'>{esc(e['host'])}</td><td class='st'>{esc(e['error'])}</td></tr>"
                                 for e in d["new_tls_err"]) + "</tbody></table>")
    if d["removed"]:
        parts.append("<h2>[-] Kaybolan Varlıklar</h2><div class='muted'>"
                     + ", ".join(esc(a["host"]) for a in d["removed"]) + "</div>")
    parts.append("</body></html>")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(parts))
    return path


def main():
    p = argparse.ArgumentParser(description="İki ASM taraması arasındaki farkı raporlar (sürekli izleme)")
    p.add_argument("old", help="Eski (baseline) recon_*.json")
    p.add_argument("new", help="Yeni recon_*.json")
    p.add_argument("--html", help="HTML diff raporu yolu (opsiyonel)")
    p.add_argument("--json", dest="json_out", help="JSON diff çıktısı yolu (opsiyonel)")
    p.add_argument("--alert-slack", default=None, metavar="URL",
                   help="Değişiklik varsa Slack incoming webhook'una bildir.")
    p.add_argument("--alert-webhook", default=None, metavar="URL",
                   help="Değişiklik varsa genel JSON webhook'a bildir (SIEM/Teams vb.).")
    p.add_argument("--label", default=None, help="Bildirimde görünecek hedef etiketi (ör. ülke/operatör).")
    args = p.parse_args()

    d = diff(_load_assets(args.old), _load_assets(args.new))
    print_report(d)
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(d, f, ensure_ascii=False, indent=2)
        print(f"JSON diff: {args.json_out}")
    if args.html:
        print(f"HTML diff: {write_html(d, args.old, args.new, args.html)}")
    if args.alert_slack or args.alert_webhook:
        from notify import notify_diff
        label = args.label or args.new.rsplit(".", 1)[0]
        n = notify_diff(d, label, slack=args.alert_slack, webhook=args.alert_webhook)
        print(f"Bildirim: {n} hedefe gönderildi." if n else "Bildirim: gönderilmedi (değişiklik yok ya da hedef yok).")


if __name__ == "__main__":
    main()
