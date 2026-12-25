"""
Yönetici özeti raporu — bir taramanın paydaşa sunulabilir, yazdırılabilir (PDF)
tek sayfalık özeti. Ağır bağımlılık yok: açık temalı, baskıya uygun bir HTML
üretir; tarayıcıdan "Yazdır → PDF olarak kaydet" ile PDF alınır.

Girdi: recon_<sorgu>.json (recon.py/webpanel çıktısı; assets[].risk/live/shodan).
Kullanım:
  python report.py recon_turkiye.json
  python report.py recon_turkiye.json --out ozet.html
"""
from __future__ import annotations

import argparse
import html
import json
from datetime import datetime, timezone

SEV_RANK = {"BİLGİ": 0, "DÜŞÜK": 1, "ORTA": 2, "YÜKSEK": 3}


def _load(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, list):
        data = {"assets": data}
    data.setdefault("assets", [])
    return data


def _is_live(a: dict) -> bool:
    L = a.get("live") or {}
    return isinstance((L.get("https") or {}).get("status"), int) or \
           isinstance((L.get("http") or {}).get("status"), int)


def _stats(assets: list[dict]) -> dict:
    live = [a for a in assets if _is_live(a)]
    def sev(a): return (a.get("risk") or {}).get("severity", "BİLGİ")
    hi = [a for a in assets if sev(a) == "YÜKSEK"]
    md = [a for a in assets if sev(a) == "ORTA"]
    lo = [a for a in assets if sev(a) == "DÜŞÜK"]
    api = [a for a in live if ((a.get("live") or {}).get("api") or {}).get("verdict") == "API"]
    docs = [a for a in live if (a.get("live") or {}).get("api_docs")]
    panels = [a for a in live if any(t.get("sensitive") for t in ((a.get("live") or {}).get("tech") or []))]
    cves = [a for a in assets if (a.get("shodan") or {}).get("vulns")]
    # CAMARA/Open Gateway kaynak kırılımı (PR6): corroborated > live > archive
    def _src(a): return (a.get("camara") or {}).get("source")
    cam_corr = [a for a in assets if _src(a) == "corroborated"]
    cam_live = [a for a in assets if _src(a) == "live_observed" and (a.get("camara") or {}).get("families")]
    cam_arch = [a for a in assets if _src(a) == "archive_only"]
    return {"total": len(assets), "live": len(live), "high": hi, "med": md, "low": lo,
            "api": api, "docs": docs, "panels": panels, "cves": cves,
            "cam_corr": cam_corr, "cam_live": cam_live, "cam_arch": cam_arch}


def build_summary(data: dict, path: str, top: int = 12) -> str:
    esc = html.escape
    assets = data.get("assets", [])
    query = data.get("query") or data.get("domains", ["-"])[0] if data.get("domains") else data.get("query", "-")
    query = data.get("query", query) or "-"
    gen = data.get("generated", datetime.now(timezone.utc).isoformat())
    try:
        gen_h = datetime.fromisoformat(gen.replace("Z", "+00:00")).strftime("%Y-%m-%d %H:%M UTC")
    except Exception:
        gen_h = gen
    ops = data.get("operators", [])
    s = _stats(assets)

    # Sorumlu ifşa iletişimi (well-known security.txt'ten)
    contacts = sorted({c for a in assets
                       for c in ((((a.get("live") or {}).get("wellknown") or {}).get("security") or {}).get("contact") or [])})

    # Öne çıkan sinyaller (chip)
    chips = []
    if s["api"]:    chips.append(("API tespit edildi", len(s["api"])))
    if s["docs"]:   chips.append(("Açık API dokümanı", len(s["docs"])))
    if s["panels"]: chips.append(("Açık yönetim paneli", len(s["panels"])))
    if s["cves"]:   chips.append(("Bilinen CVE (Shodan)", len(s["cves"])))
    if s["cam_corr"]: chips.append(("CAMARA doğrulanmış/eşleşen", len(s["cam_corr"])))
    if s["cam_live"]: chips.append(("CAMARA canlı gözlem", len(s["cam_live"])))
    if s["cam_arch"]: chips.append(("CAMARA arşiv-only (aday)", len(s["cam_arch"])))
    if contacts:    chips.append(("Sorumlu ifşa iletişimi", len(contacts)))

    # Otomatik anlatı
    narr = (f"<b>{esc(str(query))}</b> için <b>{s['total']}</b> varlık dışarıdan görünür "
            f"şekilde haritalandı; bunların <b>{s['live']}</b> tanesi canlı. "
            f"İnceleme önceliği olarak <b style='color:#b91c1c'>{len(s['high'])} yüksek</b> ve "
            f"<b style='color:#b45309'>{len(s['med'])} orta</b> öncelikli bulgu belirlendi.")
    if chips:
        narr += " Öne çıkanlar: " + ", ".join(f"{esc(n)} ({c})" for n, c in chips) + "."

    # En öncelikli bulgular
    rank = sorted([a for a in assets if (a.get("risk") or {}).get("severity") in ("YÜKSEK", "ORTA")],
                  key=lambda a: -(a.get("risk") or {}).get("score", 0))[:top]

    def sev_cls(sv): return {"YÜKSEK": "high", "ORTA": "med", "DÜŞÜK": "low"}.get(sv, "info")
    rows = ""
    for a in rank:
        r = a.get("risk") or {}
        reasons = " · ".join((r.get("reasons") or [])[:3])
        rows += (f"<tr><td class='sc'>{r.get('score',0)}</td>"
                 f"<td><span class='sev {sev_cls(r.get('severity'))}'>{esc(r.get('severity','-'))}</span></td>"
                 f"<td class='host'>{esc(a.get('host','?'))}</td>"
                 f"<td class='cls'>{esc(a.get('classification','-'))}</td>"
                 f"<td class='rs'>{esc(reasons or '-')}</td></tr>")
    if not rows:
        rows = "<tr><td colspan='5' class='none'>Yüksek/orta öncelikli bulgu yok.</td></tr>"

    op_line = ", ".join(esc(o.get("name", "")) for o in ops[:6]) if ops else "-"
    chip_html = "".join(f"<span class='chip'>{esc(n)}: <b>{c}</b></span>" for n, c in chips) or \
                "<span class='chip ok'>Öne çıkan kritik sinyal yok</span>"

    doc = f"""<!doctype html><html lang="tr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Yönetici Özeti — {esc(str(query))}</title>
<style>
 :root{{--ink:#0f172a;--mut:#64748b;--line:#e2e8f0;--brand:#244a99;--bg:#f1f5f9}}
 *{{box-sizing:border-box}}
 body{{margin:0;background:var(--bg);color:var(--ink);
   font:14px/1.6 "Segoe UI",system-ui,-apple-system,sans-serif}}
 .sheet{{max-width:900px;margin:24px auto;background:#fff;border:1px solid var(--line);
   border-radius:12px;box-shadow:0 1px 3px rgba(15,23,42,.06);overflow:hidden}}
 .hd{{display:flex;align-items:center;gap:12px;padding:22px 28px;border-bottom:3px solid var(--brand)}}
 .mark{{display:grid;height:34px;width:34px;place-items:center;border-radius:8px;background:var(--brand)}}
 .mark span{{height:12px;width:12px;border-radius:3px;background:#fff}}
 .hd h1{{margin:0;font-size:19px}} .hd .meta{{color:var(--mut);font-size:12.5px;margin-top:2px}}
 .hd .right{{margin-left:auto;text-align:right;color:var(--mut);font-size:12px}}
 .body{{padding:22px 28px}}
 .narr{{font-size:14.5px;line-height:1.7;margin:0 0 18px}}
 .kpis{{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin-bottom:20px}}
 .kpi{{border:1px solid var(--line);border-radius:10px;padding:12px 14px;text-align:center}}
 .kpi .n{{font-size:24px;font-weight:800;letter-spacing:-.5px}} .kpi .l{{color:var(--mut);font-size:11.5px;margin-top:2px}}
 .kpi.high .n{{color:#b91c1c}} .kpi.med .n{{color:#b45309}} .kpi.low .n{{color:#1d4ed8}} .kpi.api .n{{color:#047857}}
 .chips{{margin:0 0 20px}}
 .chip{{display:inline-block;border:1px solid var(--line);border-radius:999px;padding:4px 12px;margin:0 6px 6px 0;font-size:12.5px;color:#334155}}
 .chip.ok{{color:#047857;border-color:#a7f3d0;background:#ecfdf5}}
 h2{{font-size:14px;margin:0 0 10px;color:var(--brand);text-transform:uppercase;letter-spacing:.5px}}
 table{{width:100%;border-collapse:collapse;font-size:13px}}
 th,td{{padding:8px 10px;text-align:left;border-bottom:1px solid var(--line);vertical-align:top}}
 th{{color:var(--mut);font-size:11px;text-transform:uppercase;letter-spacing:.4px}}
 .sc{{font-weight:800;width:42px}} .host{{font-weight:600;word-break:break-all}}
 .cls{{color:var(--mut);font-size:12px;white-space:nowrap}} .rs{{color:#475569;font-size:12px}}
 .sev{{display:inline-block;padding:1px 8px;border-radius:999px;font-size:11px;font-weight:700}}
 .sev.high{{color:#b91c1c;background:#fef2f2}} .sev.med{{color:#b45309;background:#fffbeb}}
 .sev.low{{color:#1d4ed8;background:#eff6ff}} .sev.info{{color:#64748b;background:#f1f5f9}}
 .none{{color:var(--mut);text-align:center;padding:18px}}
 .foot{{padding:16px 28px;border-top:1px solid var(--line);color:var(--mut);font-size:11.5px;line-height:1.6}}
 .toolbar{{max-width:900px;margin:12px auto 0;text-align:right}}
 .btn{{background:var(--brand);color:#fff;border:0;border-radius:8px;padding:9px 18px;font:inherit;font-weight:600;cursor:pointer}}
 @media print{{
   body{{background:#fff}} .toolbar{{display:none}}
   .sheet{{margin:0;border:0;box-shadow:none;border-radius:0;max-width:none}}
   @page{{margin:14mm}}
 }}
</style></head><body>
<div class="toolbar"><button class="btn" onclick="window.print()">Yazdır / PDF olarak kaydet</button></div>
<div class="sheet">
 <div class="hd">
  <span class="mark"><span></span></span>
  <div><h1>Saldırı Yüzeyi — Yönetici Özeti</h1>
   <div class="meta">Hedef: <b>{esc(str(query))}</b> · Operatör(ler): {op_line}</div></div>
  <div class="right">Üretim: {esc(gen_h)}<br>telco-asm-recon</div>
 </div>
 <div class="body">
  <p class="narr">{narr}</p>
  <div class="kpis">
   <div class="kpi high"><div class="n">{len(s['high'])}</div><div class="l">YÜKSEK</div></div>
   <div class="kpi med"><div class="n">{len(s['med'])}</div><div class="l">ORTA</div></div>
   <div class="kpi low"><div class="n">{len(s['low'])}</div><div class="l">DÜŞÜK</div></div>
   <div class="kpi api"><div class="n">{len(s['api'])}</div><div class="l">API TESPİT</div></div>
   <div class="kpi"><div class="n">{s['total']}</div><div class="l">TOPLAM VARLIK</div></div>
  </div>
  <h2>Öne çıkan sinyaller</h2>
  <div class="chips">{chip_html}</div>
  <h2>En öncelikli bulgular</h2>
  <table><thead><tr><th>Skor</th><th>Öncelik</th><th>Host</th><th>Sınıf</th><th>Gerekçe</th></tr></thead>
   <tbody>{rows}</tbody></table>
 </div>
 <div class="foot">
  {"<b>Sorumlu ifşa iletişimi (security.txt):</b> " + esc(", ".join(contacts[:5])) + "<br>" if contacts else ""}
  <b>Yöntem:</b> Pasif OSINT / saldırı yüzeyi haritalaması. Skorlar yalnızca dışarıdan
  gözlemlenebilen sinyallere dayanan <b>inceleme önceliğidir; zafiyet kanıtı değildir</b>.
  Bulguları yetkili kapsamda ve sorumlu ifşa ile ele alın.
 </div>
</div>
</body></html>"""
    with open(path, "w", encoding="utf-8") as f:
        f.write(doc)
    return path


def main():
    p = argparse.ArgumentParser(description="Taramadan yönetici özeti (yazdırılabilir HTML/PDF) üretir")
    p.add_argument("json_path", help="recon_<sorgu>.json (tarama çıktısı)")
    p.add_argument("--out", default=None, help="Çıktı yolu (varsayılan: <girdi>_ozet.html)")
    p.add_argument("--top", type=int, default=12, help="Listelenecek en öncelikli bulgu sayısı")
    args = p.parse_args()
    data = _load(args.json_path)
    out = args.out or args.json_path.rsplit(".", 1)[0] + "_ozet.html"
    path = build_summary(data, out, top=args.top)
    print(f"Yönetici özeti: {path}  (tarayıcıda açıp Yazdır → PDF)")


if __name__ == "__main__":
    main()
