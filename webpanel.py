"""
Web panel — tarayıcıdan ASM taraması.

Yalnız standart kütüphane (http.server); ek bağımlılık yok. GÜVENLİK: sunucu
yalnızca 127.0.0.1'e bağlanır (ağa açık değildir). Bu bir keşif aracıdır;
internete/kuruma açık bir yerde ÇALIŞTIRMAYIN.

Akış: ülke gir -> operatör listesinden seç -> tara -> dashboard + canlı log.

Kullanım:
  python webpanel.py                 # http://127.0.0.1:8765
  python webpanel.py --port 9000
"""
from __future__ import annotations

import argparse
import json
import logging
import re
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from auto_probe import ReconEngine
from recon import _write_csv, _write_dashboard, _write_json, build_slim_assets, scan_assets

JOBS: dict[str, dict] = {}
_SCAN_LOCK = threading.Lock()
_CURRENT: dict[str, list | None] = {"log": None}
FILE_RE = re.compile(r"^recon_[\w.\- ]+\.(json|csv|html)$")


# --- Log köprüsü: "recon" logger -> aktif işin log listesi -------------------
class _BufferHandler(logging.Handler):
    def emit(self, record):
        buf = _CURRENT["log"]
        if buf is not None:
            buf.append(self.format(record))


def _install_log_bridge():
    log = logging.getLogger("recon")
    if not any(isinstance(h, _BufferHandler) for h in log.handlers):
        h = _BufferHandler()
        h.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s %(message)s", "%H:%M:%S"))
        log.addHandler(h)
        log.setLevel(logging.INFO)


# --- Tarama işi --------------------------------------------------------------
def _run_job(job_id: str, params: dict):
    job = JOBS[job_id]
    operators = params.get("operators") or None
    label = (params.get("label") or "tarama").strip() or "tarama"
    max_subs = int(params.get("max_subs", 300))
    probe = bool(params.get("probe", True))
    api_docs = bool(params.get("api_docs", False))
    cancel = job["cancel"]

    with _SCAN_LOCK:
        _CURRENT["log"] = job["log"]
        try:
            job["status"] = "running"
            report, scored = scan_assets(label, max_ops=10, max_subs=max_subs,
                                         dns_workers=40, probe_workers=30,
                                         do_probe=probe, verbose=False,
                                         operators=operators, cancel_event=cancel,
                                         api_docs=api_docs)
            assets = build_slim_assets(report, scored)
            counts = {
                "total": len(assets),
                "high": sum(1 for a in assets if a["risk"]["severity"] == "YÜKSEK"),
                "med": sum(1 for a in assets if a["risk"]["severity"] == "ORTA"),
                "low": sum(1 for a in assets if a["risk"]["severity"] == "DÜŞÜK"),
            }
            files = {}
            if not cancel.is_set():  # iptal edilen taramanın kısmi çıktısını dosyaya yazma
                base = f"recon_{label.lower().replace(' ', '_')}"
                files = {
                    "json": Path(_write_json(label, report, scored, base + ".json")).name,
                    "csv": Path(_write_csv(scored, base + ".csv")).name,
                    "html": Path(_write_dashboard(label, report, scored, base + ".html")).name,
                }
            job["result"] = {"assets": assets, "counts": counts, "files": files}
            job["status"] = "cancelled" if cancel.is_set() else "done"
        except Exception as exc:  # pragma: no cover
            job["status"] = "error"
            job["error"] = str(exc)
            job["log"].append(f"HATA: {exc}")
        finally:
            _CURRENT["log"] = None


# --- HTTP handler ------------------------------------------------------------
class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):  # konsolu sessizleştir
        pass

    def _send(self, code: int, body: bytes, ctype="application/json; charset=utf-8"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj, code=200):
        self._send(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"))

    def do_GET(self):
        u = urlparse(self.path)
        if u.path == "/":
            return self._send(200, INDEX_HTML.encode("utf-8"), "text/html; charset=utf-8")
        if u.path == "/api/operators":
            country = (parse_qs(u.query).get("country", [""])[0]).strip()
            if not country:
                return self._json({"error": "ülke gerekli"}, 400)
            ops = ReconEngine().find_operators_peeringdb(country)
            ops.sort(key=lambda o: (o["name"] or "").lower())
            return self._json({"operators": ops})
        if u.path == "/api/job":
            jid = parse_qs(u.query).get("id", [""])[0]
            job = JOBS.get(jid)
            if not job:
                return self._json({"error": "iş bulunamadı"}, 404)
            return self._json({"status": job["status"], "log": job["log"],
                               "result": job.get("result"), "error": job.get("error")})
        if u.path == "/api/file":
            name = parse_qs(u.query).get("name", [""])[0]
            if not FILE_RE.match(name) or not Path(name).is_file():
                return self._json({"error": "geçersiz dosya"}, 400)
            data = Path(name).read_bytes()
            ctype = ("application/json" if name.endswith(".json")
                     else "text/csv" if name.endswith(".csv") else "text/html")
            return self._send(200, data, ctype + "; charset=utf-8")
        return self._json({"error": "bulunamadı"}, 404)

    def do_POST(self):
        u = urlparse(self.path)
        if u.path == "/api/scan":
            length = int(self.headers.get("Content-Length", 0))
            try:
                params = json.loads(self.rfile.read(length) or b"{}")
            except Exception:
                return self._json({"error": "geçersiz gövde"}, 400)
            if not params.get("operators"):
                return self._json({"error": "operatör seçilmedi"}, 400)
            jid = uuid.uuid4().hex[:12]
            JOBS[jid] = {"status": "queued", "log": [], "result": None,
                         "cancel": threading.Event()}
            threading.Thread(target=_run_job, args=(jid, params), daemon=True).start()
            return self._json({"job_id": jid})
        if u.path == "/api/cancel":
            length = int(self.headers.get("Content-Length", 0))
            try:
                jid = json.loads(self.rfile.read(length) or b"{}").get("id", "")
            except Exception:
                jid = ""
            job = JOBS.get(jid)
            if not job:
                return self._json({"error": "iş bulunamadı"}, 404)
            job["cancel"].set()
            job["log"].append("[*] Durdurma istendi — mevcut adım bitince duracak...")
            return self._json({"ok": True})
        if u.path == "/api/delete":
            length = int(self.headers.get("Content-Length", 0))
            try:
                names = json.loads(self.rfile.read(length) or b"{}").get("names", [])
            except Exception:
                return self._json({"error": "geçersiz gövde"}, 400)
            deleted, errors = [], []
            cwd = Path.cwd().resolve()
            for name in names if isinstance(names, list) else []:
                # Güvenlik: yalnız recon_*.{json,csv,html} ve çalışma dizini içinde (traversal engeli)
                if not isinstance(name, str) or not FILE_RE.match(name):
                    errors.append(name)
                    continue
                p = Path(name)
                try:
                    if p.resolve().parent == cwd and p.is_file():
                        p.unlink()
                        deleted.append(name)
                    else:
                        errors.append(name)
                except Exception:
                    errors.append(name)
            return self._json({"deleted": deleted, "errors": errors})
        return self._json({"error": "bulunamadı"}, 404)


INDEX_HTML = r"""<!doctype html><html lang="tr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>telco-asm-recon · Keşif Paneli</title>
<style>
 :root{
   --bg:#0b0e14; --bg2:#0f131b; --card:#151a24; --card2:#1a2130; --line:#272e3d;
   --mut:#8b94a7; --fg:#e8ebf2; --accent:#6366f1; --accent2:#818cf8;
   --ok:#34d399; --warn:#fbbf24; --bad:#f87171; --info:#60a5fa;
   --shadow:0 1px 2px rgba(0,0,0,.4),0 8px 24px rgba(0,0,0,.25);
 }
 *{box-sizing:border-box}
 html,body{margin:0}
 body{font:14px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif;
   background:radial-gradient(1200px 600px at 80% -10%,#141a27 0,var(--bg) 55%);color:var(--fg);min-height:100vh}
 .mut{color:var(--mut)}
 a{color:var(--accent2);text-decoration:none} a:hover{text-decoration:underline}

 /* Top bar */
 .topbar{position:sticky;top:0;z-index:20;display:flex;align-items:center;gap:14px;
   padding:14px 26px;background:rgba(13,17,25,.82);backdrop-filter:blur(10px);
   border-bottom:1px solid var(--line)}
 .logo{width:34px;height:34px;border-radius:9px;display:grid;place-items:center;
   background:linear-gradient(135deg,var(--accent),#4f46e5);box-shadow:0 4px 14px rgba(99,102,241,.4);flex:0 0 auto}
 .logo svg{width:20px;height:20px;stroke:#fff;fill:none;stroke-width:1.8}
 .brand{display:flex;flex-direction:column;line-height:1.15}
 .brand b{font-size:16px;letter-spacing:.2px} .brand span{font-size:12px;color:var(--mut)}
 .badge{margin-left:auto;display:inline-flex;align-items:center;gap:7px;font-size:12px;color:var(--mut);
   background:var(--card);border:1px solid var(--line);border-radius:999px;padding:6px 12px}
 .dot{width:8px;height:8px;border-radius:50%;background:var(--ok);box-shadow:0 0 0 3px rgba(52,211,153,.18)}

 main{max-width:1180px;margin:0 auto;padding:26px 26px 60px}

 /* Cards */
 .card{background:var(--card);border:1px solid var(--line);border-radius:14px;box-shadow:var(--shadow);
   padding:20px 22px;margin-bottom:20px}
 .card.pad0{padding:0;overflow:hidden}
 .chead{display:flex;align-items:center;gap:10px;margin-bottom:16px}
 .chead .idx{width:24px;height:24px;border-radius:7px;background:var(--card2);border:1px solid var(--line);
   display:grid;place-items:center;font-size:12px;font-weight:700;color:var(--accent2);flex:0 0 auto}
 .chead h2{margin:0;font-size:15px;font-weight:650} .chead .sub{color:var(--mut);font-size:12.5px}

 /* Form */
 label.lbl{font-size:12px;color:var(--mut);display:block;margin-bottom:6px;font-weight:500}
 input,button,select{font:inherit}
 input[type=text],input[type=number],select{background:var(--bg2);border:1px solid var(--line);color:var(--fg);
   border-radius:9px;padding:9px 12px;outline:none;transition:border-color .15s,box-shadow .15s}
 input[type=text]:focus,input[type=number]:focus,select:focus{border-color:var(--accent);box-shadow:0 0 0 3px rgba(99,102,241,.18)}
 .row{display:flex;gap:14px;align-items:flex-end;flex-wrap:wrap}
 .check{display:inline-flex;gap:8px;align-items:center;font-size:13px;color:var(--fg);cursor:pointer;user-select:none}
 .check input{width:16px;height:16px;accent-color:var(--accent)}
 button{background:linear-gradient(135deg,var(--accent),#4f46e5);border:0;color:#fff;border-radius:9px;
   padding:9px 18px;cursor:pointer;font-weight:600;transition:filter .15s,opacity .15s}
 button:hover{filter:brightness(1.08)} button:active{filter:brightness(.95)}
 button:disabled{opacity:.45;cursor:not-allowed;filter:none}
 button.sec{background:var(--card2);border:1px solid var(--line);color:var(--fg);font-weight:500}
 button.danger{background:linear-gradient(135deg,#ef4444,#b91c1c)}
 button.sm{padding:5px 11px;font-size:12.5px;border-radius:8px}

 /* Operator list */
 .ops{max-height:300px;overflow:auto;border:1px solid var(--line);border-radius:10px;margin-top:12px;background:var(--bg2)}
 .op{display:flex;gap:11px;padding:9px 14px;border-bottom:1px solid #202736;align-items:center;cursor:pointer}
 .op:last-child{border-bottom:0} .op:hover{background:var(--card2)}
 .op input{width:16px;height:16px;accent-color:var(--accent)}
 .op code{color:var(--accent2);font-size:12px;background:var(--card2);padding:1px 7px;border-radius:6px}
 .op b{font-weight:600} .op .web{color:var(--mut);font-size:12px;margin-left:auto}

 /* warning */
 .warn{display:flex;gap:10px;background:rgba(251,191,36,.07);border:1px solid rgba(251,191,36,.3);
   color:#f4d58a;padding:11px 14px;border-radius:10px;font-size:12.5px;margin-top:16px;line-height:1.5}
 .warn.hot{background:rgba(248,113,113,.08);border-color:rgba(248,113,113,.35);color:#f7b4b4}

 /* status + log */
 .statusline{display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;gap:12px}
 .pill{display:inline-flex;align-items:center;gap:8px;font-size:12.5px;font-weight:600;padding:5px 12px;border-radius:999px;
   background:var(--card2);border:1px solid var(--line)}
 .pill .sp{width:9px;height:9px;border-radius:50%;background:var(--mut)}
 .pill.run .sp{background:var(--warn);animation:pulse 1.1s infinite}
 .pill.done .sp{background:var(--ok)} .pill.err .sp{background:var(--bad)} .pill.cancel .sp{background:var(--mut)}
 @keyframes pulse{0%,100%{opacity:1}50%{opacity:.35}}
 #log{background:#070a0f;border:1px solid var(--line);border-radius:10px;padding:12px 14px;
   font-family:ui-monospace,"Cascadia Code",Consolas,monospace;font-size:12px;white-space:pre-wrap;
   max-height:260px;overflow:auto;color:#9fb0c3}

 /* KPIs */
 .kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:14px;margin-bottom:18px}
 .kpi{position:relative;background:var(--bg2);border:1px solid var(--line);border-radius:12px;padding:14px 16px;overflow:hidden}
 .kpi::before{content:"";position:absolute;left:0;top:0;bottom:0;width:3px;background:var(--mut)}
 .kpi.high::before{background:var(--bad)} .kpi.med::before{background:var(--warn)}
 .kpi.low::before{background:var(--info)} .kpi.tot::before{background:var(--accent)} .kpi.api::before{background:var(--ok)}
 .kpi .n{font-size:26px;font-weight:750;letter-spacing:-.5px} .kpi .l{color:var(--mut);font-size:12px;margin-top:2px}
 .kpi.high .n{color:var(--bad)} .kpi.med .n{color:var(--warn)} .kpi.low .n{color:var(--info)} .kpi.api .n{color:var(--ok)}

 /* toolbar */
 .toolbar{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-bottom:14px}
 .toolbar input[type=search]{min-width:230px;flex:1;background:var(--bg2);border:1px solid var(--line);color:var(--fg);
   border-radius:9px;padding:9px 12px}
 .toolbar input[type=search]:focus{border-color:var(--accent);box-shadow:0 0 0 3px rgba(99,102,241,.18);outline:none}
 .toolbar .cnt{margin-left:auto;color:var(--mut);font-size:12.5px}

 /* table */
 .tablewrap{border:1px solid var(--line);border-radius:12px;overflow:auto;max-height:560px}
 table{width:100%;border-collapse:collapse;font-size:13px}
 th,td{padding:10px 13px;text-align:left;border-bottom:1px solid #1e2534;vertical-align:top}
 thead th{color:var(--mut);background:var(--card2);position:sticky;top:0;font-weight:600;font-size:12px;
   text-transform:uppercase;letter-spacing:.4px;z-index:1}
 tbody tr:hover{background:var(--card2)} tbody tr.hide{display:none} tbody tr:last-child td{border-bottom:0}
 .score{font-weight:750;font-variant-numeric:tabular-nums}
 .sev{display:inline-block;padding:2px 9px;border-radius:999px;font-size:11px;font-weight:700;white-space:nowrap}
 .sv-high{background:rgba(248,113,113,.15);color:var(--bad)} .sv-med{background:rgba(251,191,36,.15);color:var(--warn)}
 .sv-low{background:rgba(96,165,250,.15);color:var(--info)} .sv-info{background:var(--card2);color:var(--mut)}
 .host a{color:var(--fg);font-weight:600} .host a:hover{color:var(--accent2)}
 .apibadge{display:inline-block;padding:2px 8px;border-radius:6px;font-size:11px;font-weight:600;white-space:nowrap}
 .ab-sure{background:rgba(52,211,153,.15);color:var(--ok)} .ab-maybe{background:rgba(251,191,36,.14);color:var(--warn)}
 .ab-web{background:var(--card2);color:var(--mut)} .ab-doc{background:rgba(99,102,241,.18);color:var(--accent2);margin-left:5px}
 .st{font-family:ui-monospace,Consolas,monospace;font-size:12px;color:#aeb6c7;white-space:nowrap}
 .reasons{color:#aeb6c7;font-size:12px}
 .empty{padding:40px;text-align:center;color:var(--mut);font-size:13px}
 .files{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:14px;font-size:13px;color:var(--mut)}
 .files .dl{display:inline-flex;gap:8px}
 footer{max-width:1180px;margin:0 auto;padding:0 26px 40px;color:var(--mut);font-size:12px}
</style></head><body>

<div class="topbar">
  <div class="logo"><svg viewBox="0 0 24 24"><path d="M12 3l7 3v5c0 4.4-3 7.7-7 9-4-1.3-7-4.6-7-9V6l7-3z"/><path d="M9 12l2 2 4-4"/></svg></div>
  <div class="brand"><b>telco-asm-recon</b><span>Pasif OSINT · Saldırı Yüzeyi Keşfi</span></div>
  <div class="badge"><span class="dot"></span> 127.0.0.1 · yalnız yerel</div>
</div>

<main>
 <!-- 1. Hedef + 2. Operatör -->
 <div class="card">
  <div class="chead"><span class="idx">1</span><h2>Hedef &amp; operatör seçimi</h2>
    <span class="sub">Ülke gir, operatörleri getir, taranacakları seç.</span></div>
  <div class="row">
   <div><label class="lbl">Ülke adı veya 2-harf ISO kodu</label>
    <input type="text" id="country" placeholder="TR, FR, KW, DE, GB…" style="width:230px"></div>
   <button id="btnOps">Operatörleri getir</button>
   <div><label class="lbl">Subdomain limiti</label><input type="number" id="maxSubs" value="300" style="width:120px"></div>
   <label class="check"><input type="checkbox" id="probe" checked> HTTP canlılık + TLS</label>
   <label class="check"><input type="checkbox" id="apiDocs"> API dokümanı kontrolü <span class="mut">(aktif)</span></label>
  </div>

  <div id="opsWrap" style="display:none">
   <div class="row" style="margin-top:14px">
    <button class="sec sm" id="selAll">Tümünü seç</button>
    <button class="sec sm" id="selNone">Temizle</button>
    <span class="mut" id="opCount" style="font-size:12.5px"></span>
   </div>
   <div class="ops" id="ops"></div>
   <div class="row" style="margin-top:14px"><button id="btnScan">▶ Taramayı başlat</button></div>
  </div>

  <div class="warn" id="warnBase">⚠ Bu araç yalnız keşif yapar (exploit/DoS yok). Yalnızca sahibi olduğunuz
   ya da yazılı pentest kapsamındaki varlıklarda çalıştırın; bulguları sorumlu ifşa ile iletin.</div>
  <div class="warn hot" id="warnActive" style="display:none">🔴 <b>Aktif mod:</b> “API dokümanı kontrolü”
   açık — canlı host’lara bilinen doküman yollarına doğrudan GET atılır. Yalnız <b>yetkili kapsamda</b> kullanın.</div>
 </div>

 <!-- Çalışma / log -->
 <div class="card" id="runPanel" style="display:none">
  <div class="statusline">
   <span class="pill" id="statusPill"><span class="sp"></span><span id="status">Hazır</span></span>
   <button id="btnStop" class="sec sm danger" style="color:#fff">■ Durdur</button>
  </div>
  <div id="log"></div>
 </div>

 <!-- Sonuçlar -->
 <div class="card" id="resPanel" style="display:none">
  <div class="chead"><span class="idx">✓</span><h2>Sonuçlar</h2>
    <span class="sub">Skorlar pasif sinyallere dayalı inceleme önceliğidir — zafiyet kanıtı değildir.</span></div>
  <div class="kpis" id="kpis"></div>
  <div class="files" id="files"></div>
  <div class="toolbar">
   <input id="q" type="search" placeholder="Ara: host veya gerekçe…">
   <select id="fsev"><option value="">Öncelik: hepsi</option><option>YÜKSEK</option><option>ORTA</option><option>DÜŞÜK</option><option>BİLGİ</option></select>
   <select id="fcls"><option value="">Sınıf: hepsi</option><option value="ANA-ASN">ANA-ASN</option><option value="GRUP-ASN">GRUP-ASN</option><option value="DIŞ/CDN">DIŞ/CDN</option><option value="ÇÖZÜLEMEDİ">Çözülemedi</option></select>
   <select id="fapi"><option value="">API: hepsi</option><option value="sure">API (kesin)</option><option value="maybe">API (olası)</option><option value="web">Web</option></select>
   <label class="check"><input type="checkbox" id="flive"> Yalnız canlı</label>
   <span class="cnt" id="cnt"></span>
  </div>
  <div class="tablewrap"><table id="tbl">
   <thead><tr><th style="width:52px">Skor</th><th style="width:78px">Öncelik</th><th>Host</th>
     <th style="width:120px">API</th><th style="width:150px">Durum</th><th>IP / Sınıf</th><th>Gerekçe</th></tr></thead>
   <tbody></tbody></table></div>
 </div>
</main>
<footer>telco-asm-recon · yalnız yetkili hedeflerde kullanın · çıktılar yalnızca bu makinede saklanır</footer>

<script>
const $=s=>document.querySelector(s);
let OPS=[], CURJOB=null, ASSETS=[];
const esc=s=>(s==null?'':String(s)).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));

$('#apiDocs').onchange=()=>{ $('#warnActive').style.display=$('#apiDocs').checked?'flex':'none'; };

$('#btnOps').onclick=async()=>{
  const c=$('#country').value.trim(); if(!c)return;
  $('#btnOps').disabled=true; $('#btnOps').textContent='Getiriliyor…';
  try{
    const r=await fetch('/api/operators?country='+encodeURIComponent(c));
    const d=await r.json(); OPS=d.operators||[];
    const box=$('#ops'); box.innerHTML='';
    OPS.forEach((o,i)=>{
      const row=document.createElement('label'); row.className='op';
      row.innerHTML=`<input type="checkbox" data-i="${i}"> <code>AS${o.asn}</code> <b>${esc(o.name)}</b>
        <span class="web">${esc(o.website||'')}</span>`;
      box.appendChild(row);
    });
    $('#opCount').textContent=OPS.length+' operatör bulundu';
    $('#opsWrap').style.display= OPS.length?'block':'none';
    if(!OPS.length) $('#ops').innerHTML='<div class="op mut">Operatör bulunamadı.</div>';
  }catch(e){ $('#opCount').textContent='Hata: '+e; }
  finally{ $('#btnOps').disabled=false; $('#btnOps').textContent='Operatörleri getir'; }
};
$('#country').addEventListener('keydown',e=>{if(e.key==='Enter')$('#btnOps').click();});
$('#selAll').onclick=()=>document.querySelectorAll('#ops input').forEach(c=>c.checked=true);
$('#selNone').onclick=()=>document.querySelectorAll('#ops input').forEach(c=>c.checked=false);

$('#btnScan').onclick=async()=>{
  const chosen=[...document.querySelectorAll('#ops input:checked')].map(c=>OPS[+c.dataset.i]);
  if(!chosen.length){alert('En az bir operatör seçin');return;}
  $('#btnScan').disabled=true;
  $('#runPanel').style.display='block'; $('#resPanel').style.display='none';
  $('#log').textContent=''; setStatus('queued');
  const body={operators:chosen,label:$('#country').value.trim()||'tarama',
    max_subs:+$('#maxSubs').value||300, probe:$('#probe').checked, api_docs:$('#apiDocs').checked};
  const r=await fetch('/api/scan',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  const d=await r.json();
  if(d.error){ setStatus('error','Hata: '+d.error); $('#btnScan').disabled=false; return; }
  CURJOB=d.job_id; $('#btnStop').disabled=false; $('#btnStop').textContent='■ Durdur';
  poll(d.job_id);
};
$('#btnStop').onclick=async()=>{
  if(!CURJOB)return;
  $('#btnStop').disabled=true; $('#btnStop').textContent='Durduruluyor…';
  await fetch('/api/cancel',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({id:CURJOB})});
};

function setStatus(st,txt){
  const map={queued:['','Sıraya alındı…'],running:['run','Taranıyor…'],done:['done','Tamamlandı'],
    cancelled:['cancel','İptal edildi (kısmi sonuç)'],error:['err','Hata']};
  const [cls,def]=map[st]||['',st];
  $('#statusPill').className='pill '+cls; $('#status').textContent=txt||def;
}

async function poll(jid){
  const r=await fetch('/api/job?id='+jid); const d=await r.json();
  $('#log').textContent=(d.log||[]).join('\n'); $('#log').scrollTop=1e9;
  if(d.status==='running'||d.status==='queued') setStatus(d.status);
  if(d.status==='done'||d.status==='cancelled'){
    setStatus(d.status); if(d.result) render(d.result);
    $('#btnScan').disabled=false; $('#btnStop').disabled=true; CURJOB=null; return;
  }
  if(d.status==='error'){ setStatus('error','Hata: '+(d.error||'bilinmiyor'));
    $('#btnScan').disabled=false; $('#btnStop').disabled=true; CURJOB=null; return; }
  setTimeout(()=>poll(jid),1500);
}

function apiBadge(L){
  const a=(L&&L.api)||{}; let cls='ab-web',txt='—';
  if(a.verdict==='API'&&a.confidence==='kesin'){cls='ab-sure';txt='API'+(a.gateway?' · '+a.gateway:'');}
  else if(a.verdict==='API'){cls='ab-maybe';txt='API?';}
  else if(a.verdict==='Web'){cls='ab-web';txt='Web';}
  let html=`<span class="apibadge ${cls}">${esc(txt)}</span>`;
  if(L&&L.api_docs&&L.api_docs.length){
    const kinds=[...new Set(L.api_docs.map(d=>d.kind))].join(',');
    html+=`<span class="apibadge ab-doc" title="${esc(kinds)}">DOC</span>`;
  }
  return html;
}

function render(res){
  const c=res.counts||{}; ASSETS=res.assets||[];
  const apiCount=ASSETS.filter(a=>((a.live||{}).api||{}).verdict==='API').length;
  $('#kpis').innerHTML=`
    <div class="kpi high"><div class="n">${c.high||0}</div><div class="l">YÜKSEK öncelik</div></div>
    <div class="kpi med"><div class="n">${c.med||0}</div><div class="l">ORTA öncelik</div></div>
    <div class="kpi low"><div class="n">${c.low||0}</div><div class="l">DÜŞÜK öncelik</div></div>
    <div class="kpi api"><div class="n">${apiCount}</div><div class="l">API tespit</div></div>
    <div class="kpi tot"><div class="n">${c.total||0}</div><div class="l">Toplam varlık</div></div>`;

  const names=Object.values(res.files||{});
  if(names.length){
    $('#files').innerHTML='<span class="dl">İndir: '+Object.entries(res.files).map(([k,v])=>
      `<a href="/api/file?name=${encodeURIComponent(v)}" target="_blank">${k.toUpperCase()}</a>`).join(' · ')+'</span>'
      +'<button id="btnDel" class="sec sm danger" style="color:#fff">Sonuçları sil</button>';
    $('#btnDel').onclick=async()=>{
      if(!confirm('Bu taramanın çıktı dosyaları diskten silinsin mi?\n'+names.join('\n')))return;
      $('#btnDel').disabled=true; $('#btnDel').textContent='Siliniyor…';
      const r=await fetch('/api/delete',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({names})});
      const d=await r.json();
      $('#files').innerHTML='<span class="mut">Silindi: '+(d.deleted||[]).join(', ')
        +((d.errors&&d.errors.length)?' · silinemeyen: '+d.errors.join(', '):'')+'</span>';
    };
  } else { $('#files').innerHTML='<span class="mut">Dosya yazılmadı (iptal edilmiş olabilir).</span>'; }

  const tb=$('#tbl tbody'); tb.innerHTML='';
  if(!ASSETS.length){ tb.innerHTML='<tr><td colspan="7"><div class="empty">Varlık bulunamadı.</div></td></tr>'; }
  ASSETS.forEach(a=>{
    const r=a.risk||{}, L=a.live||{}, hs=(L.https||{}).status, ht=(L.http||{}).status;
    const live=(typeof hs==='number')||(typeof ht==='number');
    const av=((L.api||{}).verdict==='API')?((L.api||{}).confidence==='kesin'?'sure':'maybe'):((L.api||{}).verdict==='Web'?'web':'');
    const css={'YÜKSEK':'sv-high','ORTA':'sv-med','DÜŞÜK':'sv-low'}[r.severity]||'sv-info';
    const link=(L.https||{}).final_url||(L.http||{}).final_url||('https://'+a.host);
    const stxt=((a.host||'')+' '+(r.reasons||[]).join(' ')).toLowerCase();
    const tr=document.createElement('tr');
    tr.dataset.sev=r.severity||'BİLGİ'; tr.dataset.cls=a.classification||'-';
    tr.dataset.live=live?'1':'0'; tr.dataset.api=av; tr.dataset.s=stxt;
    tr.innerHTML=`<td class="score">${r.score||0}</td>
     <td><span class="sev ${css}">${esc(r.severity||'-')}</span></td>
     <td class="host"><a href="${esc(link)}" target="_blank" rel="noopener noreferrer">${esc(a.host)}</a></td>
     <td>${apiBadge(L)}</td>
     <td class="st">HTTPS:${esc(hs==null?'-':hs)} HTTP:${esc(ht==null?'-':ht)}</td>
     <td class="st">${esc((a.resolved_ips||[]).join(', ')||'-')} <span class="mut">[${esc(a.classification||'-')}]</span></td>
     <td class="reasons">${esc((r.reasons||[]).join(' · ')||'-')}</td>`;
    tb.appendChild(tr);
  });
  applyFilters();
  $('#resPanel').style.display='block';
}

function applyFilters(){
  const t=$('#q').value.trim().toLowerCase(), sv=$('#fsev').value, cl=$('#fcls').value,
        ap=$('#fapi').value, lv=$('#flive').checked;
  let n=0; const rows=[...document.querySelectorAll('#tbl tbody tr')];
  rows.forEach(r=>{
    if(!r.dataset.sev && !r.dataset.s){return;} // empty-state row
    const ok=(!t||(r.dataset.s||'').indexOf(t)>=0)
      &&(!sv||r.dataset.sev===sv)&&(!cl||r.dataset.cls===cl)
      &&(!ap||r.dataset.api===ap)&&(!lv||r.dataset.live==='1');
    r.classList.toggle('hide',!ok); if(ok)n++;
  });
  $('#cnt').textContent=n+' / '+ASSETS.length+' varlık';
}
['#q','#fsev','#fcls','#fapi','#flive'].forEach(s=>{
  const el=$(s); el&&el.addEventListener('input',applyFilters);
});
</script></body></html>"""


def _serve(port: int) -> ThreadingHTTPServer | None:
    """İstenen portu dener; doluysa sonraki birkaç portu dener."""
    for p in range(port, port + 20):
        try:
            return ThreadingHTTPServer(("127.0.0.1", p), Handler)
        except OSError:
            print(f"[!] {p} dolu, sonraki deneniyor...")
    return None


def main():
    p = argparse.ArgumentParser(description="telco-asm-recon web panel (yalnız 127.0.0.1)")
    p.add_argument("--port", type=int, default=8765)
    args = p.parse_args()
    _install_log_bridge()
    srv = _serve(args.port)
    if srv is None:
        print("[x] Boş port bulunamadı (8765–8784 arası dolu). --port ile başka bir değer verin.")
        return
    actual = srv.server_address[1]
    print(f"[*] Web panel: http://127.0.0.1:{actual}  (durdurmak için Ctrl+C)")
    print("[*] Yalnız localhost'a bağlı — ağa açık değil.")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Kapatılıyor.")
        srv.shutdown()


if __name__ == "__main__":
    main()
