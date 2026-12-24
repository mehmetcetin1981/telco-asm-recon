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
    cancel = job["cancel"]

    with _SCAN_LOCK:
        _CURRENT["log"] = job["log"]
        try:
            job["status"] = "running"
            report, scored = scan_assets(label, max_ops=10, max_subs=max_subs,
                                         dns_workers=40, probe_workers=30,
                                         do_probe=probe, verbose=False,
                                         operators=operators, cancel_event=cancel)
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
<title>telco-asm-recon · Web Panel</title>
<style>
 :root{--bg:#0f1115;--card:#161a22;--line:#2a2f3a;--mut:#8a92a6;--fg:#e6e6e6}
 *{box-sizing:border-box} body{font:14px/1.5 system-ui,sans-serif;margin:0;background:var(--bg);color:var(--fg)}
 header{padding:18px 24px;background:var(--card);border-bottom:1px solid var(--line)}
 h1{margin:0;font-size:19px} .mut{color:var(--mut);font-size:13px}
 main{max-width:1100px;margin:0 auto;padding:20px 24px}
 .panel{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px 18px;margin-bottom:18px}
 label{font-size:13px;color:var(--mut);display:block;margin-bottom:4px}
 input,button{font:inherit} input[type=text],input[type=number]{background:#0f1115;border:1px solid var(--line);
   color:var(--fg);border-radius:8px;padding:8px 10px}
 button{background:#2563eb;border:0;color:#fff;border-radius:8px;padding:8px 16px;cursor:pointer;font-weight:600}
 button:disabled{opacity:.5;cursor:not-allowed} button.sec{background:#2a2f3a}
 .row{display:flex;gap:12px;align-items:flex-end;flex-wrap:wrap}
 .ops{max-height:260px;overflow:auto;border:1px solid var(--line);border-radius:8px;margin-top:10px}
 .op{display:flex;gap:10px;padding:7px 12px;border-bottom:1px solid #222733;align-items:center}
 .op:hover{background:#1c2230} .op code{color:#60a5fa}
 .kpis{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:12px}
 .kpi{background:#0f1115;border:1px solid var(--line);border-radius:10px;padding:12px 18px;min-width:92px}
 .kpi .n{font-size:22px;font-weight:700}.kpi .l{color:var(--mut);font-size:12px}
 .high .n{color:#f87171}.med .n{color:#fbbf24}.low .n{color:#60a5fa}
 table{width:100%;border-collapse:collapse;font-size:13px}
 th,td{padding:8px 10px;text-align:left;border-bottom:1px solid #222733;vertical-align:top}
 th{color:var(--mut);background:#1c2230;position:sticky;top:0}
 .sev{padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700;white-space:nowrap}
 .sv-high{background:#3a1d1d;color:#f87171}.sv-med{background:#3a2f16;color:#fbbf24}
 .sv-low{background:#1d2a3a;color:#60a5fa}.sv-info{background:#2a2f3a;color:#9aa4b8}
 .host{font-weight:600}.st,.reasons{color:#aeb6c7;font-size:12px}.st{font-family:ui-monospace,monospace}
 #log{background:#0b0d11;border:1px solid var(--line);border-radius:8px;padding:10px 12px;font-family:ui-monospace,monospace;
   font-size:12px;white-space:pre-wrap;max-height:220px;overflow:auto;color:#aeb6c7}
 .warn{background:#2a1d1d;border:1px solid #533;color:#f8b4b4;padding:8px 12px;border-radius:8px;font-size:12px;margin-top:10px}
 a{color:#60a5fa}
</style></head><body>
<header><h1>telco-asm-recon · Web Panel</h1>
<div class="mut">Pasif OSINT / saldırı yüzeyi keşfi · yalnız yetkili hedeflerde kullanın</div></header>
<main>
 <div class="panel">
  <div class="row">
   <div><label>Ülke adı veya 2-harf ISO kodu</label>
    <input type="text" id="country" placeholder="TR, FR, KW, DE…" style="width:220px"></div>
   <button id="btnOps">Operatörleri getir</button>
   <div><label>Subdomain limiti</label><input type="number" id="maxSubs" value="300" style="width:110px"></div>
   <label style="display:flex;gap:6px;align-items:center;margin:0"><input type="checkbox" id="probe" checked> HTTP canlılık + TLS</label>
  </div>
  <div id="opsWrap" style="display:none">
   <div class="row" style="margin-top:12px">
    <button class="sec" id="selAll">Tümünü seç</button>
    <button class="sec" id="selNone">Temizle</button>
    <span class="mut" id="opCount"></span>
   </div>
   <div class="ops" id="ops"></div>
   <div class="row" style="margin-top:12px"><button id="btnScan">Taramayı başlat</button></div>
  </div>
  <div class="warn">⚠ Bu araç yalnız keşif yapar (exploit/DoS yok). Yalnızca sahibi olduğunuz ya da
   yazılı pentest kapsamındaki varlıklarda çalıştırın; bulguları sorumlu ifşa ile iletin.</div>
 </div>

 <div class="panel" id="runPanel" style="display:none">
  <div class="row" style="justify-content:space-between;align-items:center;margin-bottom:8px">
   <div id="status" class="mut"></div>
   <button id="btnStop" class="sec" style="background:#7f1d1d">Durdur</button>
  </div>
  <div id="log"></div>
 </div>

 <div class="panel" id="resPanel" style="display:none">
  <div class="kpis" id="kpis"></div>
  <div id="files" class="mut" style="margin-bottom:10px"></div>
  <div style="max-height:460px;overflow:auto"><table id="tbl">
   <thead><tr><th>Skor</th><th>Önem</th><th>Host</th><th>Durum</th><th>IP / Sınıf</th><th>Gerekçe</th></tr></thead>
   <tbody></tbody></table></div>
 </div>
</main>
<script>
const $=s=>document.querySelector(s);
let OPS=[], CURJOB=null;
const esc=s=>(s==null?'':String(s)).replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));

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
        <span class="mut">${esc(o.website||'')}</span>`;
      box.appendChild(row);
    });
    $('#opCount').textContent=OPS.length+' operatör';
    $('#opsWrap').style.display= OPS.length?'block':'none';
    if(!OPS.length) $('#ops').innerHTML='<div class="op mut">Operatör bulunamadı.</div>';
  }finally{ $('#btnOps').disabled=false; $('#btnOps').textContent='Operatörleri getir'; }
};
$('#selAll').onclick=()=>document.querySelectorAll('#ops input').forEach(c=>c.checked=true);
$('#selNone').onclick=()=>document.querySelectorAll('#ops input').forEach(c=>c.checked=false);

$('#btnScan').onclick=async()=>{
  const chosen=[...document.querySelectorAll('#ops input:checked')].map(c=>OPS[+c.dataset.i]);
  if(!chosen.length){alert('En az bir operatör seçin');return;}
  $('#btnScan').disabled=true;
  $('#runPanel').style.display='block'; $('#resPanel').style.display='none';
  $('#log').textContent=''; $('#status').textContent='Tarama başlatılıyor…';
  const body={operators:chosen,label:$('#country').value.trim()||'tarama',
    max_subs:+$('#maxSubs').value||300, probe:$('#probe').checked};
  const r=await fetch('/api/scan',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  const d=await r.json();
  if(d.error){$('#status').textContent='Hata: '+d.error;$('#btnScan').disabled=false;return;}
  CURJOB=d.job_id; $('#btnStop').disabled=false; $('#btnStop').textContent='Durdur';
  poll(d.job_id);
};

$('#btnStop').onclick=async()=>{
  if(!CURJOB)return;
  $('#btnStop').disabled=true; $('#btnStop').textContent='Durduruluyor…';
  await fetch('/api/cancel',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({id:CURJOB})});
};

async function poll(jid){
  const r=await fetch('/api/job?id='+jid); const d=await r.json();
  $('#log').textContent=(d.log||[]).join('\n'); $('#log').scrollTop=1e9;
  $('#status').textContent='Durum: '+d.status;
  if(d.status==='done'||d.status==='cancelled'){
    if(d.status==='cancelled') $('#status').textContent='Durum: iptal edildi (kısmi sonuç)';
    if(d.result) render(d.result);
    $('#btnScan').disabled=false; $('#btnStop').disabled=true; CURJOB=null; return;
  }
  if(d.status==='error'){ $('#status').textContent='Hata: '+(d.error||'bilinmiyor');
    $('#btnScan').disabled=false; $('#btnStop').disabled=true; CURJOB=null; return; }
  setTimeout(()=>poll(jid),1500);
}

function render(res){
  const c=res.counts;
  $('#kpis').innerHTML=`
    <div class="kpi high"><div class="n">${c.high}</div><div class="l">YÜKSEK</div></div>
    <div class="kpi med"><div class="n">${c.med}</div><div class="l">ORTA</div></div>
    <div class="kpi low"><div class="n">${c.low}</div><div class="l">DÜŞÜK</div></div>
    <div class="kpi"><div class="n">${c.total}</div><div class="l">Toplam varlık</div></div>`;
  const names=Object.values(res.files||{});
  if(names.length){
    $('#files').innerHTML='İndir: '+Object.entries(res.files).map(([k,v])=>
      `<a href="/api/file?name=${encodeURIComponent(v)}" target="_blank">${k.toUpperCase()}</a>`).join(' · ')
      +' &nbsp;·&nbsp; <button id="btnDel" class="sec" style="background:#7f1d1d;padding:4px 10px">Sonuçları sil</button>';
    $('#btnDel').onclick=async()=>{
      if(!confirm('Bu taramanın çıktı dosyaları diskten silinsin mi?\n'+names.join('\n')))return;
      $('#btnDel').disabled=true; $('#btnDel').textContent='Siliniyor…';
      const r=await fetch('/api/delete',{method:'POST',headers:{'Content-Type':'application/json'},
        body:JSON.stringify({names})});
      const d=await r.json();
      $('#files').innerHTML='<span class="mut">Silindi: '+(d.deleted||[]).join(', ')
        +((d.errors&&d.errors.length)?' · silinemeyen: '+d.errors.join(', '):'')+'</span>';
    };
  } else {
    $('#files').innerHTML='<span class="mut">Dosya yazılmadı (iptal edilmiş olabilir).</span>';
  }
  const tb=$('#tbl tbody'); tb.innerHTML='';
  (res.assets||[]).forEach(a=>{
    const r=a.risk||{}, L=a.live||{}, hs=(L.https||{}).status, ht=(L.http||{}).status;
    const css={'YÜKSEK':'sv-high','ORTA':'sv-med','DÜŞÜK':'sv-low'}[r.severity]||'sv-info';
    const tr=document.createElement('tr');
    tr.innerHTML=`<td><b>${r.score||0}</b></td>
     <td><span class="sev ${css}">${esc(r.severity||'-')}</span></td>
     <td class="host">${esc(a.host)}</td>
     <td class="st">HTTPS:${esc(hs)} HTTP:${esc(ht)}</td>
     <td class="st">${esc((a.resolved_ips||[]).join(', ')||'-')} [${esc(a.classification||'-')}]</td>
     <td class="reasons">${esc((r.reasons||[]).join(' · ')||'-')}</td>`;
    tb.appendChild(tr);
  });
  $('#resPanel').style.display='block';
}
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
