"""
Varlık envanteri — SQLite tabanlı kalıcı ASM deposu.

Her tarama diske düz dosya yazar; envanter ise taramalar ARASI kalıcılık sağlar:
her host'un ilk/son görülme zamanı, son önem/skor durumu ve bir DEĞİŞİKLİK
GÜNLÜĞÜ (yeni varlık, önem artışı, yeni canlı, yeni TLS hatası, kaybolan varlık).
Böylece "bu host ne zaman ortaya çıktı?" ve "dün neyin önemi arttı?" soruları
yanıtlanabilir — sürekli izlemenin (monitor.py) çekirdeği budur.

Diff mantığı recon_diff.diff() ile paylaşılır (tek kaynak). Fonksiyonlar bir
sqlite3 bağlantısı alır → `:memory:` ile ağsız birim testi kolay.

Envanter hedef (label) bazında tutulur: aynı host farklı taramalarda (ülke/
operatör kümesi) ayrı izlenebilir.
"""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from findings import detect, registrable_domain, security_contacts
from recon_diff import SEV_RANK, diff

DEFAULT_DB = "asm_inventory.db"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    label       TEXT NOT NULL,
    ts          TEXT NOT NULL,
    total       INTEGER NOT NULL DEFAULT 0,
    high        INTEGER NOT NULL DEFAULT 0,
    med         INTEGER NOT NULL DEFAULT 0,
    low         INTEGER NOT NULL DEFAULT 0,
    added       INTEGER NOT NULL DEFAULT 0,
    escalated   INTEGER NOT NULL DEFAULT 0,
    params      TEXT
);
CREATE TABLE IF NOT EXISTS assets (
    label           TEXT NOT NULL,
    host            TEXT NOT NULL,
    operator        TEXT,
    asn             TEXT,
    classification  TEXT,
    severity        TEXT,
    score           INTEGER NOT NULL DEFAULT 0,
    live            INTEGER NOT NULL DEFAULT 0,
    first_seen      TEXT NOT NULL,
    last_seen       TEXT NOT NULL,
    last_scan_id    INTEGER,
    present         INTEGER NOT NULL DEFAULT 1,
    camara_source   TEXT NOT NULL DEFAULT '',
    camara_families TEXT NOT NULL DEFAULT '',
    data            TEXT,
    PRIMARY KEY (label, host)
);
CREATE TABLE IF NOT EXISTS events (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id   INTEGER,
    label     TEXT NOT NULL,
    ts        TEXT NOT NULL,
    host      TEXT NOT NULL,
    type      TEXT NOT NULL,
    detail    TEXT
);
CREATE INDEX IF NOT EXISTS ix_events_label_ts ON events (label, ts);
CREATE INDEX IF NOT EXISTS ix_assets_label ON assets (label);
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def connect(db_path: str = DEFAULT_DB) -> sqlite3.Connection:
    """Bağlantı açar, şemayı (yoksa) oluşturur. `:memory:` test için uygundur.

    Eşzamanlılık: panel (ThreadingHTTPServer) aynı anda yazar (tarama) + okur
    (/api/inventory). WAL çoklu-okuyucu/tek-yazar sağlar; busy_timeout kilit
    anında hemen hata vermek yerine bekler → `database is locked` önlenir.
    """
    conn = sqlite3.connect(db_path, timeout=5.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    # :memory: WAL'ı desteklemez/anlamsızdır; dosya DB'lerde aç.
    if db_path != ":memory:":
        try:
            conn.execute("PRAGMA journal_mode=WAL")
        except sqlite3.OperationalError:  # pragma: no cover
            pass
    conn.execute("PRAGMA busy_timeout=5000")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.executescript(_SCHEMA)
    _migrate(conn)
    conn.commit()
    return conn


def _migrate(conn: sqlite3.Connection) -> None:
    """Eski DB'lere eksik sütunları ekler (geriye uyumlu, varsayılanlı)."""
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(assets)").fetchall()}
    if "miss_count" not in cols:
        conn.execute("ALTER TABLE assets ADD COLUMN miss_count INTEGER NOT NULL DEFAULT 0")
    if "status" not in cols:
        conn.execute("ALTER TABLE assets ADD COLUMN status TEXT NOT NULL DEFAULT 'active'")
    if "camara_source" not in cols:
        conn.execute("ALTER TABLE assets ADD COLUMN camara_source TEXT NOT NULL DEFAULT ''")
    if "camara_families" not in cols:
        conn.execute("ALTER TABLE assets ADD COLUMN camara_families TEXT NOT NULL DEFAULT ''")


def _sev(a: dict) -> str:
    return (a.get("risk") or {}).get("severity", "BİLGİ")


def _score(a: dict) -> int:
    return (a.get("risk") or {}).get("score", 0)


def _is_live(a: dict) -> bool:
    live = a.get("live") or {}
    return isinstance((live.get("https") or {}).get("status"), int) or \
           isinstance((live.get("http") or {}).get("status"), int)


def _prev_assets(conn: sqlite3.Connection, label: str) -> dict[str, dict]:
    """
    Diff için "önceki durum": henüz KAYBOLMUŞ (gone) sayılmayan varlıklar
    (active + stale). Böylece geçici kaynak kesintisiyle 'stale' olan bir host
    tekrar görülünce YANLIŞLIKLA "yeni" sayılmaz (churn önleme).
    """
    rows = conn.execute(
        "SELECT host, data FROM assets WHERE label=? AND status != 'gone'", (label,)
    ).fetchall()
    out: dict[str, dict] = {}
    for r in rows:
        try:
            out[r["host"]] = json.loads(r["data"]) if r["data"] else {"host": r["host"]}
        except (json.JSONDecodeError, TypeError):
            out[r["host"]] = {"host": r["host"]}
    return out


def _grace_misses(explicit: int | None) -> int:
    if explicit is not None:
        return max(1, int(explicit))
    from recon_config import CONFIG
    return max(1, int(CONFIG.get("monitor", {}).get("churn_grace_misses", 2)))


def record_scan(conn: sqlite3.Connection, label: str, slim_assets: list[dict],
                params: dict | None = None, grace_misses: int | None = None) -> dict:
    """
    Yeni bir taramayı envantere işler ve önceki duruma göre diff döndürür.

    Churn önleme (grace period): bir turda görülmeyen host hemen "kayboldu"
    sayılmaz; ardışık `grace_misses` tur (varsayılan config monitor.churn_grace_misses=2)
    görülmezse 'gone' olur ve `removed` olayı yazılır. Arada 'stale' kalır
    (present=1, hâlâ listelenir). Böylece pasif kaynak kesintileri sahte
    "kaybolan/yeniden-yeni" alarmı üretmez.

    Döner: {"scan_id": int, "diff": <recon_diff.diff çıktısı; removed = gerçekten
    'gone' olanlar>}. diff, notify_diff(...) ile aynı şekilde kullanılır.
    """
    ts = _now()
    thr = _grace_misses(grace_misses)
    old = _prev_assets(conn, label)
    new = {a["host"]: a for a in slim_assets if a.get("host")}
    d = diff(old, new)  # added/escalated/newly_live/new_tls_err doğru; removed = aday

    total = len(new)
    high = sum(1 for a in new.values() if _sev(a) == "YÜKSEK")
    med = sum(1 for a in new.values() if _sev(a) == "ORTA")
    low = sum(1 for a in new.values() if _sev(a) == "DÜŞÜK")

    cur = conn.execute(
        "INSERT INTO scans (label, ts, total, high, med, low, added, escalated, params) "
        "VALUES (?,?,?,?,?,?,?,?,?)",
        (label, ts, total, high, med, low, d["counts"]["added"], d["counts"]["escalated"],
         json.dumps(params or {}, ensure_ascii=False)),
    )
    scan_id = cur.lastrowid

    # Görülen host'lar: active, miss_count sıfır, present=1.
    for host, a in new.items():
        sev, sc, live = _sev(a), _score(a), 1 if _is_live(a) else 0
        cam = a.get("camara") or {}
        cam_src = cam.get("source") or ""
        cam_fams = ";".join(cam.get("families") or [])
        data = json.dumps(a, ensure_ascii=False)
        row = conn.execute(
            "SELECT first_seen FROM assets WHERE label=? AND host=?", (label, host)
        ).fetchone()
        if row:
            conn.execute(
                "UPDATE assets SET operator=?, asn=?, classification=?, severity=?, "
                "score=?, live=?, last_seen=?, last_scan_id=?, present=1, "
                "miss_count=0, status='active', camara_source=?, camara_families=?, "
                "data=? WHERE label=? AND host=?",
                (a.get("operator"), str(a.get("asn") or ""), a.get("classification"),
                 sev, sc, live, ts, scan_id, cam_src, cam_fams, data, label, host),
            )
        else:
            conn.execute(
                "INSERT INTO assets (label, host, operator, asn, classification, severity, "
                "score, live, first_seen, last_seen, last_scan_id, present, "
                "miss_count, status, camara_source, camara_families, data) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,1,0,'active',?,?,?)",
                (label, host, a.get("operator"), str(a.get("asn") or ""),
                 a.get("classification"), sev, sc, live, ts, ts, scan_id, cam_src, cam_fams, data),
            )

    # Görülmeyen (eski) host'lar: grace sayacı. Eşiği geçerse 'gone'.
    truly_gone: list[dict] = []
    for host in set(old) - set(new):
        r = conn.execute("SELECT miss_count FROM assets WHERE label=? AND host=?",
                         (label, host)).fetchone()
        miss = (r["miss_count"] if r else 0) + 1
        if miss >= thr:
            conn.execute("UPDATE assets SET present=0, miss_count=?, status='gone' "
                         "WHERE label=? AND host=?", (miss, label, host))
            truly_gone.append(old.get(host, {"host": host}))
        else:
            conn.execute("UPDATE assets SET present=1, miss_count=?, status='stale' "
                         "WHERE label=? AND host=?", (miss, label, host))

    # Değişiklik günlüğü (kalıcı)
    def _ev(host: str, typ: str, detail: str = ""):
        conn.execute(
            "INSERT INTO events (scan_id, label, ts, host, type, detail) VALUES (?,?,?,?,?,?)",
            (scan_id, label, ts, host, typ, detail),
        )

    for a in d["added"]:
        _ev(a.get("host", "?"), "new", f"{_sev(a)} {_score(a)}")
    for e in d["escalated"]:
        _ev(e["host"], "escalated", f"{e['from']}→{e['to']} ({e.get('score_from',0)}→{e.get('score_to',0)})")
    for a in d["newly_live"]:
        _ev(a.get("host", "?"), "newly_live", "")
    for e in d["new_tls_err"]:
        _ev(e["host"], "new_tls_err", (e.get("error") or "")[:120])
    for a in truly_gone:
        _ev(a.get("host", "?"), "removed", f"{thr} tur görülmedi")

    # diff.removed'ı gerçek 'gone' listesiyle değiştir (grace sonrası).
    d["removed"] = truly_gone
    d["counts"]["removed"] = len(truly_gone)

    conn.commit()
    return {"scan_id": scan_id, "diff": d}


# --------------------------------------------------------------------------- #
# Sorgular (CLI / panel / rapor)
# --------------------------------------------------------------------------- #
def list_scans(conn: sqlite3.Connection, label: str | None = None, limit: int = 50) -> list[dict]:
    q = "SELECT * FROM scans"
    args: tuple = ()
    if label:
        q += " WHERE label=?"
        args = (label,)
    q += " ORDER BY id DESC LIMIT ?"
    return [dict(r) for r in conn.execute(q, args + (limit,)).fetchall()]


def list_assets(conn: sqlite3.Connection, label: str | None = None,
                present_only: bool = True, min_severity: str | None = None,
                limit: int = 1000) -> list[dict]:
    q = "SELECT label,host,operator,asn,classification,severity,score,live," \
        "first_seen,last_seen,present,status,miss_count,camara_source,camara_families FROM assets"
    conds, args = [], []
    if label:
        conds.append("label=?"); args.append(label)
    if present_only:
        conds.append("present=1")
    if conds:
        q += " WHERE " + " AND ".join(conds)
    q += " ORDER BY score DESC, host LIMIT ?"
    rows = [dict(r) for r in conn.execute(q, (*args, limit)).fetchall()]
    if min_severity:
        floor = SEV_RANK.get(min_severity, 0)
        rows = [r for r in rows if SEV_RANK.get(r["severity"], 0) >= floor]
    return rows


def list_findings(conn: sqlite3.Connection, label: str | None = None) -> list[dict]:
    """Mevcut varlıkların kayıtlı yanıtlarından türetilen güvenlik bulguları."""
    return [f for a in _present_assets(conn, label) for f in _asset_findings(a)]


def _present_assets(conn: sqlite3.Connection, label: str | None = None) -> list[dict]:
    where, args = (" AND label=?", (label,)) if label else ("", ())
    out = []
    for r in conn.execute(f"SELECT label, last_seen, data FROM assets WHERE present=1{where} "
                          "ORDER BY label, host", args):
        a = json.loads(r["data"] or "{}")
        if a.get("host"):
            out.append({**a, "label": r["label"], "seen": r["last_seen"]})
    return out


def _asset_findings(a: dict) -> list[dict]:
    return [{**f, "host": a["host"], "label": a["label"], "seen": a["seen"],
             "operator": a.get("operator") or "", "domain": registrable_domain(a["host"])}
            for f in detect(a)]


def notice_groups(conn: sqlite3.Connection, wanted: set[tuple[str, str, str]]) -> list[dict]:
    """
    Seçili (label, host, kind) bulgularını kurum (operatör + alan adı) bazında toplar.
    Bulgular DB'den yeniden türetilir; bir kurumun bulgusu başkasının taslağına girmez.
    """
    groups: dict[tuple[str, str], dict] = {}
    assets = _present_assets(conn)
    for a in assets:
        for f in _asset_findings(a):
            if (f["label"], f["host"], f["kind"]) not in wanted:
                continue
            g = groups.setdefault((f["operator"], f["domain"]), {
                "operator": f["operator"], "domain": f["domain"], "items": [], "contacts": [],
                "ip": None})
            if not any(x["host"] == f["host"] and x["kind"] == f["kind"] for x in g["items"]):
                g["items"].append(f)
            if not g["ip"] and a.get("classification") in ("ANA-ASN", "GRUP-ASN"):
                g["ip"] = next(iter(a.get("resolved_ips") or []), None)
    # security.txt: aynı alan adındaki herhangi bir host'tan gelebilir
    for a in assets:
        for g in groups.values():
            if registrable_domain(a["host"]) == g["domain"]:
                for c in security_contacts(a):
                    if c["value"] not in {x["value"] for x in g["contacts"]}:
                        g["contacts"].append(c)
    return list(groups.values())


def recent_events(conn: sqlite3.Connection, label: str | None = None,
                  types: list[str] | None = None, limit: int = 200) -> list[dict]:
    q = "SELECT * FROM events"
    conds, args = [], []
    if label:
        conds.append("label=?"); args.append(label)
    if types:
        conds.append("type IN (%s)" % ",".join("?" * len(types))); args += types
    if conds:
        q += " WHERE " + " AND ".join(conds)
    q += " ORDER BY id DESC LIMIT ?"
    return [dict(r) for r in conn.execute(q, (*args, limit)).fetchall()]


def prune_events(conn: sqlite3.Connection, days: int = 0) -> int:
    """
    `days`'ten eski değişiklik olaylarını siler (retention). 0 = sınırsız (silme yok).
    Silinen satır sayısını döndürür. Varlık kaydı (assets) KORUNUR — yalnız olay
    günlüğü (events) budanır.
    """
    if not days or days <= 0:
        return 0
    from datetime import timedelta
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")
    cur = conn.execute("DELETE FROM events WHERE ts < ?", (cutoff,))
    conn.commit()
    return cur.rowcount


def backup(db_path: str, keep: int = 3) -> str:
    """Silme öncesi tutarlı yedek (WAL dahil) alır; yalnız son `keep` yedeği tutar."""
    src_path = Path(db_path)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    dst_path = src_path.with_name(f"{src_path.stem}.yedek-{stamp}.db")
    src, dst = sqlite3.connect(db_path, timeout=5.0), sqlite3.connect(dst_path)
    try:
        src.backup(dst)
        dst.execute("PRAGMA journal_mode=DELETE")  # tek dosya kalsın (-wal/-shm yok)
    finally:
        dst.close()
        src.close()
    for old in sorted(src_path.parent.glob(f"{src_path.stem}.yedek-*.db"))[:-keep]:
        old.unlink()
    return dst_path.name


def delete_assets(conn: sqlite3.Connection, items: list[tuple[str, str]]) -> int:
    """Seçili (label, host) varlıklarını ve olaylarını siler; silinen varlık sayısı döner."""
    with conn:  # tek işlem: ya hepsi ya hiçbiri
        n = sum(conn.execute("DELETE FROM assets WHERE label=? AND host=?", it).rowcount
                for it in items)
        conn.executemany("DELETE FROM events WHERE label=? AND host=?", items)
    return n


def delete_label(conn: sqlite3.Connection, label: str) -> dict:
    """Bir hedefin tüm varlık, tarama ve olay kayıtlarını siler."""
    with conn:
        return {t: conn.execute(f"DELETE FROM {t} WHERE label=?", (label,)).rowcount
                for t in ("assets", "scans", "events")}


def stats(conn: sqlite3.Connection, label: str | None = None) -> dict:
    """Envanter özeti: toplam host, canlı, önem dağılımı, tarama sayısı."""
    where, args = ("WHERE label=?", (label,)) if label else ("", ())
    a = conn.execute(
        f"SELECT COUNT(*) n, SUM(present) present, SUM(live) live, "
        f"SUM(CASE WHEN severity='YÜKSEK' THEN 1 ELSE 0 END) high, "
        f"SUM(CASE WHEN severity='ORTA' THEN 1 ELSE 0 END) med, "
        f"SUM(CASE WHEN camara_source='corroborated' THEN 1 ELSE 0 END) cam_corr, "
        f"SUM(CASE WHEN camara_source='live_observed' THEN 1 ELSE 0 END) cam_live, "
        f"SUM(CASE WHEN camara_source='archive_only' THEN 1 ELSE 0 END) cam_arch "
        f"FROM assets {where}", args).fetchone()
    scans = conn.execute(
        f"SELECT COUNT(*) n FROM scans {where}", args).fetchone()["n"]
    return {"assets": a["n"] or 0, "present": a["present"] or 0, "live": a["live"] or 0,
            "high": a["high"] or 0, "med": a["med"] or 0, "scans": scans,
            "cam_corroborated": a["cam_corr"] or 0, "cam_live_observed": a["cam_live"] or 0,
            "cam_archive_only": a["cam_arch"] or 0}
