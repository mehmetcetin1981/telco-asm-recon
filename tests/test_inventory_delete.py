"""Envanter silme: seçili / hedef bazlı, yedekli — geçici DB, yalnız yerel HTTP."""
import json
import sqlite3
import threading
import urllib.error
import urllib.request

import pytest

import inventory
import webpanel
from test_inventory import _asset


@pytest.fixture
def db(tmp_path, monkeypatch):
    path = str(tmp_path / "t.db")
    c = inventory.connect(path)
    inventory.record_scan(c, "GR", [_asset("a.gr"), _asset("b.gr")])
    inventory.record_scan(c, "nl", [_asset("a.gr"), _asset("c.nl")])  # aynı host, farklı hedef
    c.close()
    monkeypatch.setattr(webpanel, "DB_PATH", path)
    srv = webpanel.ThreadingHTTPServer(("127.0.0.1", 0), webpanel.Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    def post(body):
        req = urllib.request.Request(f"http://127.0.0.1:{srv.server_address[1]}/api/inventory/delete",
                                     data=json.dumps(body).encode(), method="POST")
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=5) as r:
                return r.status, json.load(r)
        except urllib.error.HTTPError as e:
            return e.code, json.load(e)
    yield path, post, tmp_path
    srv.shutdown()
    srv.server_close()


def _rows(path, table):
    c = sqlite3.connect(path)
    try:
        col = "label" if table == "scans" else "label||':'||host"
        return sorted(r[0] for r in c.execute(f"SELECT {col} FROM {table}"))
    finally:
        c.close()


def test_delete_selected_only(db):
    path, post, tmp = db
    code, d = post({"assets": [{"label": "GR", "host": "a.gr"}]})
    assert code == 200 and d["deleted"] == 1
    assert _rows(path, "assets") == _rows(path, "events") == ["GR:b.gr", "nl:a.gr", "nl:c.nl"]
    assert _rows(path, "scans") == ["GR", "nl"]
    assert len(_rows(str(tmp / d["backup"]), "assets")) == 4  # yedek silme öncesi hali


def test_delete_label(db):
    path, post, _ = db
    assert post({"label": "nl"})[1]["deleted"] == 2
    for t in ("assets", "events"):
        assert _rows(path, t) == ["GR:a.gr", "GR:b.gr"]
    assert _rows(path, "scans") == ["GR"]


@pytest.mark.parametrize("body", [{}, {"label": ""}, {"assets": []}, {"assets": [{"host": "a.gr"}]},
                                  {"label": "GR", "assets": [{"label": "nl", "host": "c.nl"}]},
                                  {"assets": [{"label": 1, "host": "x"}]}, [], {"label": 5}])
def test_invalid_body_deletes_nothing(db, body):
    path, post, tmp = db
    assert post(body)[0] == 400
    assert len(_rows(path, "assets")) == 4 and not list(tmp.glob("*.yedek-*"))


def test_backup_failure_blocks_delete(db, monkeypatch):
    path, post, _ = db

    def boom(*a):
        raise OSError("disk dolu")
    monkeypatch.setattr(inventory, "backup", boom)
    assert post({"label": "GR"})[0] == 500
    assert len(_rows(path, "assets")) == 4


def test_only_last_backups_kept(db):
    path, _, tmp = db
    names = [inventory.backup(path) for _ in range(5)]
    assert sorted(p.name for p in tmp.glob("*.yedek-*.db")) == names[-3:]
