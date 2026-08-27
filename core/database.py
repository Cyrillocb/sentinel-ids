"""
core/database.py
Persistance des alertes et événements dans SQLite (base 'alertes' + 'événements'
du modèle IDS : profils / signatures / alertes). Zéro dépendance externe.
"""
from __future__ import annotations
import json
import sqlite3
import threading
from typing import Any

from core.models import Alert

_SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id           TEXT PRIMARY KEY,
    timestamp    TEXT NOT NULL,
    source       TEXT NOT NULL,
    sensor_id    TEXT NOT NULL,
    method       TEXT NOT NULL,
    category     TEXT NOT NULL,
    severity     TEXT NOT NULL,
    message      TEXT NOT NULL,
    src_ip       TEXT,
    dst_ip       TEXT,
    src_port     INTEGER,
    dst_port     INTEGER,
    protocol     TEXT,
    signature_id TEXT,
    anomaly_score REAL,
    confidence   REAL,
    context      TEXT
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts  ON alerts(timestamp);
CREATE INDEX IF NOT EXISTS idx_alerts_cat ON alerts(category);
CREATE INDEX IF NOT EXISTS idx_alerts_src ON alerts(src_ip);
"""


class Database:
    def __init__(self, path: str = "ids.db"):
        self.path = path
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    def insert_alert(self, alert: Alert) -> None:
        d = alert.to_dict()
        with self._lock:
            self._conn.execute(
                """INSERT OR REPLACE INTO alerts
                (id,timestamp,source,sensor_id,method,category,severity,message,
                 src_ip,dst_ip,src_port,dst_port,protocol,signature_id,
                 anomaly_score,confidence,context)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (d["id"], d["timestamp"], d["source"], d["sensor_id"], d["method"],
                 d["category"], d["severity"], d["message"], d["src_ip"], d["dst_ip"],
                 d["src_port"], d["dst_port"], d["protocol"], d["signature_id"],
                 d["anomaly_score"], d["confidence"], json.dumps(d["context"])),
            )
            self._conn.commit()

    def recent_alerts(self, limit: int = 200) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM alerts ORDER BY timestamp DESC LIMIT ?", (limit,)
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["context"] = json.loads(d["context"]) if d["context"] else {}
            out.append(d)
        return out

    def stats(self) -> dict[str, Any]:
        with self._lock:
            total = self._conn.execute("SELECT COUNT(*) c FROM alerts").fetchone()["c"]
            by_sev = {r["severity"]: r["c"] for r in self._conn.execute(
                "SELECT severity, COUNT(*) c FROM alerts GROUP BY severity")}
            by_cat = {r["category"]: r["c"] for r in self._conn.execute(
                "SELECT category, COUNT(*) c FROM alerts GROUP BY category")}
            by_method = {r["method"]: r["c"] for r in self._conn.execute(
                "SELECT method, COUNT(*) c FROM alerts GROUP BY method")}
            by_source = {r["source"]: r["c"] for r in self._conn.execute(
                "SELECT source, COUNT(*) c FROM alerts GROUP BY source")}
        return {"total": total, "by_severity": by_sev, "by_category": by_cat,
                "by_method": by_method, "by_source": by_source}
