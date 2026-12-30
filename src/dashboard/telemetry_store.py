"""SQLite-backed real-time telemetry store for detections, mitigations, and controller events."""

from __future__ import annotations

import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from src.config import TELEMETRY_DB_PATH


class TelemetryStore:
    """Thread-safe SQLite store shared by inference, mitigation client, and live dashboard."""

    def __init__(self, db_path: Path = TELEMETRY_DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=15.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS detections (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    src_ip TEXT NOT NULL,
                    dst_ip TEXT NOT NULL,
                    src_port INTEGER NOT NULL,
                    dst_port INTEGER NOT NULL,
                    protocol TEXT NOT NULL,
                    predicted_class TEXT NOT NULL,
                    is_malicious INTEGER NOT NULL,
                    confidence REAL NOT NULL,
                    inference_latency_ms REAL NOT NULL,
                    mitigation_status TEXT NOT NULL,
                    mitigation_latency_ms REAL DEFAULT 0.0
                );

                CREATE TABLE IF NOT EXISTS mitigations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    src_ip TEXT NOT NULL,
                    dst_ip TEXT NOT NULL,
                    protocol TEXT NOT NULL,
                    dst_port INTEGER NOT NULL,
                    attack_category TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    action TEXT NOT NULL,
                    status TEXT NOT NULL,
                    response_time_ms REAL NOT NULL,
                    details TEXT
                );

                CREATE TABLE IF NOT EXISTS controller_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    source TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    message TEXT NOT NULL
                );
                """
            )

    def record_detection(self, record: Dict[str, Any]) -> int:
        ts = record.get("timestamp") or datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO detections (
                    timestamp, src_ip, dst_ip, src_port, dst_port, protocol,
                    predicted_class, is_malicious, confidence, inference_latency_ms,
                    mitigation_status, mitigation_latency_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    str(record["src_ip"]),
                    str(record["dst_ip"]),
                    int(record.get("src_port", 0)),
                    int(record.get("dst_port", 0)),
                    str(record.get("protocol", "TCP")),
                    str(record["predicted_class"]),
                    int(bool(record["is_malicious"])),
                    float(record["confidence"]),
                    float(record.get("inference_latency_ms", 0.0)),
                    str(record.get("mitigation_status", "not_required")),
                    float(record.get("mitigation_latency_ms", 0.0)),
                ),
            )
            return int(cur.lastrowid)

    def record_mitigation(self, record: Dict[str, Any]) -> int:
        ts = record.get("timestamp") or datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO mitigations (
                    timestamp, src_ip, dst_ip, protocol, dst_port,
                    attack_category, confidence, action, status, response_time_ms, details
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    str(record["src_ip"]),
                    str(record["dst_ip"]),
                    str(record.get("protocol", "TCP")),
                    int(record.get("dst_port", 0)),
                    str(record.get("attack_category", "Unknown")),
                    float(record.get("confidence", 0.0)),
                    str(record.get("action", "DROP")),
                    str(record["status"]),
                    float(record.get("response_time_ms", 0.0)),
                    str(record.get("details", "")),
                ),
            )
            return int(cur.lastrowid)

    def record_controller_event(self, source: str, event_type: str, message: str) -> None:
        ts = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO controller_events (timestamp, source, event_type, message) VALUES (?, ?, ?, ?)",
                (ts, source, event_type, message),
            )

    def get_recent_detections(self, limit: int = 50, malicious_only: bool = False) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            if malicious_only:
                rows = conn.execute(
                    "SELECT * FROM detections WHERE is_malicious = 1 ORDER BY id DESC LIMIT ?", (limit,)
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM detections ORDER BY id DESC LIMIT ?", (limit,)
                ).fetchall()
            return [dict(r) for r in rows]

    def get_recent_mitigations(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM mitigations ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    def get_recent_events(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM controller_events ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    def clear_all(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                DELETE FROM detections;
                DELETE FROM mitigations;
                DELETE FROM controller_events;
                """
            )

    def get_summary_stats(self) -> Dict[str, Any]:
        with self._lock, self._connect() as conn:
            total = conn.execute("SELECT COUNT(*) FROM detections").fetchone()[0]
            malicious = conn.execute("SELECT COUNT(*) FROM detections WHERE is_malicious = 1").fetchone()[0]
            normal = total - malicious
            avg_inf = conn.execute("SELECT COALESCE(AVG(inference_latency_ms), 0.0) FROM detections").fetchone()[0]
            mit_ok = conn.execute(
                "SELECT COUNT(*) FROM mitigations WHERE status IN ('blocked', 'already_blocked')"
            ).fetchone()[0]
            mit_fail = conn.execute(
                "SELECT COUNT(*) FROM mitigations WHERE status IN ('failed', 'rejected')"
            ).fetchone()[0]
            avg_mit = conn.execute("SELECT COALESCE(AVG(response_time_ms), 0.0) FROM mitigations").fetchone()[0]
            class_rows = conn.execute(
                "SELECT predicted_class, COUNT(*) as cnt FROM detections GROUP BY predicted_class ORDER BY cnt DESC"
            ).fetchall()
            return {
                "total_flows_analyzed": int(total),
                "normal_flows": int(normal),
                "malicious_flows": int(malicious),
                "avg_inference_latency_ms": round(float(avg_inf), 3),
                "successful_mitigations": int(mit_ok),
                "failed_mitigations": int(mit_fail),
                "avg_mitigation_response_ms": round(float(avg_mit), 3),
                "class_breakdown": {r["predicted_class"]: int(r["cnt"]) for r in class_rows},
            }
