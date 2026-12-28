"""SQLite database layer with parameterized queries, safe migrations, and forensic artifacts."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

SCHEMA_SQL = """
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;

CREATE TABLE IF NOT EXISTS investigations (
    id TEXT PRIMARY KEY,
    original_filename TEXT NOT NULL,
    stored_filename TEXT NOT NULL,
    file_ext TEXT NOT NULL,
    file_size INTEGER NOT NULL,
    sha256_hash TEXT NOT NULL,
    header_hint TEXT,
    status TEXT NOT NULL DEFAULT 'uploaded',
    is_demo INTEGER NOT NULL DEFAULT 0,
    os_profile TEXT,
    kernel_info TEXT,
    fixture_source TEXT,
    volatility_mode TEXT,
    volatility_version TEXT,
    analysis_error TEXT,
    limitations_json TEXT NOT NULL DEFAULT '[]',
    integrity_status TEXT NOT NULL DEFAULT 'verified_on_upload',
    integrity_verified_at TEXT,
    analyst_notes TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    analyzed_at TEXT
);

CREATE TABLE IF NOT EXISTS processes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id TEXT NOT NULL,
    pid INTEGER NOT NULL,
    ppid INTEGER NOT NULL,
    name TEXT NOT NULL,
    offset_v TEXT,
    threads INTEGER,
    handles INTEGER,
    session_id TEXT,
    wow64 INTEGER,
    create_time TEXT,
    exit_time TEXT,
    audit_path TEXT,
    image_path TEXT,
    command_line TEXT,
    source_plugin TEXT NOT NULL DEFAULT 'pslist',
    FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_processes_inv ON processes(investigation_id);
CREATE INDEX IF NOT EXISTS idx_processes_pid ON processes(investigation_id, pid);

CREATE TABLE IF NOT EXISTS dll_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id TEXT NOT NULL,
    pid INTEGER NOT NULL,
    process_name TEXT,
    base_addr TEXT,
    size_bytes INTEGER,
    dll_name TEXT,
    dll_path TEXT,
    load_time TEXT,
    FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_dlls_inv ON dll_entries(investigation_id);

CREATE TABLE IF NOT EXISTS malfind_hits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id TEXT NOT NULL,
    pid INTEGER NOT NULL,
    process_name TEXT,
    start_vpn TEXT,
    end_vpn TEXT,
    tag TEXT,
    protection TEXT,
    commit_charge INTEGER,
    private_memory INTEGER,
    hexdump TEXT,
    disasm TEXT,
    FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_malfind_inv ON malfind_hits(investigation_id);

CREATE TABLE IF NOT EXISTS network_connections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id TEXT NOT NULL,
    proto TEXT,
    local_addr TEXT,
    local_port INTEGER,
    foreign_addr TEXT,
    foreign_port INTEGER,
    state TEXT,
    pid INTEGER,
    owner TEXT,
    created TEXT,
    offset_v TEXT,
    FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_network_inv ON network_connections(investigation_id);

CREATE TABLE IF NOT EXISTS timeline_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id TEXT NOT NULL,
    event_time TEXT NOT NULL,
    event_type TEXT NOT NULL,
    source TEXT NOT NULL,
    pid INTEGER,
    process_name TEXT,
    summary TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'Info',
    FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_timeline_inv ON timeline_events(investigation_id);

CREATE TABLE IF NOT EXISTS plugin_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id TEXT NOT NULL,
    plugin_name TEXT NOT NULL,
    status TEXT NOT NULL,
    row_count INTEGER NOT NULL DEFAULT 0,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    error_message TEXT,
    executed_at TEXT NOT NULL,
    FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_plugin_runs_inv ON plugin_runs(investigation_id);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    module TEXT NOT NULL DEFAULT 'malware',
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    evidence_type TEXT NOT NULL DEFAULT 'suspicious_indicator',
    entity_type TEXT NOT NULL,
    pid INTEGER,
    process_name TEXT,
    reason TEXT NOT NULL,
    technical_evidence TEXT NOT NULL,
    recommendation TEXT NOT NULL,
    review_status TEXT NOT NULL DEFAULT 'Open',
    analyst_notes TEXT NOT NULL DEFAULT '',
    reviewed_at TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_findings_inv ON findings(investigation_id);
CREATE INDEX IF NOT EXISTS idx_findings_sev ON findings(severity);

CREATE TABLE IF NOT EXISTS reports (
    id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL,
    filename TEXT NOT NULL,
    file_size INTEGER NOT NULL,
    sha256_hash TEXT NOT NULL,
    ai_engine_used TEXT NOT NULL,
    generated_at TEXT NOT NULL,
    FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_reports_inv ON reports(investigation_id);

CREATE TABLE IF NOT EXISTS ai_interactions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id TEXT NOT NULL,
    question TEXT NOT NULL,
    answer TEXT NOT NULL,
    engine_used TEXT NOT NULL,
    model_name TEXT,
    is_external_ai INTEGER NOT NULL DEFAULT 0,
    disclaimer TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_ai_inv ON ai_interactions(investigation_id);
"""


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Database:
    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=20.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_schema(self) -> None:
        with self.connect() as conn:
            conn.executescript(SCHEMA_SQL)
            # Safe additive migrations for existing databases (never deletes user data!)
            self._ensure_column(conn, "investigations", "kernel_info", "TEXT")
            self._ensure_column(conn, "investigations", "fixture_source", "TEXT")
            self._ensure_column(conn, "processes", "image_path", "TEXT")
            self._ensure_column(conn, "processes", "command_line", "TEXT")
            self._ensure_column(conn, "findings", "module", "TEXT NOT NULL DEFAULT 'malware'")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_findings_mod ON findings(module)")

    @staticmethod
    def _ensure_column(conn: sqlite3.Connection, table: str, col: str, ddl: str) -> None:
        cols = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}
        if col not in cols:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")

    # ---- Investigations ----

    def create_investigation(self, data: dict[str, Any]) -> dict[str, Any]:
        now = utc_now_iso()
        limitations = json.dumps(data.get("limitations", []))
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO investigations (
                    id, original_filename, stored_filename, file_ext, file_size,
                    sha256_hash, header_hint, status, is_demo, os_profile,
                    kernel_info, fixture_source, volatility_mode, volatility_version,
                    analysis_error, limitations_json, integrity_status,
                    integrity_verified_at, analyst_notes, created_at, analyzed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    data["id"],
                    data["original_filename"],
                    data["stored_filename"],
                    data["file_ext"],
                    int(data["file_size"]),
                    data["sha256_hash"],
                    data.get("header_hint"),
                    data.get("status", "uploaded"),
                    1 if data.get("is_demo") else 0,
                    data.get("os_profile"),
                    data.get("kernel_info"),
                    data.get("fixture_source"),
                    data.get("volatility_mode"),
                    data.get("volatility_version"),
                    data.get("analysis_error"),
                    limitations,
                    data.get("integrity_status", "verified_on_upload"),
                    data.get("integrity_verified_at", now),
                    data.get("analyst_notes", ""),
                    data.get("created_at", now),
                    data.get("analyzed_at"),
                ),
            )
        return self.get_investigation(data["id"])  # type: ignore[return-value]

    _INV_SELECT = """
        SELECT i.*,
            (SELECT COUNT(*) FROM processes p WHERE p.investigation_id = i.id) AS process_count,
            (SELECT COUNT(*) FROM network_connections n WHERE n.investigation_id = i.id) AS network_count,
            (SELECT COUNT(*) FROM dll_entries d WHERE d.investigation_id = i.id) AS dll_count,
            (SELECT COUNT(*) FROM malfind_hits m WHERE m.investigation_id = i.id) AS malfind_count,
            (SELECT COUNT(*) FROM timeline_events t WHERE t.investigation_id = i.id) AS timeline_count,
            (SELECT COUNT(*) FROM findings f WHERE f.investigation_id = i.id) AS finding_count,
            (SELECT COUNT(*) FROM findings f WHERE f.investigation_id = i.id AND f.module IN ('malware', 'both')) AS malware_finding_count,
            (SELECT COUNT(*) FROM findings f WHERE f.investigation_id = i.id AND f.module IN ('hacker_activity', 'both')) AS hacker_finding_count,
            (SELECT COUNT(*) FROM findings f WHERE f.investigation_id = i.id AND f.category = 'network') AS network_finding_count,
            (SELECT COUNT(*) FROM findings f WHERE f.investigation_id = i.id AND f.severity = 'High') AS high_risk_count,
            (SELECT COUNT(*) FROM findings f WHERE f.investigation_id = i.id AND f.severity = 'Medium') AS medium_risk_count,
            (SELECT COUNT(*) FROM findings f WHERE f.investigation_id = i.id AND f.severity = 'Low') AS low_risk_count,
            (SELECT COUNT(DISTINCT f.pid) FROM findings f WHERE f.investigation_id = i.id AND f.pid IS NOT NULL) AS suspicious_process_count,
            (SELECT COUNT(*) FROM reports r WHERE r.investigation_id = i.id) AS report_count
        FROM investigations i
    """

    def get_investigation(self, inv_id: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute(f"{self._INV_SELECT} WHERE i.id = ?", (inv_id,)).fetchone()
        if not row:
            return None
        return self._serialize_investigation(row)

    def _serialize_investigation(self, row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["is_demo"] = bool(d.get("is_demo"))
        try:
            d["limitations"] = json.loads(d.pop("limitations_json") or "[]")
        except (ValueError, TypeError):
            d["limitations"] = []
        if d.get("status") == "error":
            d["highest_severity"] = "Inconclusive"
        else:
            d["highest_severity"] = (
                "High"
                if d.get("high_risk_count", 0) > 0
                else "Medium"
                if d.get("medium_risk_count", 0) > 0
                else "Low"
                if d.get("low_risk_count", 0) > 0
                else "None"
            )
        return d

    def list_investigations(
        self,
        search: str = "",
        status: str = "",
        severity: str = "",
        source: str = "all",
    ) -> list[dict[str, Any]]:
        clauses = ["1=1"]
        params: list[Any] = []

        if source == "real":
            clauses.append("i.is_demo = 0")
        elif source == "demo":
            clauses.append("i.is_demo = 1")

        if status:
            clauses.append("i.status = ?")
            params.append(status)

        if search:
            like = f"%{search.strip()}%"
            clauses.append(
                "(i.id LIKE ? OR i.original_filename LIKE ? OR i.sha256_hash LIKE ? OR COALESCE(i.os_profile,'') LIKE ?)"
            )
            params.extend([like, like, like, like])

        sql = f"{self._INV_SELECT} WHERE {' AND '.join(clauses)} ORDER BY i.created_at DESC"
        with self.connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        items = [self._serialize_investigation(r) for r in rows]
        if severity and severity.lower() != "all":
            sev_target = severity.strip().lower()
            items = [x for x in items if x["highest_severity"].lower() == sev_target]
        return items

    def update_investigation(self, inv_id: str, fields: dict[str, Any]) -> None:
        allowed = {
            "status",
            "os_profile",
            "kernel_info",
            "volatility_mode",
            "volatility_version",
            "analysis_error",
            "integrity_status",
            "integrity_verified_at",
            "analyst_notes",
            "analyzed_at",
            "limitations_json",
        }
        payload = {}
        for k, v in fields.items():
            if k == "limitations":
                payload["limitations_json"] = json.dumps(v)
            elif k in allowed:
                payload[k] = v
        if not payload:
            return
        set_clause = ", ".join(f"{k} = ?" for k in payload.keys())
        values = list(payload.values()) + [inv_id]
        with self.connect() as conn:
            conn.execute(f"UPDATE investigations SET {set_clause} WHERE id = ?", values)

    def delete_investigation(self, inv_id: str) -> dict[str, Any] | None:
        inv = self.get_investigation(inv_id)
        if not inv:
            return None
        reports = self.list_reports(inv_id)
        with self.connect() as conn:
            conn.execute("DELETE FROM investigations WHERE id = ?", (inv_id,))
        return {"investigation": inv, "reports": reports}

    # ---- Evidence replacement for (re-)analysis ----

    def clear_analysis_artifacts(self, inv_id: str) -> None:
        with self.connect() as conn:
            for tbl in (
                "processes",
                "dll_entries",
                "malfind_hits",
                "network_connections",
                "timeline_events",
                "plugin_runs",
                "findings",
            ):
                conn.execute(f"DELETE FROM {tbl} WHERE investigation_id = ?", (inv_id,))

    def insert_processes(self, inv_id: str, rows: list[dict[str, Any]]) -> None:
        if not rows:
            return
        with self.connect() as conn:
            conn.executemany(
                """
                INSERT INTO processes (
                    investigation_id, pid, ppid, name, offset_v, threads,
                    handles, session_id, wow64, create_time, exit_time,
                    audit_path, image_path, command_line, source_plugin
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        inv_id,
                        int(r.get("pid", 0)),
                        int(r.get("ppid", 0)),
                        str(r.get("name", "unknown")),
                        r.get("offset_v"),
                        r.get("threads"),
                        r.get("handles"),
                        str(r["session_id"]) if r.get("session_id") is not None else None,
                        1 if r.get("wow64") else 0 if r.get("wow64") is not None else None,
                        r.get("create_time"),
                        r.get("exit_time"),
                        r.get("audit_path"),
                        r.get("image_path"),
                        r.get("command_line"),
                        r.get("source_plugin", "pslist"),
                    )
                    for r in rows
                ],
            )

    def get_processes(self, inv_id: str) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM processes WHERE investigation_id = ? ORDER BY pid ASC",
                (inv_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def insert_dll_entries(self, inv_id: str, rows: list[dict[str, Any]]) -> None:
        if not rows:
            return
        with self.connect() as conn:
            conn.executemany(
                """
                INSERT INTO dll_entries (
                    investigation_id, pid, process_name, base_addr, size_bytes,
                    dll_name, dll_path, load_time
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        inv_id,
                        int(r.get("pid", 0)),
                        r.get("process_name"),
                        r.get("base_addr"),
                        r.get("size_bytes"),
                        r.get("dll_name"),
                        r.get("dll_path"),
                        r.get("load_time"),
                    )
                    for r in rows
                ],
            )

    def get_dll_entries(self, inv_id: str) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM dll_entries WHERE investigation_id = ? ORDER BY pid ASC, id ASC",
                (inv_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def insert_malfind_hits(self, inv_id: str, rows: list[dict[str, Any]]) -> None:
        if not rows:
            return
        with self.connect() as conn:
            conn.executemany(
                """
                INSERT INTO malfind_hits (
                    investigation_id, pid, process_name, start_vpn, end_vpn,
                    tag, protection, commit_charge, private_memory, hexdump, disasm
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        inv_id,
                        int(r.get("pid", 0)),
                        r.get("process_name"),
                        r.get("start_vpn"),
                        r.get("end_vpn"),
                        r.get("tag"),
                        r.get("protection"),
                        r.get("commit_charge"),
                        r.get("private_memory"),
                        r.get("hexdump"),
                        r.get("disasm"),
                    )
                    for r in rows
                ],
            )

    def get_malfind_hits(self, inv_id: str) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM malfind_hits WHERE investigation_id = ? ORDER BY pid ASC, id ASC",
                (inv_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def insert_network_connections(self, inv_id: str, rows: list[dict[str, Any]]) -> None:
        if not rows:
            return
        with self.connect() as conn:
            conn.executemany(
                """
                INSERT INTO network_connections (
                    investigation_id, proto, local_addr, local_port,
                    foreign_addr, foreign_port, state, pid, owner, created, offset_v
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        inv_id,
                        r.get("proto"),
                        r.get("local_addr"),
                        r.get("local_port"),
                        r.get("foreign_addr"),
                        r.get("foreign_port"),
                        r.get("state"),
                        r.get("pid"),
                        r.get("owner"),
                        r.get("created"),
                        r.get("offset_v"),
                    )
                    for r in rows
                ],
            )

    def get_network_connections(self, inv_id: str) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM network_connections WHERE investigation_id = ? ORDER BY id ASC",
                (inv_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def insert_timeline_events(self, inv_id: str, rows: list[dict[str, Any]]) -> None:
        if not rows:
            return
        with self.connect() as conn:
            conn.executemany(
                """
                INSERT INTO timeline_events (
                    investigation_id, event_time, event_type, source,
                    pid, process_name, summary, severity
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        inv_id,
                        str(r.get("event_time", "")),
                        str(r.get("event_type", "event")),
                        str(r.get("source", "memory")),
                        r.get("pid"),
                        r.get("process_name"),
                        str(r.get("summary", "")),
                        str(r.get("severity", "Info")),
                    )
                    for r in rows
                ],
            )

    def get_timeline_events(self, inv_id: str) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM timeline_events WHERE investigation_id = ? ORDER BY event_time ASC, id ASC",
                (inv_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def insert_plugin_runs(self, inv_id: str, runs: list[dict[str, Any]]) -> None:
        if not runs:
            return
        now = utc_now_iso()
        with self.connect() as conn:
            conn.executemany(
                """
                INSERT INTO plugin_runs (
                    investigation_id, plugin_name, status, row_count,
                    duration_ms, error_message, executed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        inv_id,
                        r["plugin_name"],
                        r["status"],
                        int(r.get("row_count", 0)),
                        int(r.get("duration_ms", 0)),
                        r.get("error_message"),
                        r.get("executed_at", now),
                    )
                    for r in runs
                ],
            )

    def get_plugin_runs(self, inv_id: str) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM plugin_runs WHERE investigation_id = ? ORDER BY id ASC",
                (inv_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    # ---- Findings ----

    def insert_findings(self, inv_id: str, items: list[dict[str, Any]]) -> None:
        if not items:
            return
        now = utc_now_iso()
        with self.connect() as conn:
            conn.executemany(
                """
                INSERT INTO findings (
                    id, investigation_id, rule_id, module, category, title, severity,
                    risk_score, evidence_type, entity_type, pid, process_name,
                    reason, technical_evidence, recommendation, review_status,
                    analyst_notes, reviewed_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        f["id"],
                        inv_id,
                        f["rule_id"],
                        f.get("module", "malware"),
                        f["category"],
                        f["title"],
                        f["severity"],
                        int(f["risk_score"]),
                        f.get("evidence_type", "suspicious_indicator"),
                        f["entity_type"],
                        f.get("pid"),
                        f.get("process_name"),
                        f["reason"],
                        f["technical_evidence"],
                        f["recommendation"],
                        f.get("review_status", "Open"),
                        f.get("analyst_notes", ""),
                        f.get("reviewed_at"),
                        f.get("created_at", now),
                    )
                    for f in items
                ],
            )

    def get_findings(
        self,
        inv_id: str | None = None,
        severity: str = "",
        review_status: str = "",
        source: str = "all",
        module: str = "all",
    ) -> list[dict[str, Any]]:
        clauses = ["1=1"]
        params: list[Any] = []
        if inv_id:
            clauses.append("f.investigation_id = ?")
            params.append(inv_id)
        if source == "real":
            clauses.append("i.is_demo = 0")
        elif source == "demo":
            clauses.append("i.is_demo = 1")
        if module in {"malware", "hacker_activity"}:
            clauses.append("f.module IN (?, 'both')")
            params.append(module)
        if severity and severity.lower() != "all":
            clauses.append("LOWER(f.severity) = ?")
            params.append(severity.strip().lower())
        if review_status and review_status.lower() != "all":
            clauses.append("LOWER(f.review_status) = ?")
            params.append(review_status.strip().lower())
        sql = f"""
            SELECT f.*, i.original_filename, i.is_demo
            FROM findings f
            JOIN investigations i ON i.id = f.investigation_id
            WHERE {' AND '.join(clauses)}
            ORDER BY
                CASE f.severity WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 ELSE 3 END,
                f.risk_score DESC,
                f.created_at DESC
        """
        with self.connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        result = []
        for r in rows:
            d = dict(r)
            d["is_demo"] = bool(d.get("is_demo"))
            result.append(d)
        return result

    def update_finding_review(
        self, finding_id: str, review_status: str, analyst_notes: str
    ) -> dict[str, Any] | None:
        now = utc_now_iso()
        with self.connect() as conn:
            cur = conn.execute(
                """
                UPDATE findings
                SET review_status = ?, analyst_notes = ?, reviewed_at = ?
                WHERE id = ?
                """,
                (review_status, analyst_notes, now, finding_id),
            )
            if cur.rowcount == 0:
                return None
            row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
        return dict(row) if row else None

    # ---- Reports ----

    def create_report(self, data: dict[str, Any]) -> dict[str, Any]:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO reports (
                    id, investigation_id, filename, file_size,
                    sha256_hash, ai_engine_used, generated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    data["id"],
                    data["investigation_id"],
                    data["filename"],
                    int(data["file_size"]),
                    data["sha256_hash"],
                    data["ai_engine_used"],
                    data.get("generated_at", utc_now_iso()),
                ),
            )
        return self.get_report(data["id"])  # type: ignore[return-value]

    def get_report(self, report_id: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT r.*, i.original_filename, i.is_demo
                FROM reports r
                JOIN investigations i ON i.id = r.investigation_id
                WHERE r.id = ?
                """,
                (report_id,),
            ).fetchone()
        if not row:
            return None
        d = dict(row)
        d["is_demo"] = bool(d.get("is_demo"))
        return d

    def list_reports(
        self, inv_id: str | None = None, source: str = "all"
    ) -> list[dict[str, Any]]:
        clauses = ["1=1"]
        params: list[Any] = []
        if inv_id:
            clauses.append("r.investigation_id = ?")
            params.append(inv_id)
        if source == "real":
            clauses.append("i.is_demo = 0")
        elif source == "demo":
            clauses.append("i.is_demo = 1")
        sql = f"""
            SELECT r.*, i.original_filename, i.is_demo, i.status AS investigation_status
            FROM reports r
            JOIN investigations i ON i.id = r.investigation_id
            WHERE {' AND '.join(clauses)}
            ORDER BY r.generated_at DESC
        """
        with self.connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["is_demo"] = bool(d.get("is_demo"))
            out.append(d)
        return out

    # ---- AI Interactions ----

    def add_ai_interaction(self, data: dict[str, Any]) -> dict[str, Any]:
        now = utc_now_iso()
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO ai_interactions (
                    investigation_id, question, answer, engine_used,
                    model_name, is_external_ai, disclaimer, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    data["investigation_id"],
                    data["question"],
                    data["answer"],
                    data["engine_used"],
                    data.get("model_name"),
                    1 if data.get("is_external_ai") else 0,
                    data["disclaimer"],
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM ai_interactions WHERE id = ?", (cur.lastrowid,)
            ).fetchone()
        d = dict(row)
        d["is_external_ai"] = bool(d["is_external_ai"])
        return d

    def get_ai_interactions(self, inv_id: str) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM ai_interactions WHERE investigation_id = ? ORDER BY created_at DESC",
                (inv_id,),
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["is_external_ai"] = bool(d["is_external_ai"])
            out.append(d)
        return out

    # ---- Dashboard Aggregations ----

    def get_dashboard_stats(self, source: str = "all") -> dict[str, Any]:
        inv_filter = "1=1"
        if source == "real":
            inv_filter = "is_demo = 0"
        elif source == "demo":
            inv_filter = "is_demo = 1"
        inv_i_filter = inv_filter.replace("is_demo", "i.is_demo")

        with self.connect() as conn:
            total_inv = conn.execute(
                f"SELECT COUNT(*) FROM investigations WHERE {inv_filter}"
            ).fetchone()[0]
            real_inv = conn.execute(
                "SELECT COUNT(*) FROM investigations WHERE is_demo = 0"
            ).fetchone()[0]
            demo_inv = conn.execute(
                "SELECT COUNT(*) FROM investigations WHERE is_demo = 1"
            ).fetchone()[0]
            successful_analyses = conn.execute(
                f"SELECT COUNT(*) FROM investigations WHERE {inv_filter} AND status IN ('completed', 'demo')"
            ).fetchone()[0]
            failed_analyses = conn.execute(
                f"SELECT COUNT(*) FROM investigations WHERE {inv_filter} AND status = 'error'"
            ).fetchone()[0]

            susp_procs = conn.execute(
                f"""
                SELECT COUNT(DISTINCT f.investigation_id || ':' || f.pid)
                FROM findings f
                JOIN investigations i ON i.id = f.investigation_id
                WHERE {inv_i_filter} AND f.pid IS NOT NULL
                """
            ).fetchone()[0]

            malware_indicators = conn.execute(
                f"""
                SELECT COUNT(*) FROM findings f
                JOIN investigations i ON i.id = f.investigation_id
                WHERE {inv_i_filter} AND f.module IN ('malware', 'both')
                """
            ).fetchone()[0]

            hacker_indicators = conn.execute(
                f"""
                SELECT COUNT(*) FROM findings f
                JOIN investigations i ON i.id = f.investigation_id
                WHERE {inv_i_filter} AND f.module IN ('hacker_activity', 'both')
                """
            ).fetchone()[0]

            network_findings = conn.execute(
                f"""
                SELECT COUNT(*) FROM findings f
                JOIN investigations i ON i.id = f.investigation_id
                WHERE {inv_i_filter} AND f.category = 'network'
                """
            ).fetchone()[0]

            sev_rows = conn.execute(
                f"""
                SELECT f.severity, COUNT(*) AS cnt
                FROM findings f
                JOIN investigations i ON i.id = f.investigation_id
                WHERE {inv_i_filter}
                GROUP BY f.severity
                """
            ).fetchall()
            sev_counts = {"High": 0, "Medium": 0, "Low": 0}
            for r in sev_rows:
                if r["severity"] in sev_counts:
                    sev_counts[r["severity"]] = int(r["cnt"])

            cat_rows = conn.execute(
                f"""
                SELECT f.category, COUNT(*) AS cnt
                FROM findings f
                JOIN investigations i ON i.id = f.investigation_id
                WHERE {inv_i_filter}
                GROUP BY f.category
                """
            ).fetchall()
            category_counts = {r["category"]: int(r["cnt"]) for r in cat_rows}

            total_processes = conn.execute(
                f"""
                SELECT COUNT(*) FROM processes p
                JOIN investigations i ON i.id = p.investigation_id
                WHERE {inv_i_filter}
                """
            ).fetchone()[0]
            total_network = conn.execute(
                f"""
                SELECT COUNT(*) FROM network_connections n
                JOIN investigations i ON i.id = n.investigation_id
                WHERE {inv_i_filter}
                """
            ).fetchone()[0]
            total_dlls = conn.execute(
                f"""
                SELECT COUNT(*) FROM dll_entries d
                JOIN investigations i ON i.id = d.investigation_id
                WHERE {inv_i_filter}
                """
            ).fetchone()[0]
            total_malfind = conn.execute(
                f"""
                SELECT COUNT(*) FROM malfind_hits m
                JOIN investigations i ON i.id = m.investigation_id
                WHERE {inv_i_filter}
                """
            ).fetchone()[0]
            total_reports = conn.execute(
                f"""
                SELECT COUNT(*) FROM reports r
                JOIN investigations i ON i.id = r.investigation_id
                WHERE {inv_i_filter}
                """
            ).fetchone()[0]

        recent = self.list_investigations(source=source)[:8]
        timeline = [
            {
                "id": inv["id"],
                "label": inv["original_filename"][:18],
                "is_demo": inv["is_demo"],
                "status": inv["status"],
                "high": inv["high_risk_count"],
                "medium": inv["medium_risk_count"],
                "low": inv["low_risk_count"],
                "processes": inv["process_count"],
            }
            for inv in reversed(recent[:6])
        ]

        return {
            "source_filter": source,
            "total_investigations": int(total_inv),
            "real_investigations": int(real_inv),
            "demo_investigations": int(demo_inv),
            "dumps_analyzed": int(successful_analyses),
            "successful_analyses": int(successful_analyses),
            "failed_analyses": int(failed_analyses),
            "dumps_with_errors": int(failed_analyses),
            "suspicious_processes": int(susp_procs),
            "malware_indicators": int(malware_indicators),
            "hacker_indicators": int(hacker_indicators),
            "network_findings": int(network_findings),
            "high_risk_findings": sev_counts["High"],
            "medium_risk_findings": sev_counts["Medium"],
            "low_risk_findings": sev_counts["Low"],
            "total_findings": sum(sev_counts.values()),
            "total_processes_extracted": int(total_processes),
            "total_network_connections": int(total_network),
            "total_dlls_extracted": int(total_dlls),
            "total_malfind_hits": int(total_malfind),
            "total_reports": int(total_reports),
            "severity_distribution": sev_counts,
            "module_distribution": {
                "malware": int(malware_indicators),
                "hacker_activity": int(hacker_indicators),
                "network": int(network_findings),
                "malfind": int(total_malfind),
            },
            "category_distribution": category_counts,
            "scan_timeline": timeline,
            "recent_investigations": recent,
        }
