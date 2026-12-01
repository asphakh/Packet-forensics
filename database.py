"""
database.py
Handles SQLite schema initialization, redacted metadata persistence,
and query helpers for the Packet Forensics & Plaintext Credential Leak Analyzer.
"""

import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional

# Store the SQLite database file in the project root directory
DB_PATH = Path(__file__).resolve().parent / "forensics.db"


def get_connection() -> sqlite3.Connection:
    """Return a SQLite connection with dictionary-like row access and foreign keys enabled."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db() -> None:
    """Create the analyses, sessions, and findings tables if they do not already exist."""
    with get_connection() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS analyses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                filename TEXT NOT NULL,
                engine TEXT NOT NULL,
                created_at TEXT NOT NULL,
                total_packets INTEGER NOT NULL,
                tcp_packets INTEGER NOT NULL,
                udp_packets INTEGER NOT NULL,
                other_packets INTEGER NOT NULL,
                http_packets INTEGER NOT NULL,
                total_sessions INTEGER NOT NULL,
                handshakes_observed INTEGER NOT NULL,
                high_risk_count INTEGER NOT NULL,
                medium_risk_count INTEGER NOT NULL,
                low_risk_count INTEGER NOT NULL,
                parse_time_sec REAL NOT NULL,
                packets_per_sec REAL NOT NULL,
                peak_memory_kb REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                analysis_id INTEGER NOT NULL,
                src_ip TEXT NOT NULL,
                src_port INTEGER NOT NULL,
                dst_ip TEXT NOT NULL,
                dst_port INTEGER NOT NULL,
                protocol TEXT NOT NULL,
                packet_count INTEGER NOT NULL,
                handshake_status TEXT NOT NULL,
                http_observed INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                indicator_fields TEXT NOT NULL,
                FOREIGN KEY (analysis_id) REFERENCES analyses(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                analysis_id INTEGER NOT NULL,
                session_key TEXT NOT NULL,
                severity TEXT NOT NULL,
                category TEXT NOT NULL,
                description TEXT NOT NULL,
                FOREIGN KEY (analysis_id) REFERENCES analyses(id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_sessions_analysis_id
                ON sessions(analysis_id);
            CREATE INDEX IF NOT EXISTS idx_findings_analysis_id
                ON findings(analysis_id);
            """
        )


def save_analysis(result: Dict[str, Any]) -> int:
    """Persist an analysis summary, its session metadata, and its redacted findings."""
    summary = result["summary"]
    sessions = result["sessions"]
    findings = result["findings"]

    with get_connection() as conn:
        cursor = conn.execute(
            """
            INSERT INTO analyses (
                filename, engine, created_at,
                total_packets, tcp_packets, udp_packets, other_packets,
                http_packets, total_sessions, handshakes_observed,
                high_risk_count, medium_risk_count, low_risk_count,
                parse_time_sec, packets_per_sec, peak_memory_kb
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                summary["filename"],
                summary["engine"],
                summary["created_at"],
                summary["total_packets"],
                summary["tcp_packets"],
                summary["udp_packets"],
                summary["other_packets"],
                summary["http_packets"],
                summary["total_sessions"],
                summary["handshakes_observed"],
                summary["high_risk_count"],
                summary["medium_risk_count"],
                summary["low_risk_count"],
                summary["parse_time_sec"],
                summary["packets_per_sec"],
                summary["peak_memory_kb"],
            ),
        )
        analysis_id = int(cursor.lastrowid)

        conn.executemany(
            """
            INSERT INTO sessions (
                analysis_id, src_ip, src_port, dst_ip, dst_port,
                protocol, packet_count, handshake_status,
                http_observed, risk_level, indicator_fields
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    analysis_id,
                    s["src_ip"],
                    s["src_port"],
                    s["dst_ip"],
                    s["dst_port"],
                    s["protocol"],
                    s["packet_count"],
                    s["handshake_status"],
                    1 if s["http_observed"] else 0,
                    s["risk_level"],
                    ", ".join(sorted(s["indicator_fields"])) if s["indicator_fields"] else "None",
                )
                for s in sessions
            ],
        )

        conn.executemany(
            """
            INSERT INTO findings (
                analysis_id, session_key, severity, category, description
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            [
                (
                    analysis_id,
                    f["session_key"],
                    f["severity"],
                    f["category"],
                    f["description"],
                )
                for f in findings
            ],
        )

    return analysis_id


def get_all_analyses(limit: int = 20) -> List[Dict[str, Any]]:
    """Return recent analysis runs ordered by newest first."""
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM analyses ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [dict(row) for row in rows]


def get_analysis(analysis_id: int) -> Optional[Dict[str, Any]]:
    """Fetch a single analysis summary by its primary key ID."""
    with get_connection() as conn:
        row = conn.execute(
            "SELECT * FROM analyses WHERE id = ?",
            (analysis_id,),
        ).fetchone()
    return dict(row) if row else None


def get_sessions_for_analysis(analysis_id: int) -> List[Dict[str, Any]]:
    """Fetch all session rows belonging to an analysis, ordered by severity and packet count."""
    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT * FROM sessions
            WHERE analysis_id = ?
            ORDER BY
                CASE risk_level
                    WHEN 'High' THEN 1
                    WHEN 'Medium' THEN 2
                    ELSE 3
                END,
                packet_count DESC
            """,
            (analysis_id,),
        ).fetchall()
    return [dict(row) for row in rows]


def get_findings_for_analysis(analysis_id: int) -> List[Dict[str, Any]]:
    """Fetch all redacted security findings for an analysis ordered by severity."""
    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT * FROM findings
            WHERE analysis_id = ?
            ORDER BY
                CASE severity
                    WHEN 'High' THEN 1
                    WHEN 'Medium' THEN 2
                    ELSE 3
                END,
                id ASC
            """,
            (analysis_id,),
        ).fetchall()
    return [dict(row) for row in rows]