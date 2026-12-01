"""
core/database.py — SQLite Kalıcı Veri Katmanı
==============================================
Her tarama oturumunu (scans) ve normalize edilmiş varlıkları (entities),
bulguları (findings) ile ilişkileri (edges) ilişkisel SQLite tablolarında
saklar. --diff değişiklik takibi, tarama geçmişi ve dışa aktarım bu
katman üzerinden beslenir.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any, Optional

from config import DB_PATH
from core.models import ConfidenceLevel, ConfidenceScore, Edge, Entity, EvidenceRecord, Finding, ScanSession


class DiosintDatabase:
    """Thread-safe SQLite kalıcı istihbarat veritabanı yöneticisi."""

    def __init__(self, db_path: Path | str = DB_PATH) -> None:
        self.db_path = Path(db_path)
        self._lock = threading.Lock()
        self.init_db()

    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = NORMAL")
        conn.execute("PRAGMA busy_timeout = 15000")
        return conn

    def init_db(self) -> None:
        """Normalize edilmiş tabloları ve indeksleri oluşturur."""
        with self._lock:
            with self._connect() as conn:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS scans (
                        scan_id TEXT PRIMARY KEY,
                        target TEXT NOT NULL,
                        normalized_target TEXT NOT NULL,
                        target_type TEXT NOT NULL,
                        module TEXT NOT NULL,
                        timestamp TEXT NOT NULL,
                        status TEXT NOT NULL DEFAULT 'completed',
                        summary_json TEXT NOT NULL DEFAULT '{}',
                        raw_result_json TEXT NOT NULL DEFAULT '{}'
                    );

                    CREATE TABLE IF NOT EXISTS entities (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        scan_id TEXT NOT NULL,
                        entity_type TEXT NOT NULL,
                        value TEXT NOT NULL,
                        normalized_value TEXT NOT NULL,
                        attributes_json TEXT NOT NULL DEFAULT '{}',
                        confidence_level TEXT NOT NULL DEFAULT 'MEDIUM',
                        confidence_score REAL NOT NULL DEFAULT 0.6,
                        confidence_reason TEXT NOT NULL DEFAULT '',
                        source TEXT NOT NULL DEFAULT 'diosint',
                        evidence_json TEXT NOT NULL DEFAULT '[]',
                        FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
                    );

                    CREATE TABLE IF NOT EXISTS findings (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        scan_id TEXT NOT NULL,
                        category TEXT NOT NULL,
                        key TEXT NOT NULL,
                        value_json TEXT NOT NULL DEFAULT 'null',
                        severity TEXT NOT NULL DEFAULT 'info',
                        confidence_level TEXT NOT NULL DEFAULT 'MEDIUM',
                        confidence_score REAL NOT NULL DEFAULT 0.6,
                        confidence_reason TEXT NOT NULL DEFAULT '',
                        source TEXT NOT NULL DEFAULT 'diosint',
                        details_json TEXT NOT NULL DEFAULT '{}',
                        evidence_json TEXT NOT NULL DEFAULT '[]',
                        FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
                    );

                    CREATE TABLE IF NOT EXISTS edges (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        scan_id TEXT NOT NULL,
                        source_type TEXT NOT NULL,
                        source_value TEXT NOT NULL,
                        target_type TEXT NOT NULL,
                        target_value TEXT NOT NULL,
                        edge_type TEXT NOT NULL DEFAULT 'RELATED_TO',
                        confidence_level TEXT NOT NULL DEFAULT 'MEDIUM',
                        confidence_score REAL NOT NULL DEFAULT 0.6,
                        confidence_reason TEXT NOT NULL DEFAULT '',
                        source TEXT NOT NULL DEFAULT 'diosint',
                        attributes_json TEXT NOT NULL DEFAULT '{}',
                        evidence_json TEXT NOT NULL DEFAULT '[]',
                        FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
                    );

                    CREATE INDEX IF NOT EXISTS idx_scans_target_mod_ts
                        ON scans (normalized_target, module, timestamp DESC);
                    CREATE INDEX IF NOT EXISTS idx_entities_scan
                        ON entities (scan_id, entity_type, normalized_value);
                    CREATE INDEX IF NOT EXISTS idx_findings_scan
                        ON findings (scan_id, category, key);
                    CREATE INDEX IF NOT EXISTS idx_edges_scan
                        ON edges (scan_id, edge_type);
                    """
                )
                # Mevcut eski SQLite veritabanları için güvenli evidence_json migrasyonu
                for tbl in ("entities", "findings", "edges"):
                    cols = {r[1] for r in conn.execute(f"PRAGMA table_info({tbl})").fetchall()}
                    if "evidence_json" not in cols:
                        conn.execute(f"ALTER TABLE {tbl} ADD COLUMN evidence_json TEXT NOT NULL DEFAULT '[]'")

    def save_scan(self, session: ScanSession) -> str:
        """ScanSession ve tüm alt varlık/bulgu/kenar kayıtlarını atomik olarak saklar."""
        norm_target = session.target.strip().lower()
        with self._lock:
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO scans
                    (scan_id, target, normalized_target, target_type, module, timestamp, status, summary_json, raw_result_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        session.scan_id,
                        session.target,
                        norm_target,
                        session.target_type,
                        session.module,
                        session.timestamp,
                        session.status,
                        json.dumps(session.summary, ensure_ascii=False, default=str),
                        json.dumps(session.raw_result, ensure_ascii=False, default=str),
                    ),
                )

                # Güncelleme durumunda eski çocuk kayıtları temizle
                conn.execute("DELETE FROM entities WHERE scan_id = ?", (session.scan_id,))
                conn.execute("DELETE FROM findings WHERE scan_id = ?", (session.scan_id,))
                conn.execute("DELETE FROM edges WHERE scan_id = ?", (session.scan_id,))

                if session.entities:
                    conn.executemany(
                        """
                        INSERT INTO entities
                        (scan_id, entity_type, value, normalized_value, attributes_json,
                         confidence_level, confidence_score, confidence_reason, source, evidence_json)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        [
                            (
                                session.scan_id,
                                e.entity_type,
                                e.value,
                                e.normalized_value,
                                json.dumps(e.attributes, ensure_ascii=False, default=str),
                                e.confidence.level.value,
                                float(e.confidence.score),
                                e.confidence.reason,
                                e.source,
                                json.dumps([ev.to_dict() for ev in e.evidence], ensure_ascii=False, default=str),
                            )
                            for e in session.entities
                        ],
                    )

                if session.findings:
                    conn.executemany(
                        """
                        INSERT INTO findings
                        (scan_id, category, key, value_json, severity,
                         confidence_level, confidence_score, confidence_reason, source, details_json, evidence_json)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        [
                            (
                                session.scan_id,
                                f.category,
                                f.key,
                                json.dumps(f.value, ensure_ascii=False, default=str),
                                f.severity,
                                f.confidence.level.value,
                                float(f.confidence.score),
                                f.confidence.reason,
                                f.source,
                                json.dumps(f.details, ensure_ascii=False, default=str),
                                json.dumps([ev.to_dict() for ev in f.evidence], ensure_ascii=False, default=str),
                            )
                            for f in session.findings
                        ],
                    )

                if session.edges:
                    conn.executemany(
                        """
                        INSERT INTO edges
                        (scan_id, source_type, source_value, target_type, target_value, edge_type,
                         confidence_level, confidence_score, confidence_reason, source, attributes_json, evidence_json)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        [
                            (
                                session.scan_id,
                                edge.source_type,
                                edge.source_value,
                                edge.target_type,
                                edge.target_value,
                                edge.edge_type,
                                edge.confidence.level.value,
                                float(edge.confidence.score),
                                edge.confidence.reason,
                                edge.source,
                                json.dumps(edge.attributes, ensure_ascii=False, default=str),
                                json.dumps([ev.to_dict() for ev in edge.evidence], ensure_ascii=False, default=str),
                            )
                            for edge in session.edges
                        ],
                    )

        return session.scan_id

    def _hydrate_session(self, conn: sqlite3.Connection, row: sqlite3.Row) -> ScanSession:
        scan_id = row["scan_id"]

        ent_rows = conn.execute(
            "SELECT * FROM entities WHERE scan_id = ? ORDER BY id ASC", (scan_id,)
        ).fetchall()
        entities = [
            Entity(
                entity_type=r["entity_type"],
                value=r["value"],
                normalized_value=r["normalized_value"],
                attributes=json.loads(r["attributes_json"] or "{}"),
                confidence=ConfidenceScore(
                    level=ConfidenceLevel(r["confidence_level"]),
                    score=float(r["confidence_score"]),
                    reason=r["confidence_reason"],
                ),
                source=r["source"],
                evidence=[
                    EvidenceRecord.from_dict(ev)
                    for ev in json.loads(r["evidence_json"] if "evidence_json" in r.keys() else "[]")
                ],
            )
            for r in ent_rows
        ]

        fnd_rows = conn.execute(
            "SELECT * FROM findings WHERE scan_id = ? ORDER BY id ASC", (scan_id,)
        ).fetchall()
        findings = [
            Finding(
                category=r["category"],
                key=r["key"],
                value=json.loads(r["value_json"]),
                severity=r["severity"],
                confidence=ConfidenceScore(
                    level=ConfidenceLevel(r["confidence_level"]),
                    score=float(r["confidence_score"]),
                    reason=r["confidence_reason"],
                ),
                source=r["source"],
                details=json.loads(r["details_json"] or "{}"),
                evidence=[
                    EvidenceRecord.from_dict(ev)
                    for ev in json.loads(r["evidence_json"] if "evidence_json" in r.keys() else "[]")
                ],
            )
            for r in fnd_rows
        ]

        edge_rows = conn.execute(
            "SELECT * FROM edges WHERE scan_id = ? ORDER BY id ASC", (scan_id,)
        ).fetchall()
        edges = [
            Edge(
                source_type=r["source_type"],
                source_value=r["source_value"],
                target_type=r["target_type"],
                target_value=r["target_value"],
                edge_type=r["edge_type"],
                confidence=ConfidenceScore(
                    level=ConfidenceLevel(r["confidence_level"]),
                    score=float(r["confidence_score"]),
                    reason=r["confidence_reason"],
                ),
                source=r["source"],
                attributes=json.loads(r["attributes_json"] or "{}"),
                evidence=[
                    EvidenceRecord.from_dict(ev)
                    for ev in json.loads(r["evidence_json"] if "evidence_json" in r.keys() else "[]")
                ],
            )
            for r in edge_rows
        ]

        return ScanSession(
            scan_id=scan_id,
            target=row["target"],
            target_type=row["target_type"],
            module=row["module"],
            timestamp=row["timestamp"],
            status=row["status"],
            summary=json.loads(row["summary_json"] or "{}"),
            raw_result=json.loads(row["raw_result_json"] or "{}"),
            entities=entities,
            findings=findings,
            edges=edges,
        )

    def get_scan(self, scan_id: str) -> Optional[ScanSession]:
        """Belirli bir scan_id kaydını tüm ilişkili verileriyle getirir."""
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT * FROM scans WHERE scan_id = ?", (scan_id,)
                ).fetchone()
                if not row:
                    return None
                return self._hydrate_session(conn, row)

    def get_latest_scan(
        self,
        target: str,
        module: Optional[str] = None,
        exclude_scan_id: Optional[str] = None,
    ) -> Optional[ScanSession]:
        """Hedef (ve opsiyonel modül) için en güncel tarama oturumunu getirir."""
        norm_target = target.strip().lower()
        clauses = ["normalized_target = ?"]
        params: list[Any] = [norm_target]

        if module:
            clauses.append("module = ?")
            params.append(module)
        if exclude_scan_id:
            clauses.append("scan_id != ?")
            params.append(exclude_scan_id)

        sql = f"SELECT * FROM scans WHERE {' AND '.join(clauses)} ORDER BY timestamp DESC, rowid DESC LIMIT 1"
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(sql, params).fetchone()
                if not row:
                    return None
                return self._hydrate_session(conn, row)

    def list_scans(
        self,
        target: Optional[str] = None,
        module: Optional[str] = None,
        limit: int = 25,
    ) -> list[dict[str, Any]]:
        """Kayıtlı tarama oturumlarının özet listesini döndürür."""
        clauses: list[str] = []
        params: list[Any] = []
        if target:
            clauses.append("normalized_target = ?")
            params.append(target.strip().lower())
        if module:
            clauses.append("module = ?")
            params.append(module)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT
                s.scan_id, s.target, s.target_type, s.module, s.timestamp, s.status,
                (SELECT COUNT(*) FROM entities e WHERE e.scan_id = s.scan_id) AS entity_count,
                (SELECT COUNT(*) FROM findings f WHERE f.scan_id = s.scan_id) AS finding_count,
                (SELECT COUNT(*) FROM edges ed WHERE ed.scan_id = s.scan_id) AS edge_count
            FROM scans s
            {where_sql}
            ORDER BY s.timestamp DESC, s.rowid DESC
            LIMIT ?
        """
        params.append(int(limit))
        with self._lock:
            with self._connect() as conn:
                rows = conn.execute(sql, params).fetchall()
                return [dict(r) for r in rows]

    def delete_scan(self, scan_id: str) -> bool:
        """Tarama oturumunu ve tüm ilişkili varlık/bulgu/kenar kayıtlarını siler."""
        with self._lock:
            with self._connect() as conn:
                cur = conn.execute("DELETE FROM scans WHERE scan_id = ?", (scan_id,))
                return cur.rowcount > 0


# Global veritabanı örneği
db = DiosintDatabase()
