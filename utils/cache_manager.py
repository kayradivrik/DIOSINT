"""
utils/cache_manager.py — Yerel SQLite TTL Yanıt Önbelleği
=========================================================
Dış OSINT API'lerine tekrarlı istekleri ve rate-limit riskini azaltmak için
varsayılan 24 saat (86400 sn) ömürlü kalıcı yanıt önbelleği sağlar.
--no-cache ve --cache-ttl seçenekleriyle tam uyumludur.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Optional

from config import CACHE_DB_PATH, CACHE_TTL_SECONDS


class ResponseCache:
    """SQLite tabanlı, thread-safe yerel TTL HTTP yanıt önbelleği."""

    def __init__(
        self,
        db_path: Path | str = CACHE_DB_PATH,
        default_ttl: int = CACHE_TTL_SECONDS,
        enabled: bool = True,
    ) -> None:
        self.db_path = Path(db_path)
        self.default_ttl = max(0, int(default_ttl))
        self.enabled = enabled
        self._lock = threading.Lock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = NORMAL")
        conn.execute("PRAGMA busy_timeout = 10000")
        return conn

    def _init_db(self) -> None:
        with self._lock:
            with self._connect() as conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS http_cache (
                        cache_key TEXT PRIMARY KEY,
                        method TEXT NOT NULL,
                        url TEXT NOT NULL,
                        status_code INTEGER NOT NULL,
                        headers_json TEXT NOT NULL,
                        body_text TEXT NOT NULL,
                        created_at REAL NOT NULL,
                        expires_at REAL NOT NULL
                    )
                    """
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_http_cache_expires ON http_cache (expires_at)"
                )

    @staticmethod
    def build_key(
        method: str,
        url: str,
        params: Optional[dict[str, Any]] = None,
        body: Optional[Any] = None,
    ) -> str:
        """İstek parametrelerinden deterministik SHA-256 önbellek anahtarı üretir."""
        payload = {
            "method": method.upper(),
            "url": url,
            "params": sorted((str(k), str(v)) for k, v in (params or {}).items()),
            "body": body if isinstance(body, (str, dict, list, int, float, bool, type(None))) else str(body),
        }
        raw = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    def get(
        self,
        method: str,
        url: str,
        params: Optional[dict[str, Any]] = None,
        body: Optional[Any] = None,
        *,
        use_cache: Optional[bool] = None,
    ) -> Optional[dict[str, Any]]:
        """Geçerli (süresi dolmamış) önbellek kaydı varsa döndürür."""
        active = self.enabled if use_cache is None else use_cache
        if not active:
            return None

        key = self.build_key(method, url, params, body)
        now = time.time()
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT * FROM http_cache WHERE cache_key = ?",
                    (key,),
                ).fetchone()
                if not row:
                    return None
                if float(row["expires_at"]) <= now:
                    conn.execute("DELETE FROM http_cache WHERE cache_key = ?", (key,))
                    return None
                try:
                    headers = json.loads(row["headers_json"])
                except Exception:
                    headers = {}
                return {
                    "status_code": int(row["status_code"]),
                    "headers": headers,
                    "text": row["body_text"],
                    "url": row["url"],
                    "created_at": float(row["created_at"]),
                    "expires_at": float(row["expires_at"]),
                    "from_cache": True,
                }

    def set(
        self,
        method: str,
        url: str,
        *,
        status_code: int,
        headers: dict[str, str],
        text: str,
        params: Optional[dict[str, Any]] = None,
        body: Optional[Any] = None,
        ttl: Optional[int] = None,
        use_cache: Optional[bool] = None,
    ) -> None:
        """HTTP yanıtını TTL süresiyle önbelleğe yazar."""
        active = self.enabled if use_cache is None else use_cache
        effective_ttl = self.default_ttl if ttl is None else max(0, int(ttl))
        if not active or effective_ttl <= 0:
            return

        key = self.build_key(method, url, params, body)
        now = time.time()
        expires_at = now + effective_ttl
        headers_json = json.dumps(dict(headers), ensure_ascii=False)

        with self._lock:
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO http_cache
                    (cache_key, method, url, status_code, headers_json, body_text, created_at, expires_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (key, method.upper(), url, int(status_code), headers_json, text, now, expires_at),
                )

    def invalidate(
        self,
        method: str,
        url: str,
        params: Optional[dict[str, Any]] = None,
        body: Optional[Any] = None,
    ) -> bool:
        key = self.build_key(method, url, params, body)
        with self._lock:
            with self._connect() as conn:
                cur = conn.execute("DELETE FROM http_cache WHERE cache_key = ?", (key,))
                return cur.rowcount > 0

    def purge_expired(self) -> int:
        """Süresi dolmuş kayıtları temizler ve silinen kayıt sayısını döndürür."""
        now = time.time()
        with self._lock:
            with self._connect() as conn:
                cur = conn.execute("DELETE FROM http_cache WHERE expires_at <= ?", (now,))
                return cur.rowcount

    def clear(self) -> int:
        """Tüm önbellek kayıtlarını temizler."""
        with self._lock:
            with self._connect() as conn:
                cur = conn.execute("DELETE FROM http_cache")
                return cur.rowcount

    def stats(self) -> dict[str, Any]:
        """Önbellek istatistiklerini döndürür."""
        now = time.time()
        with self._lock:
            with self._connect() as conn:
                total = conn.execute("SELECT COUNT(*) FROM http_cache").fetchone()[0]
                active = conn.execute(
                    "SELECT COUNT(*) FROM http_cache WHERE expires_at > ?", (now,)
                ).fetchone()[0]
                size_bytes = self.db_path.stat().st_size if self.db_path.exists() else 0
        return {
            "db_path": str(self.db_path),
            "enabled": self.enabled,
            "default_ttl_seconds": self.default_ttl,
            "total_entries": int(total),
            "active_entries": int(active),
            "expired_entries": int(total - active),
            "size_kb": round(size_bytes / 1024, 2),
        }


# Global önbellek örneği
response_cache = ResponseCache()
