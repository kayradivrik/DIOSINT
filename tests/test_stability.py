"""
tests/test_stability.py — Kararlılık, Eşzamanlılık ve Edge-Case Regresyon Testleri
==================================================================================
- Çoklu asyncio.run() döngü geçişlerinde HTTP client WeakKeyDictionary kararlılığı
- SQLite WAL eşzamanlı çoklu-thread yazma dayanıklılığı (database is locked koruması)
- Bozuk JSON / HTML 200 yanıtlarında safe_json() koruması
- Özel/tehlikeli karakterli kullanıcı adlarında ({, /, ?) URL format koruması
- Geçersiz proxy yapılandırmasında ProxyManager güvenli fallback'i
- Port çakışmasında find_available_port() otomatik boş port seçimi
"""

from __future__ import annotations

import asyncio
import socket
import threading
from pathlib import Path

import httpx
import pytest

from core.database import DiosintDatabase
from core.models import ScanSession
from modules.username_lookup import lookup_username
from utils.cache_manager import ResponseCache
from utils.http_client import ResilientHTTPClient
from utils.proxy_manager import ProxyManager
from web.studio_app import find_available_port


def test_http_client_survives_multiple_asyncio_run_loops(tmp_path: Path) -> None:
    """Ardışık asyncio.run() çağrılarında kapanmış event loop lock/semaphore hatası oluşmamalı."""
    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="<html>Not JSON</html>")

    client = ResilientHTTPClient(
        cache=ResponseCache(db_path=tmp_path / "loop_cache.db", enabled=False),
        use_cache=False,
        transport=httpx.MockTransport(handler),
    )

    for _ in range(6):
        res = asyncio.run(client.get("https://loop.test/ping", module="default"))
        assert res.ok is True
        assert res.safe_json({"fallback": True}) == {"fallback": True}


def test_sqlite_wal_concurrent_threads_no_lock_errors(tmp_path: Path) -> None:
    """Eşzamanlı çoklu thread yazmalarında SQLite WAL kilitsiz çalışmalı."""
    db = DiosintDatabase(db_path=tmp_path / "concurrent.db")
    errors: list[Exception] = []

    def worker(idx: int) -> None:
        try:
            for j in range(5):
                s = ScanSession(target=f"host-{idx}-{j}.example", target_type="domain", module="subdomains")
                db.save_scan(s)
                assert db.get_scan(s.scan_id) is not None
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert errors == []
    assert len(db.list_scans(limit=100)) == 30


@pytest.mark.asyncio
async def test_username_special_chars_do_not_crash_url_formatting(tmp_path: Path) -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(404, text="Not found")

    client = ResilientHTTPClient(
        cache=ResponseCache(db_path=tmp_path / "u_cache.db", enabled=False),
        use_cache=False,
        transport=httpx.MockTransport(handler),
    )
    platforms = {"Demo": {"url": "https://demo.local/u/{username}", "cat": "Test"}}
    res = await lookup_username("bad{user}/?name=1", client=client, platforms=platforms, show_progress=False)
    assert len(res) == 1
    assert res[0].found is False
    assert "%7B" in res[0].url


def test_proxy_manager_graceful_fallback_on_invalid_proxy() -> None:
    pm = ProxyManager()
    pm._proxies = ["not-a-valid-proxy-scheme://???"]
    assert pm.build_httpx_transport() is None


def test_find_available_port_skips_occupied_port() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as occupied:
        occupied.bind(("127.0.0.1", 0))
        occupied.listen(1)
        busy_port = occupied.getsockname()[1]

        chosen = find_available_port("127.0.0.1", busy_port, max_tries=15)
        assert chosen != busy_port
        assert chosen > busy_port
