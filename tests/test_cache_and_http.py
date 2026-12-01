"""
tests/test_cache_and_http.py — TTL Önbellek ve Dayanıklı HTTP İstemcisi Testleri
"""

from __future__ import annotations

import time
from pathlib import Path

import httpx
import pytest

from utils.cache_manager import ResponseCache
from utils.http_client import ResilientHTTPClient


def test_response_cache_ttl_hit_expiry_and_no_cache(tmp_path: Path) -> None:
    cache = ResponseCache(db_path=tmp_path / "cache.db", default_ttl=60, enabled=True)

    # Boşta miss
    assert cache.get("GET", "https://example.test/api") is None

    # Yaz ve hit kontrolü
    cache.set(
        "GET",
        "https://example.test/api",
        status_code=200,
        headers={"content-type": "application/json"},
        text='{"ok": true}',
        params={"q": "abc"},
    )
    hit = cache.get("GET", "https://example.test/api", params={"q": "abc"})
    assert hit is not None
    assert hit["status_code"] == 200
    assert hit["from_cache"] is True

    # --no-cache davranışı
    assert cache.get("GET", "https://example.test/api", params={"q": "abc"}, use_cache=False) is None

    # Çok kısa TTL süresi dolduğunda otomatik temizlenir
    cache.set(
        "GET",
        "https://example.test/short",
        status_code=200,
        headers={},
        text="ephemeral",
        ttl=1,
    )
    time.sleep(1.1)
    assert cache.get("GET", "https://example.test/short") is None

    stats = cache.stats()
    assert stats["active_entries"] == 1
    assert cache.clear() == 1
    assert cache.stats()["total_entries"] == 0


@pytest.mark.asyncio
async def test_http_client_retry_backoff_caching_and_ua_rotation(tmp_path: Path) -> None:
    attempts = {"count": 0}
    seen_uas: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        attempts["count"] += 1
        seen_uas.append(request.headers.get("user-agent", ""))
        if request.url.path == "/flaky":
            if attempts["count"] < 3:
                return httpx.Response(429, headers={"Retry-After": "0.05"}, text="rate limited")
            return httpx.Response(200, text='{"recovered": true}')
        if request.url.path == "/boom":
            raise httpx.ConnectError("simulated disconnect")
        return httpx.Response(200, text='{"hello": "world"}')

    cache = ResponseCache(db_path=tmp_path / "http_cache.db", default_ttl=3600, enabled=True)
    client = ResilientHTTPClient(
        cache=cache,
        use_cache=True,
        max_retries=3,
        backoff_base=0.02,
        backoff_max=0.1,
        transport=httpx.MockTransport(handler),
    )

    # 1. Flaky endpoint: 2 kez 429 sonrası 3. denemede 200 dönmeli
    res_flaky = await client.get("https://mock.local/flaky", module="default")
    assert res_flaky.ok is True
    assert res_flaky.status_code == 200
    assert res_flaky.attempts == 3
    assert res_flaky.json() == {"recovered": True}

    # 2. Aynı URL tekrar çağrıldığında önbellekten (0 yeni ağ isteği) gelmeli
    prev_attempts = attempts["count"]
    res_cached = await client.get("https://mock.local/flaky", module="default")
    assert res_cached.from_cache is True
    assert attempts["count"] == prev_attempts

    # 3. --no-cache ile önbellek atlanmalı ve UA rotasyonu çalışmalı
    res_fresh = await client.get("https://mock.local/ok", use_cache=False)
    res_fresh2 = await client.get("https://mock.local/ok", use_cache=False)
    assert res_fresh.ok and res_fresh2.ok
    assert len(set(seen_uas)) >= 2

    # 4. Kısmi hata toleransı: ConnectError exception fırlatmak yerine HTTPResult(ok=False) dönmeli
    res_err = await client.get("https://mock.local/boom", use_cache=False)
    assert res_err.ok is False
    assert res_err.error is not None
    assert "ConnectError" in res_err.error
