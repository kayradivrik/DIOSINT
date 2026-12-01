"""
utils/http_client.py — Merkezi Dayanıklı Async HTTP İstemcisi
==============================================================
Özellikler:
- httpx.AsyncClient tabanlı merkezi istek yürütme
- Modül ve alan adı bazlı asyncio.Semaphore & rate-limit kontrolü
- Üstel geri çekilme + rastgele jitter (exponential backoff + jitter)
- 429 / 502 / 503 / 504 durumları ve geçici ağ hatalarında akıllı retry
- Yerel TTL yanıt önbellekleme (ResponseCache, --no-cache / --cache-ttl)
- Offline User-Agent rotasyonu
- USE_TOR ve ProxyManager entegrasyonu
- Kısmi hata toleransı (partial failure tolerance): tek bir hedef/platform
  hatası asla tüm taramayı düşürmez.
"""

from __future__ import annotations

import asyncio
import json
import random
import time
import weakref
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import urlparse

import httpx

from config import (
    BACKOFF_BASE,
    BACKOFF_MAX,
    CACHE_ENABLED,
    CACHE_TTL_SECONDS,
    DEFAULT_HEADERS,
    DEFAULT_RETRIES,
    DEFAULT_TIMEOUT,
    DOMAIN_MIN_INTERVALS,
    MODULE_CONCURRENCY,
    USER_AGENTS,
)
from utils.cache_manager import ResponseCache, response_cache
from utils.proxy_manager import proxy_manager


RETRYABLE_STATUS_CODES = {429, 500, 502, 503, 504}
MAX_CACHE_BODY_CHARS = 2 * 1024 * 1024  # 2M karakter üstü gövdeleri önbelleğe yazma


@dataclass
class HTTPResult:
    """Kısmi hata toleranslı standart HTTP yanıt sarmalayıcısı."""

    ok: bool
    url: str
    status_code: Optional[int] = None
    text: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    raw_headers: Optional[httpx.Headers] = None
    error: Optional[str] = None
    from_cache: bool = False
    attempts: int = 1

    def json(self) -> Any:
        if not self.text:
            return None
        return json.loads(self.text)

    def safe_json(self, default: Any = None) -> Any:
        """Geçersiz/HTML yanıtlarda exception fırlatmadan varsayılan değeri döndürür."""
        if not self.text:
            return default
        try:
            return json.loads(self.text)
        except Exception:
            return default


class ResilientHTTPClient:
    """Modül ve alan adı bazlı dayanıklı asenkron HTTP istemcisi."""

    def __init__(
        self,
        cache: Optional[ResponseCache] = None,
        use_cache: bool = CACHE_ENABLED,
        cache_ttl: int = CACHE_TTL_SECONDS,
        max_retries: int = DEFAULT_RETRIES,
        timeout: float = DEFAULT_TIMEOUT,
        backoff_base: float = BACKOFF_BASE,
        backoff_max: float = BACKOFF_MAX,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ) -> None:
        self.cache = cache if cache is not None else response_cache
        self.use_cache = use_cache
        self.cache_ttl = cache_ttl
        self.max_retries = max(1, int(max_retries))
        self.timeout = float(timeout)
        self.backoff_base = float(backoff_base)
        self.backoff_max = float(backoff_max)
        self._custom_transport = transport

        self._loop_state: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, dict[str, Any]] = (
            weakref.WeakKeyDictionary()
        )
        self._domain_last_request: dict[str, float] = {}
        self._ua_index = 0

    def configure(
        self,
        *,
        use_cache: Optional[bool] = None,
        cache_ttl: Optional[int] = None,
        timeout: Optional[float] = None,
        max_retries: Optional[int] = None,
    ) -> None:
        """CLI/çalışma zamanı seçeneklerini (örn. --no-cache, --cache-ttl) uygular."""
        if use_cache is not None:
            self.use_cache = use_cache
            if self.cache is not None:
                self.cache.enabled = use_cache
        if cache_ttl is not None:
            self.cache_ttl = max(0, int(cache_ttl))
            if self.cache is not None:
                self.cache.default_ttl = self.cache_ttl
        if timeout is not None:
            self.timeout = float(timeout)
        if max_retries is not None:
            self.max_retries = max(1, int(max_retries))

    def next_user_agent(self) -> str:
        """Havuzdan sıradaki User-Agent başlığını döndürür."""
        if not USER_AGENTS:
            return DEFAULT_HEADERS["User-Agent"]
        ua = USER_AGENTS[self._ua_index % len(USER_AGENTS)]
        self._ua_index += 1
        return ua

    def _get_loop_bucket(self) -> dict[str, Any]:
        """Aktif event loop'a bağlı izole lock/semaphore havuzu (loop kapanınca GC ile silinir)."""
        loop = asyncio.get_running_loop()
        bucket = self._loop_state.get(loop)
        if bucket is None:
            bucket = {"mod_sems": {}, "dom_sems": {}, "dom_locks": {}}
            self._loop_state[loop] = bucket
        return bucket

    def _get_module_semaphore(self, module: str) -> asyncio.Semaphore:
        mod_sems = self._get_loop_bucket()["mod_sems"]
        if module not in mod_sems:
            limit = MODULE_CONCURRENCY.get(module, MODULE_CONCURRENCY["default"])
            mod_sems[module] = asyncio.Semaphore(limit)
        return mod_sems[module]

    def _get_domain_semaphore(self, domain: str) -> asyncio.Semaphore:
        dom_sems = self._get_loop_bucket()["dom_sems"]
        if domain not in dom_sems:
            dom_sems[domain] = asyncio.Semaphore(4)
        return dom_sems[domain]

    async def _throttle_domain(self, domain: str) -> None:
        dom_locks = self._get_loop_bucket()["dom_locks"]
        if domain not in dom_locks:
            dom_locks[domain] = asyncio.Lock()

        min_interval = DOMAIN_MIN_INTERVALS.get(domain, DOMAIN_MIN_INTERVALS["default"])
        if min_interval <= 0:
            return

        async with dom_locks[domain]:
            now = time.monotonic()
            last = self._domain_last_request.get(domain, 0.0)
            wait = min_interval - (now - last)
            if wait > 0:
                await asyncio.sleep(wait)
            self._domain_last_request[domain] = time.monotonic()

    def _compute_backoff(self, attempt: int, retry_after: Optional[str] = None) -> float:
        """Üstel geri çekilme + rastgele jitter hesaplar."""
        if retry_after:
            try:
                return min(self.backoff_max, max(0.1, float(retry_after)))
            except ValueError:
                pass
        exp_delay = self.backoff_base * (2 ** max(0, attempt - 1))
        jitter = random.uniform(0.0, min(0.5, exp_delay * 0.3))
        return min(self.backoff_max, exp_delay + jitter)

    def _build_client_kwargs(self, follow_redirects: bool = True) -> dict[str, Any]:
        from utils.opsec import AnonymousModeError, opsec

        kwargs: dict[str, Any] = {
            "follow_redirects": follow_redirects,
            "timeout": self.timeout,
        }
        if self._custom_transport is not None:
            kwargs["transport"] = self._custom_transport
            return kwargs

        # Fail-Closed Anonim Mod: Tor socks5h:// kurulamazsa ASLA doğrudan internete çıkma!
        if opsec.anonymous_mode:
            try:
                kwargs["transport"] = httpx.AsyncHTTPTransport(proxy=opsec.tor_proxy_url)
                return kwargs
            except Exception as exc:
                raise AnonymousModeError(
                    f"OPSEC FAIL-CLOSED: Tor transport ({opsec.tor_proxy_url}) başlatılamadı: {exc}"
                ) from exc

        transport = proxy_manager.build_httpx_transport()
        if transport is not None:
            kwargs["transport"] = transport
        return kwargs

    async def request(
        self,
        method: str,
        url: str,
        *,
        module: str = "default",
        headers: Optional[dict[str, str]] = None,
        params: Optional[dict[str, Any]] = None,
        json_body: Optional[Any] = None,
        data: Optional[Any] = None,
        timeout: Optional[float] = None,
        follow_redirects: bool = True,
        use_cache: Optional[bool] = None,
        cache_ttl: Optional[int] = None,
        rotate_ua: bool = True,
        client: Optional[httpx.AsyncClient] = None,
        cacheable_statuses: tuple[int, ...] = (200, 404),
    ) -> HTTPResult:
        """
        Dayanıklı HTTP isteği gönderir; önbellek, rate-limit, backoff ve
        kısmi hata toleransını otomatik yönetir.
        """
        from utils.opsec import AnonymousModeError, opsec

        method_upper = method.upper()
        effective_use_cache = False if (opsec.anonymous_mode and opsec.ephemeral_no_disk) else (
            self.use_cache if use_cache is None else use_cache
        )
        effective_ttl = self.cache_ttl if cache_ttl is None else cache_ttl
        effective_timeout = self.timeout if timeout is None else float(timeout)

        # Yalnızca GET/HEAD istekleri varsayılan olarak önbelleklenir (POST için açıkça izin verilmedikçe değil)
        can_cache = effective_use_cache and method_upper in ("GET", "HEAD") and self.cache is not None
        if can_cache:
            cached = self.cache.get(method_upper, url, params=params, body=json_body, use_cache=True)
            if cached is not None:
                hdrs = dict(cached.get("headers") or {})
                return HTTPResult(
                    ok=200 <= cached["status_code"] < 400,
                    url=cached.get("url", url),
                    status_code=cached["status_code"],
                    text=cached.get("text", ""),
                    headers=hdrs,
                    raw_headers=httpx.Headers(hdrs),
                    from_cache=True,
                    attempts=0,
                )

        domain = urlparse(url).netloc.lower()
        mod_sem = self._get_module_semaphore(module)
        dom_sem = self._get_domain_semaphore(domain or "local")

        req_headers = dict(DEFAULT_HEADERS)
        if rotate_ua or opsec.anonymous_mode:
            req_headers["User-Agent"] = self.next_user_agent()
        if headers:
            req_headers.update(headers)
        if opsec.anonymous_mode:
            req_headers = opsec.sanitize_headers(req_headers)

        last_error: Optional[str] = None
        last_status: Optional[int] = None
        last_text: str = ""
        last_headers: dict[str, str] = {}
        last_raw_headers: Optional[httpx.Headers] = None

        async with mod_sem:
            async with dom_sem:
                owns_client = client is None
                try:
                    active_client = client or httpx.AsyncClient(**self._build_client_kwargs(follow_redirects))
                except AnonymousModeError as exc:
                    return HTTPResult(ok=False, url=url, error=str(exc), attempts=0)
                try:
                    for attempt in range(1, self.max_retries + 1):
                        await self._throttle_domain(domain or "local")
                        try:
                            resp = await active_client.request(
                                method_upper,
                                url,
                                headers=req_headers,
                                params=params,
                                json=json_body,
                                data=data,
                                timeout=effective_timeout,
                                follow_redirects=follow_redirects,
                            )
                            last_status = resp.status_code
                            last_text = resp.text
                            last_headers = dict(resp.headers)
                            last_raw_headers = resp.headers

                            if resp.status_code in RETRYABLE_STATUS_CODES and attempt < self.max_retries:
                                delay = self._compute_backoff(attempt, resp.headers.get("Retry-After"))
                                await asyncio.sleep(delay)
                                continue

                            if can_cache and resp.status_code in cacheable_statuses and len(last_text) <= MAX_CACHE_BODY_CHARS:
                                self.cache.set(
                                    method_upper,
                                    url,
                                    status_code=resp.status_code,
                                    headers=last_headers,
                                    text=last_text,
                                    params=params,
                                    body=json_body,
                                    ttl=effective_ttl,
                                    use_cache=True,
                                )

                            return HTTPResult(
                                ok=200 <= resp.status_code < 400,
                                url=str(resp.url),
                                status_code=resp.status_code,
                                text=last_text,
                                headers=last_headers,
                                raw_headers=last_raw_headers,
                                from_cache=False,
                                attempts=attempt,
                            )
                        except (httpx.TimeoutException, httpx.ConnectError, httpx.RemoteProtocolError) as exc:
                            last_error = f"{type(exc).__name__}: {exc}"
                            if attempt < self.max_retries:
                                await asyncio.sleep(self._compute_backoff(attempt))
                                continue
                        except Exception as exc:
                            last_error = str(exc)
                            break
                finally:
                    if owns_client:
                        await active_client.aclose()

        return HTTPResult(
            ok=False,
            url=url,
            status_code=last_status,
            text=last_text,
            headers=last_headers,
            raw_headers=last_raw_headers,
            error=last_error or (f"HTTP {last_status}" if last_status else "İstek başarısız"),
            from_cache=False,
            attempts=self.max_retries,
        )

    async def get(self, url: str, **kwargs: Any) -> HTTPResult:
        return await self.request("GET", url, **kwargs)

    async def head(self, url: str, **kwargs: Any) -> HTTPResult:
        return await self.request("HEAD", url, **kwargs)

    async def post(self, url: str, **kwargs: Any) -> HTTPResult:
        kwargs.setdefault("use_cache", False)
        return await self.request("POST", url, **kwargs)


# Proje genelinde merkezi HTTP istemci örneği
http_client = ResilientHTTPClient()


def configure_http_client(
    *,
    use_cache: Optional[bool] = None,
    cache_ttl: Optional[int] = None,
    timeout: Optional[float] = None,
    max_retries: Optional[int] = None,
) -> None:
    """Global HTTP istemcisinin çalışma zamanı ayarlarını günceller."""
    http_client.configure(
        use_cache=use_cache,
        cache_ttl=cache_ttl,
        timeout=timeout,
        max_retries=max_retries,
    )


async def request_with_retry(
    method: str,
    url: str,
    **kwargs: Any,
) -> Optional[HTTPResult]:
    """Global `http_client.request` için kolaylaştırıcı sarmalayıcı; ağ hatasında `None` döner."""
    res = await http_client.request(method, url, **kwargs)
    if res.status_code is None and not res.ok:
        return None
    return res
