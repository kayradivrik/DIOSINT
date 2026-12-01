"""
modules/username_lookup.py — Kullanıcı Adı İstihbaratı (YAML Kural & Güven Skorlu)
===================================================================================
- Platform kurallarını rules/platforms.yaml (+ config.USERNAME_PLATFORMS) üzerinden yükler.
- Merkezi ResilientHTTPClient ile rate-limit, backoff, UA rotasyonu, TTL önbellek
  ve kısmi hata toleransı kullanır.
- GitHub API ve açık commit/event kayıtlarından profil + e-posta çıkarır (--pivot uyumlu).
- Her platform sonucuna standart ConfidenceScore (HIGH / MEDIUM / LOW) ekler.
"""

from __future__ import annotations

import asyncio
import sys
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import quote

from rich.progress import BarColumn, Progress, SpinnerColumn, TaskProgressColumn, TextColumn, TimeElapsedColumn
from rich.table import Table

from config import DEFAULT_TIMEOUT, GITHUB_TOKEN, console
from core.confidence import confidence_badge, evaluate_confidence
from core.models import ConfidenceScore
from core.plugin_manager import plugin_manager
from utils.http_client import ResilientHTTPClient, http_client
from utils.validators import is_valid_email


@dataclass
class PlatformResult:
    platform: str
    category: str
    url: str
    found: bool
    status_code: Optional[int] = None
    error: Optional[str] = None
    metadata: dict[str, Any] = field(default_factory=dict)
    confidence: ConfidenceScore = field(default_factory=lambda: evaluate_confidence("http_status_only"))
    from_cache: bool = False


async def _fetch_github_metadata(
    username: str,
    client: ResilientHTTPClient = http_client,
) -> dict[str, Any]:
    """GitHub public API ve açık event kayıtlarından profil + e-posta metadatasını çeker."""
    headers = {"Accept": "application/vnd.github.v3+json"}
    if GITHUB_TOKEN:
        headers["Authorization"] = f"Bearer {GITHUB_TOKEN}"

    user_res, events_res = await asyncio.gather(
        client.get(f"https://api.github.com/users/{username}", headers=headers, module="username", timeout=8.0),
        client.get(f"https://api.github.com/users/{username}/events/public", headers=headers, module="username", timeout=8.0),
    )

    meta: dict[str, Any] = {}
    emails: set[str] = set()

    if user_res.ok:
        try:
            data = user_res.json() or {}
            if data.get("email") and is_valid_email(str(data["email"])):
                emails.add(str(data["email"]).strip().lower())
            meta = {
                "name": data.get("name"),
                "bio": data.get("bio"),
                "company": data.get("company"),
                "location": data.get("location"),
                "blog": data.get("blog"),
                "twitter_username": data.get("twitter_username"),
                "public_repos": data.get("public_repos"),
                "followers": data.get("followers"),
                "following": data.get("following"),
                "created_at": data.get("created_at"),
                "avatar_url": data.get("avatar_url"),
            }
        except Exception:
            pass

    if events_res.ok:
        try:
            events = events_res.json() or []
            if isinstance(events, list):
                for ev in events[:20]:
                    payload = ev.get("payload", {}) if isinstance(ev, dict) else {}
                    for commit in payload.get("commits", []) or []:
                        author = commit.get("author", {}) if isinstance(commit, dict) else {}
                        em = str(author.get("email", "")).strip().lower()
                        if em and is_valid_email(em) and not em.endswith("@users.noreply.github.com"):
                            emails.add(em)
        except Exception:
            pass

    if emails:
        meta["emails"] = sorted(emails)
    return meta


async def _check_platform(
    platform: str,
    info: dict[str, Any],
    username: str,
    client: ResilientHTTPClient = http_client,
) -> PlatformResult:
    """Tek bir platformu kısmi hata toleranslı olarak kontrol eder."""
    safe_user = quote(username.strip(), safe="._-@")
    url = info["url"].replace("{username}", safe_user)
    category = info.get("cat", "Genel")
    not_found_phrases = [p.lower() for p in info.get("not_found_phrases", [])] + [
        "user not found",
        "page not found",
        "bu sayfa mevcut değil",
    ]
    conf_mode = str(info.get("confidence_mode", "http_status_only"))

    res = await client.get(url, module="username", timeout=DEFAULT_TIMEOUT, follow_redirects=True)
    if res.error and res.status_code is None:
        return PlatformResult(
            platform=platform,
            category=category,
            url=url,
            found=False,
            error=res.error,
            confidence=evaluate_confidence("http_status_only", reason=f"İstek hatası: {res.error}"),
            from_cache=res.from_cache,
        )

    found = res.status_code == 200
    body_sample = (res.text or "")[:3000].lower()
    if found and any(term in body_sample for term in not_found_phrases):
        found = False

    meta: dict[str, Any] = {}
    if found and platform.lower() == "github":
        meta = await _fetch_github_metadata(username, client=client)

    if found:
        if platform.lower() == "github" and meta:
            conf = evaluate_confidence("api_verified", reason="GitHub Public API üzerinden profil doğrulandı")
        elif conf_mode == "content_match" and username.lower() in body_sample:
            conf = evaluate_confidence("content_match", reason=f"{platform} yanıt gövdesinde kullanıcı adı doğrulandı")
        else:
            conf = evaluate_confidence(
                "http_status_only",
                reason=f"Yalnızca HTTP {res.status_code} durum kodu eşleşmesi",
            )
    else:
        conf = evaluate_confidence("http_status_only", score_override=0.10, reason="Profil bulunamadı")

    return PlatformResult(
        platform=platform,
        category=category,
        url=url,
        found=found,
        status_code=res.status_code,
        metadata=meta,
        confidence=conf,
        from_cache=res.from_cache,
    )


async def lookup_username(
    username: str,
    *,
    client: ResilientHTTPClient = http_client,
    platforms: Optional[dict[str, dict[str, Any]]] = None,
    show_progress: bool = True,
) -> list[PlatformResult]:
    """Kullanıcı adını YAML kurallarından yüklenen 40+ platformda canlı ilerleme çubuğuyla arar."""
    active_platforms = platforms if platforms is not None else plugin_manager.load_platforms()
    console.print(f"\n[bold cyan]🔍 Kullanıcı adı taranıyor:[/] [yellow]{username}[/]")
    console.print(f"[dim]Kategorize {len(active_platforms)} platform sorgulanıyor...[/]\n")

    use_progress = show_progress and ("pytest" not in sys.modules) and len(active_platforms) > 0
    if not use_progress:
        tasks = [
            _check_platform(platform, info, username, client=client)
            for platform, info in active_platforms.items()
        ]
        return list(await asyncio.gather(*tasks))

    results: list[PlatformResult] = []
    found_cnt = 0
    cache_cnt = 0
    with Progress(
        SpinnerColumn(style="#d946ef"),
        TextColumn("[bold cyan]{task.description}"),
        BarColumn(bar_width=32, complete_style="#d946ef", finished_style="#10b981"),
        TaskProgressColumn(),
        TimeElapsedColumn(),
        console=console,
        transient=True,
    ) as progress:
        task_id = progress.add_task(f"0/{len(active_platforms)} platform", total=len(active_platforms))
        pending = [
            asyncio.create_task(_check_platform(platform, info, username, client=client))
            for platform, info in active_platforms.items()
        ]
        for coro in asyncio.as_completed(pending):
            res = await coro
            results.append(res)
            if res.found:
                found_cnt += 1
            if res.from_cache:
                cache_cnt += 1
            mark = "✓" if res.found else "·"
            progress.update(
                task_id,
                advance=1,
                description=f"{res.platform} {mark} | Bulunan: {found_cnt} | Cache: {cache_cnt}",
            )

    return results


def display_results(results: list[PlatformResult]) -> None:
    """Bulunan platform profillerini güven skorlarıyla birlikte Rich tablosunda gösterir."""
    found = [r for r in results if r.found]
    errors = [r for r in results if r.error]

    if not found:
        console.print("[yellow][-] Eşleşen profil bulunamadı.[/yellow]\n")
        return

    table = Table(title=f"Kullanıcı Adı İstihbaratı ({len(found)} profil bulundu)", border_style="#d946ef")
    table.add_column("Platform", style="bold #ec4899")
    table.add_column("Kategori", style="dim")
    table.add_column("Profil URL", style="cyan")
    table.add_column("HTTP", justify="center", style="green", width=6)
    table.add_column("Güven", width=16)

    for r in found:
        table.add_row(r.platform, r.category, r.url, str(r.status_code or "-"), confidence_badge(r.confidence))

    console.print(table)
    if errors:
        console.print(f"[dim]({len(errors)} platformda ağ/zaman aşımı nedeniyle kısmi hata tolere edildi)[/dim]")
    console.print()


def to_dict_list(results: list[PlatformResult]) -> list[dict[str, Any]]:
    """Sonuçları serileştirilebilir sözlük listesine dönüştürür."""
    return [
        {
            "source": "username_lookup",
            "type": "username",
            "platform": r.platform,
            "category": r.category,
            "value": r.url if r.found else "",
            "found": r.found,
            "status_code": r.status_code,
            "error": r.error,
            "metadata": r.metadata,
            "confidence": r.confidence.to_dict(),
            "from_cache": r.from_cache,
        }
        for r in results
        if r.found
    ]
