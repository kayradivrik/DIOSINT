"""
modules/darkweb.py — Tor Hidden Services (.onion) Arama Modülü
===============================================================
Ahmia.fi arama indeksini merkezi ResilientHTTPClient (Tor/proxy,
TTL önbellek ve backoff destekli) üzerinden sorgular.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import quote_plus

from bs4 import BeautifulSoup
from rich.table import Table

from config import DEFAULT_TIMEOUT, console
from core.confidence import evaluate_confidence
from utils.http_client import ResilientHTTPClient, http_client


async def search_darkweb(
    query: str,
    *,
    client: ResilientHTTPClient = http_client,
) -> list[dict[str, Any]]:
    console.print(f"\n[*] Dark web query: [yellow]{query}[/]")
    url = f"https://ahmia.fi/search/?q={quote_plus(query)}"

    res = await client.get(url, module="darkweb", timeout=DEFAULT_TIMEOUT)
    if res.status_code == 200:
        return _parse_ahmia_results(res.text)
    if res.error:
        console.print(f"[red][!] Bağlantı hatası: {res.error}[/]")
    else:
        console.print(f"[red][!] Ahmia HTTP {res.status_code} döndürdü[/]")
    return []


def _parse_ahmia_results(html_text: str) -> list[dict[str, Any]]:
    soup = BeautifulSoup(html_text, "lxml")
    results: list[dict[str, Any]] = []
    conf = evaluate_confidence("darkweb_index").to_dict()

    for li in soup.select("li.result"):
        title_el = li.select_one("a")
        snippet_el = li.select_one("p")
        if title_el and title_el.get("href"):
            results.append(
                {
                    "title": title_el.get_text(strip=True),
                    "url": str(title_el["href"]).replace("/search/redirect?search_result=", ""),
                    "snippet": snippet_el.get_text(strip=True) if snippet_el else "",
                    "confidence": conf,
                }
            )

    _display_darkweb_results(results)
    return results


def _display_darkweb_results(results: list[dict[str, Any]]) -> None:
    if not results:
        console.print("[yellow][-] Eşleşen .onion indeksi bulunamadı.[/]")
        return

    table = Table(title="Tor (.onion) Search Results", show_header=True, header_style="bold magenta")
    table.add_column("Title", style="cyan")
    table.add_column("Onion URL", style="dim")

    for r in results[:10]:
        table.add_row(r["title"][:50], r["url"])

    console.print(table)
