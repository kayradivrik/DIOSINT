"""
api_clients/shodan_client.py — Shodan API İstemcisi
===================================================
Merkezi ResilientHTTPClient (önbellek, backoff, Tor/proxy) üzerinden
Shodan API sorgularını yürütür.
"""

from __future__ import annotations

from typing import Any

from rich.table import Table

from config import DEFAULT_TIMEOUT, SHODAN_API_KEY, console
from utils.http_client import ResilientHTTPClient, http_client

SHODAN_BASE = "https://api.shodan.io"


async def search_shodan(
    query: str,
    limit: int = 10,
    *,
    client: ResilientHTTPClient = http_client,
) -> dict[str, Any]:
    if not SHODAN_API_KEY:
        console.print("[yellow]⚠️  SHODAN_API_KEY tanımlı değil. .env dosyasını düzenleyin.[/]")
        return {"error": "API key eksik"}

    params = {
        "key": SHODAN_API_KEY,
        "query": query,
        "minify": "true",
    }

    res = await client.get(
        f"{SHODAN_BASE}/shodan/host/search",
        params=params,
        module="ip",
        timeout=DEFAULT_TIMEOUT,
    )
    if res.status_code == 200:
        data = res.safe_json({}) or {}
        if not isinstance(data, dict):
            return {"error": "Shodan geçersiz JSON döndürdü"}
        results = _parse_shodan_results(data, limit)
        _display_shodan_results(query, results, data.get("total", 0))
        return {"query": query, "total": data.get("total", 0), "results": results}
    if res.status_code == 401:
        console.print("[red]❌ Shodan API key geçersiz.[/]")
        return {"error": "Geçersiz API key"}
    return {"error": res.error or f"HTTP {res.status_code}: {res.text[:200]}"}


async def get_host_info(
    ip: str,
    *,
    client: ResilientHTTPClient = http_client,
) -> dict[str, Any]:
    if not SHODAN_API_KEY:
        return {"error": "API key eksik"}

    res = await client.get(
        f"{SHODAN_BASE}/shodan/host/{ip}",
        params={"key": SHODAN_API_KEY},
        module="ip",
        timeout=DEFAULT_TIMEOUT,
    )
    if res.status_code == 200:
        return res.safe_json({}) or {}
    return {"error": res.error or f"HTTP {res.status_code}"}


def _parse_shodan_results(data: dict[str, Any], limit: int) -> list[dict[str, Any]]:
    matches = data.get("matches", [])[:limit]
    return [
        {
            "ip":        m.get("ip_str", ""),
            "port":      m.get("port"),
            "org":       m.get("org", ""),
            "country":   m.get("location", {}).get("country_name", ""),
            "city":      m.get("location", {}).get("city", ""),
            "product":   m.get("product", ""),
            "version":   m.get("version", ""),
            "cpe":       m.get("cpe", []),
            "vulns":     list(m.get("vulns", {}).keys()),
            "timestamp": m.get("timestamp", ""),
        }
        for m in matches
    ]


def _display_shodan_results(query: str, results: list[dict[str, Any]], total: int) -> None:
    table = Table(
        title=f'🔍 Shodan: "{query}" — {total} toplam sonuç',
        show_header=True,
        header_style="bold magenta",
    )
    table.add_column("IP", style="cyan")
    table.add_column("Port", justify="center")
    table.add_column("Ürün")
    table.add_column("Org")
    table.add_column("Ülke")
    table.add_column("CVE'ler", style="red")

    for r in results:
        table.add_row(
            r["ip"],
            str(r["port"]),
            f"{r['product']} {r['version']}".strip() or "—",
            r["org"] or "—",
            r["country"] or "—",
            ", ".join(r["vulns"][:3]) if r["vulns"] else "—",
        )

    console.print(table)
