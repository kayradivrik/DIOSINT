"""
api_clients/virustotal_client.py — VirusTotal v3 API İstemcisi
==============================================================
Merkezi ResilientHTTPClient (önbellek, backoff, Tor/proxy) üzerinden
VirusTotal v3 domain ve URL itibar analizi yapar.
"""

from __future__ import annotations

import base64
from typing import Any

from rich.panel import Panel
from rich.table import Table

from config import DEFAULT_TIMEOUT, VIRUSTOTAL_API_KEY, console
from utils.http_client import ResilientHTTPClient, http_client

VT_BASE = "https://www.virustotal.com/api/v3"


async def analyze_url(
    url: str,
    *,
    client: ResilientHTTPClient = http_client,
) -> dict[str, Any]:
    if not VIRUSTOTAL_API_KEY:
        console.print("[!] VIRUSTOTAL_API_KEY not configured in .env")
        return {"error": "API key missing"}

    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    headers = {"x-apikey": VIRUSTOTAL_API_KEY, "Accept": "application/json"}

    res = await client.get(f"{VT_BASE}/urls/{url_id}", headers=headers, module="web_recon", timeout=DEFAULT_TIMEOUT)
    if res.status_code == 200:
        payload = res.safe_json({})
        if not isinstance(payload, dict):
            return {"error": "VirusTotal geçersiz JSON yanıtı döndürdü"}
        result = _parse_vt_result(payload, url, "url")
        _display_vt_results(result)
        return result
    if res.status_code == 404:
        return await _submit_url(url, headers=headers, client=client)
    return {"error": res.error or f"HTTP {res.status_code}"}


async def _submit_url(
    url: str,
    *,
    headers: dict[str, str],
    client: ResilientHTTPClient = http_client,
) -> dict[str, Any]:
    res = await client.post(
        f"{VT_BASE}/urls",
        headers=headers,
        data={"url": url},
        module="web_recon",
        timeout=DEFAULT_TIMEOUT,
    )
    if res.status_code == 200:
        return {"status": "submitted", "message": "URL gönderildi. Birkaç saniye sonra tekrar deneyin."}
    return {"error": res.error or f"Submission failed: HTTP {res.status_code}"}


async def analyze_domain(
    domain: str,
    *,
    client: ResilientHTTPClient = http_client,
) -> dict[str, Any]:
    if not VIRUSTOTAL_API_KEY:
        return {"error": "API key missing"}

    headers = {"x-apikey": VIRUSTOTAL_API_KEY, "Accept": "application/json"}
    res = await client.get(f"{VT_BASE}/domains/{domain}", headers=headers, module="web_recon", timeout=DEFAULT_TIMEOUT)
    if res.status_code == 200:
        payload = res.safe_json({})
        if not isinstance(payload, dict):
            return {"error": "VirusTotal geçersiz JSON yanıtı döndürdü"}
        result = _parse_vt_result(payload, domain, "domain")
        _display_vt_results(result)
        return result
    return {"error": res.error or f"HTTP {res.status_code}"}


def _parse_vt_result(data: dict[str, Any], target: str, target_type: str) -> dict[str, Any]:
    attrs = data.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    return {
        "target": target,
        "type": target_type,
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "harmless": stats.get("harmless", 0),
        "undetected": stats.get("undetected", 0),
        "reputation": attrs.get("reputation", 0),
        "categories": attrs.get("categories", {}),
        "last_analysis_date": attrs.get("last_analysis_date"),
        "tags": attrs.get("tags", []),
    }


def _display_vt_results(data: dict[str, Any]) -> None:
    malicious = data.get("malicious", 0)
    suspicious = data.get("suspicious", 0)

    verdict = (
        "[bold red][!] MALICIOUS[/]" if malicious > 0
        else "[bold yellow][?] SUSPICIOUS[/]" if suspicious > 0
        else "[bold green][+] CLEAN[/]"
    )

    table = Table(show_header=False, box=None, padding=(0, 2))
    table.add_column("Field", style="bold cyan")
    table.add_column("Value")

    table.add_row("Target", str(data.get("target", "")))
    table.add_row("Verdict", verdict)
    table.add_row("Malicious Engines", str(malicious))
    table.add_row("Suspicious Engines", str(suspicious))
    table.add_row("Clean Engines", str(data.get("harmless", 0)))
    table.add_row("Reputation Score", str(data.get("reputation", 0)))

    if data.get("tags"):
        table.add_row("Tags", ", ".join(data["tags"]))

    console.print(Panel(table, title="VirusTotal Results", border_style="red" if malicious > 0 else "green"))
