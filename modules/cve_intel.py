"""
modules/cve_intel.py — Pasif CVE & CISA KEV Eşleştirme (Vulnerability Intel)
=============================================================================
Verilen yazılım/banner bilgisini (ör. `nginx/1.18.0`, `apache/2.4.49`,
`openssl 1.1.1k`, `CVE-2021-44228`) pasif olarak NVD API 2.0 ve CISA KEV
(Known Exploited Vulnerabilities) kataloğuyla eşleştirir.
Hiçbir hedefe tarama veya exploit paketi göndermez — saf zafiyet istihbaratıdır.
"""

from __future__ import annotations

import re
from typing import Any

from rich.console import Console
from rich.table import Table

from utils.http_client import request_with_retry

console = Console()

# Bilinen yüksek profilli CISA KEV / kritik sürüm hızlı yerleşik indeks (çevrimdışı fallback)
BUILTIN_KEV_SAMPLE: dict[str, dict[str, Any]] = {
    "CVE-2021-44228": {
        "cve_id": "CVE-2021-44228",
        "product": "Apache Log4j2",
        "severity": "CRITICAL",
        "cvss": 10.0,
        "in_kev": True,
        "summary": "Apache Log4j2 JNDI remote code execution (Log4Shell).",
    },
    "CVE-2021-41773": {
        "cve_id": "CVE-2021-41773",
        "product": "Apache HTTP Server 2.4.49",
        "severity": "HIGH",
        "cvss": 7.5,
        "in_kev": True,
        "summary": "Path traversal and file disclosure in Apache HTTP Server 2.4.49.",
    },
    "CVE-2024-3094": {
        "cve_id": "CVE-2024-3094",
        "product": "XZ Utils 5.6.0/5.6.1",
        "severity": "CRITICAL",
        "cvss": 10.0,
        "in_kev": False,
        "summary": "Malicious backdoor in XZ Utils liblzma.",
    },
    "CVE-2023-44487": {
        "cve_id": "CVE-2023-44487",
        "product": "HTTP/2 Rapid Reset",
        "severity": "HIGH",
        "cvss": 7.5,
        "in_kev": True,
        "summary": "HTTP/2 Rapid Reset denial-of-service vulnerability.",
    },
    "CVE-2024-6387": {
        "cve_id": "CVE-2024-6387",
        "product": "OpenSSH (regreSSHion)",
        "severity": "HIGH",
        "cvss": 8.1,
        "in_kev": False,
        "summary": "Signal handler race condition in OpenSSH server (sshd).",
    },
}


def parse_banner_query(raw: str) -> tuple[str, str]:
    """Banner veya sorgu metnini (ürün, sürüm) ikilisine ayırır. Örn: 'nginx/1.18.0' -> ('nginx', '1.18.0')."""
    text = raw.strip()
    m = re.match(r"^([A-Za-z0-9._\- ]+?)[/\s]+v?(\d+(?:\.\d+){1,3}[A-Za-z0-9._\-]*)$", text)
    if m:
        return m.group(1).strip(), m.group(2).strip()
    return text, ""


async def lookup_cve_intel(query: str, *, limit: int = 10, display: bool = True) -> dict[str, Any]:
    """Verilen CVE ID, ürün/sürüm veya servis banner'ı için pasif CVE/KEV istihbaratı toplar."""
    clean_q = query.strip()
    is_cve_id = bool(re.match(r"^CVE-\d{4}-\d{4,}$", clean_q, re.I))
    product, version = parse_banner_query(clean_q)

    cves: list[dict[str, Any]] = []
    sources_used: list[str] = []

    # 1. NVD API 2.0 (pasif, ücretsiz, API key opsiyonel)
    nvd_params: dict[str, Any] = {"resultsPerPage": min(max(limit, 1), 20)}
    if is_cve_id:
        nvd_params["cveId"] = clean_q.upper()
    else:
        nvd_params["keywordSearch"] = f"{product} {version}".strip()

    resp = await request_with_retry(
        "GET",
        "https://services.nvd.nist.gov/rest/json/cves/2.0",
        params=nvd_params,
        timeout=12.0,
    )
    if resp is not None and resp.status_code == 200:
        try:
            data = resp.json()
            sources_used.append("NVD API 2.0")
            for item in (data.get("vulnerabilities") or [])[:limit]:
                cve = item.get("cve") or {}
                cve_id = cve.get("id", "")
                descs = cve.get("descriptions") or []
                summary = next((d.get("value", "") for d in descs if d.get("lang") == "en"), "")
                metrics = cve.get("metrics") or {}
                cvss_score: float | None = None
                severity = "UNKNOWN"
                for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                    arr = metrics.get(key)
                    if arr and isinstance(arr, list):
                        cdata = arr[0].get("cvssData") or {}
                        cvss_score = cdata.get("baseScore")
                        severity = cdata.get("baseSeverity") or arr[0].get("baseSeverity") or "UNKNOWN"
                        break
                in_kev = bool(cve.get("cisaExploitAdd")) or (cve_id in BUILTIN_KEV_SAMPLE and BUILTIN_KEV_SAMPLE[cve_id]["in_kev"])
                cves.append(
                    {
                        "cve_id": cve_id,
                        "severity": str(severity).upper(),
                        "cvss": cvss_score,
                        "in_kev": in_kev,
                        "published": (cve.get("published") or "")[:10],
                        "summary": summary[:280],
                        "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                    }
                )
        except Exception:
            pass

    # 2. Çevrimdışı yerleşik KEV fallback (NVD erişilemezse veya doğrudan bilinen CVE sorulduysa)
    if not cves:
        q_low = clean_q.lower()
        for cid, entry in BUILTIN_KEV_SAMPLE.items():
            if q_low == cid.lower() or q_low in entry["product"].lower() or (product and product.lower() in entry["product"].lower()):
                cves.append(
                    {
                        "cve_id": entry["cve_id"],
                        "severity": entry["severity"],
                        "cvss": entry["cvss"],
                        "in_kev": entry["in_kev"],
                        "published": "",
                        "summary": entry["summary"],
                        "url": f"https://nvd.nist.gov/vuln/detail/{entry['cve_id']}",
                    }
                )
        if cves:
            sources_used.append("DIOSINT Builtin KEV Index")

    kev_count = sum(1 for c in cves if c.get("in_kev"))
    critical_count = sum(1 for c in cves if c.get("severity") in ("CRITICAL", "HIGH"))

    result = {
        "query": clean_q,
        "product": product,
        "version": version,
        "sources": sources_used,
        "total_found": len(cves),
        "kev_count": kev_count,
        "high_or_critical_count": critical_count,
        "cves": cves,
    }

    if display:
        _display_cve_result(result)

    return result


def _display_cve_result(result: dict[str, Any]) -> None:
    console.print(f"\n[bold cyan]Pasif CVE & CISA KEV İstihbaratı:[/bold cyan] {result['query']}")
    cves = result.get("cves", [])
    if not cves:
        console.print("[yellow]Eşleşen CVE kaydı bulunamadı (veya NVD API hız sınırına ulaşıldı).[/yellow]")
        return

    table = Table(title=f"Bulunan CVE Kayıtları ({len(cves)}) — KEV: {result['kev_count']}", show_lines=True)
    table.add_column("CVE ID", style="bold cyan")
    table.add_column("Seviye", style="bold")
    table.add_column("CVSS", style="yellow")
    table.add_column("CISA KEV", style="red")
    table.add_column("Özet", style="white")
    for c in cves:
        sev = c["severity"]
        sev_color = {"CRITICAL": "bold red", "HIGH": "red", "MEDIUM": "yellow", "LOW": "green"}.get(sev, "white")
        table.add_row(
            c["cve_id"],
            f"[{sev_color}]{sev}[/{sev_color}]",
            str(c["cvss"]) if c["cvss"] is not None else "-",
            "EVET" if c["in_kev"] else "Hayır",
            c["summary"][:140],
        )
    console.print(table)
