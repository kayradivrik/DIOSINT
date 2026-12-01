"""
modules/waf_detector.py — WAF & CDN Parmak İzi Modülü (WAFW00F-tarzı, Pasif)
=============================================================================
Hedef URL/domain için standart bir HTTP GET isteği göndererek yanıt başlıkları,
çerezler (Set-Cookie), sunucu imzası ve CNAME/ASN ipuçları üzerinden WAF ve CDN
sağlayıcılarını tespit eder. Agresif payload veya bypass denemesi yapmaz.
"""

from __future__ import annotations

import re
from typing import Any

from rich.console import Console
from rich.table import Table

from utils.http_client import request_with_retry
from utils.validators import sanitize_domain

console = Console()

# (Sağlayıcı Adı, Kategori, Header/Cookie/Server İmza Kuralları)
WAF_SIGNATURES: list[dict[str, Any]] = [
    {
        "name": "Cloudflare",
        "category": "WAF / CDN",
        "headers": ["cf-ray", "cf-cache-status", "cf-mitigated", "cf-request-id"],
        "server": [r"cloudflare"],
        "cookies": [r"__cf_bm", r"__cflb", r"cf_clearance", r"__cfduid"],
    },
    {
        "name": "Akamai",
        "category": "WAF / CDN",
        "headers": ["x-akamai-transformed", "akamai-grn", "x-akamai-request-id", "akamai-origin-hop"],
        "server": [r"akamaighost", r"akamai"],
        "cookies": [r"ak_bmsc", r"bm_sv", r"bm_sz", r"_abck"],
    },
    {
        "name": "AWS CloudFront / AWS WAF",
        "category": "WAF / CDN",
        "headers": ["x-amz-cf-id", "x-amz-cf-pop", "x-amzn-requestid", "x-amzn-errortype"],
        "server": [r"cloudfront", r"awselb", r"amazon"],
        "cookies": [r"awsalb", r"awsalbcors", r"aws-waf-token"],
    },
    {
        "name": "Imperva / Incapsula",
        "category": "WAF",
        "headers": ["x-iinfo", "x-cdn"],
        "server": [r"incapsula", r"imperva"],
        "cookies": [r"incap_ses_", r"visid_incap_", r"nlbi_"],
    },
    {
        "name": "Sucuri CloudProxy",
        "category": "WAF / CDN",
        "headers": ["x-sucuri-id", "x-sucuri-cache", "x-sucuri-block"],
        "server": [r"sucuri"],
        "cookies": [r"sucuri_cloudproxy"],
    },
    {
        "name": "F5 BIG-IP ASM",
        "category": "WAF / Load Balancer",
        "headers": ["x-wa-info", "x-cnection"],
        "server": [r"big-?ip", r"f5"],
        "cookies": [r"bigipserver", r"^ts[0-9a-f]{6,8}="],
    },
    {
        "name": "Fastly",
        "category": "CDN / Edge",
        "headers": ["x-fastly-request-id", "fastly-restarts", "x-served-by", "x-timer"],
        "server": [r"fastly", r"varnish"],
        "cookies": [],
    },
    {
        "name": "Azure Front Door / Azure WAF",
        "category": "WAF / CDN",
        "headers": ["x-azure-ref", "x-fd-healthprobe", "x-msedge-ref"],
        "server": [r"microsoft-azure", r"ecacc"],
        "cookies": [r"arraffinity"],
    },
    {
        "name": "DDoS-Guard",
        "category": "WAF / DDoS Protection",
        "headers": [],
        "server": [r"ddos-guard"],
        "cookies": [r"__ddg1_", r"__ddg2_"],
    },
    {
        "name": "ModSecurity",
        "category": "WAF",
        "headers": ["x-mod-security", "mod_security"],
        "server": [r"mod_security", r"modsecurity", r"noyb"],
        "cookies": [],
    },
    {
        "name": "Vercel Edge Network",
        "category": "CDN / Edge",
        "headers": ["x-vercel-id", "x-vercel-cache"],
        "server": [r"vercel"],
        "cookies": [],
    },
    {
        "name": "Netlify Edge",
        "category": "CDN / Edge",
        "headers": ["x-nf-request-id"],
        "server": [r"netlify"],
        "cookies": [],
    },
    {
        "name": "StackPath / MaxCDN",
        "category": "WAF / CDN",
        "headers": ["x-sp-url", "x-sp-wl", "x-hw"],
        "server": [r"stackpath", r"netdna"],
        "cookies": [],
    },
    {
        "name": "Barracuda WAF",
        "category": "WAF",
        "headers": [],
        "server": [r"barracuda"],
        "cookies": [r"barra_counter_session", r"bni__barracuda"],
    },
]


def match_waf_signatures(
    headers: dict[str, str],
    set_cookies: list[str] | None = None,
) -> list[dict[str, Any]]:
    """HTTP başlıkları ve Set-Cookie listesi üzerinde pasif WAF/CDN imza eşleştirmesi yapar."""
    norm_headers = {k.lower(): str(v) for k, v in (headers or {}).items()}
    server_val = norm_headers.get("server", "").lower()
    via_val = norm_headers.get("via", "").lower()
    cookie_blob = "\n".join(set_cookies or [])
    if not cookie_blob and "set-cookie" in norm_headers:
        cookie_blob = norm_headers["set-cookie"]

    detected: list[dict[str, Any]] = []

    for sig in WAF_SIGNATURES:
        evidence: list[str] = []

        for h in sig["headers"]:
            if h in norm_headers:
                if h == "x-cdn" and "incapsula" not in norm_headers[h].lower() and "imperva" not in norm_headers[h].lower():
                    continue
                if h == "x-served-by" and "cache-" not in norm_headers[h].lower():
                    continue
                evidence.append(f"Header `{h}: {norm_headers[h][:80]}`")

        for pat in sig["server"]:
            if re.search(pat, server_val, re.I) or re.search(pat, via_val, re.I):
                evidence.append(f"Server/Via match `{pat}` ({norm_headers.get('server') or norm_headers.get('via')})")

        for cpat in sig["cookies"]:
            if re.search(cpat, cookie_blob, re.I):
                evidence.append(f"Cookie match `{cpat}`")

        if evidence:
            confidence = "high" if len(evidence) >= 2 else "medium"
            detected.append(
                {
                    "provider": sig["name"],
                    "category": sig["category"],
                    "confidence": confidence,
                    "evidence": evidence,
                }
            )

    return detected


async def detect_waf(target: str, *, display: bool = True) -> dict[str, Any]:
    """Hedef domain/URL için pasif WAF & CDN parmak izi tespiti yapar."""
    raw_target = target.strip()
    if raw_target.startswith(("http://", "https://")):
        url = raw_target
        domain = sanitize_domain(raw_target)
    else:
        domain = sanitize_domain(raw_target)
        url = f"https://{domain}"

    resp = await request_with_retry("GET", url, timeout=12.0, follow_redirects=True)
    if resp is None and url.startswith("https://"):
        url = f"http://{domain}"
        resp = await request_with_retry("GET", url, timeout=12.0, follow_redirects=True)

    if resp is None:
        result = {
            "target": domain,
            "url": url,
            "reachable": False,
            "status_code": None,
            "detected": [],
            "server": "",
            "headers_sample": {},
            "error": "Hedef HTTP/HTTPS üzerinden erişilemedi.",
        }
        if display:
            console.print(f"[red]✗ WAF taraması başarısız: {url} erişilemedi.[/red]")
        return result

    headers_dict = dict(resp.headers)
    set_cookies = resp.headers.get_list("set-cookie") if hasattr(resp.headers, "get_list") else []
    detected = match_waf_signatures(headers_dict, set_cookies)

    result = {
        "target": domain,
        "url": str(resp.url),
        "reachable": True,
        "status_code": resp.status_code,
        "detected": detected,
        "waf_present": len(detected) > 0,
        "server": headers_dict.get("server", ""),
        "headers_sample": {
            k: v
            for k, v in headers_dict.items()
            if k.lower() in ("server", "via", "x-powered-by", "cf-ray", "x-amz-cf-id", "x-cdn", "x-vercel-id", "x-nf-request-id", "x-azure-ref", "x-sucuri-id")
        },
    }

    if display:
        _display_waf_result(result)

    return result


def _display_waf_result(result: dict[str, Any]) -> None:
    console.print(f"\n[bold cyan]WAF & CDN Parmak İzi:[/bold cyan] {result['url']} (HTTP {result['status_code']})")
    detected = result.get("detected", [])
    if not detected:
        console.print("[yellow]Bilinen bir WAF/CDN imzası tespit edilmedi (doğrudan sunucu veya özel yapılandırma olabilir).[/yellow]")
        if result.get("server"):
            console.print(f"  [dim]Server header: {result['server']}[/dim]")
        return

    table = Table(title="Tespit Edilen WAF / CDN Sağlayıcıları", show_lines=True)
    table.add_column("Sağlayıcı", style="bold green")
    table.add_column("Kategori", style="cyan")
    table.add_column("Güven", style="yellow")
    table.add_column("Kanıtlar", style="white")
    for item in detected:
        table.add_row(
            item["provider"],
            item["category"],
            item["confidence"].upper(),
            "\n".join(item["evidence"]),
        )
    console.print(table)
