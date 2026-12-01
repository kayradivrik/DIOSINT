"""
modules/takeover_check.py — Subdomain Takeover Risk Denetleyici (Pasif Tespit)
===============================================================================
Bir subdomain veya domainin CNAME kaydını Google DoH üzerinden sorgular;
bilinen bulut/SaaS sağlayıcılarına işaret eden boşta kalmış (dangling) CNAME
kayıtlarını ve opsiyonel HTTP hata parmak izlerini tespit eder.
Sadece tespit amaçlıdır; hiçbir kaynak oluşturma/ele geçirme işlemi yapmaz.
"""

from __future__ import annotations

from typing import Any

from rich.console import Console
from rich.table import Table

from utils.http_client import request_with_retry
from utils.validators import sanitize_domain

console = Console()

# Bilinen Subdomain Takeover sağlayıcı CNAME kalıpları ve HTTP parmak izleri
TAKEOVER_FINGERPRINTS: list[dict[str, Any]] = [
    {
        "service": "GitHub Pages",
        "cname_patterns": [".github.io"],
        "http_fingerprints": ["There isn't a GitHub Pages site here."],
    },
    {
        "service": "AWS S3",
        "cname_patterns": [".s3.amazonaws.com", ".s3-website"],
        "http_fingerprints": ["NoSuchBucket", "The specified bucket does not exist"],
    },
    {
        "service": "Heroku",
        "cname_patterns": [".herokudns.com", ".herokuapp.com"],
        "http_fingerprints": ["No such app", "herokucdn.com/error-pages/no-such-app"],
    },
    {
        "service": "Azure App Service / Blob",
        "cname_patterns": [".azurewebsites.net", ".cloudapp.net", ".blob.core.windows.net", ".azureedge.net"],
        "http_fingerprints": ["404 Web Site not found", "The resource you are looking for has been removed"],
    },
    {
        "service": "Netlify",
        "cname_patterns": [".netlify.app", ".netlify.com"],
        "http_fingerprints": ["Not Found - Request ID:"],
    },
    {
        "service": "Fastly",
        "cname_patterns": [".fastly.net"],
        "http_fingerprints": ["Fastly error: unknown domain"],
    },
    {
        "service": "Shopify",
        "cname_patterns": ["shops.myshopify.com"],
        "http_fingerprints": ["Sorry, this shop is currently unavailable."],
    },
    {
        "service": "Tumblr",
        "cname_patterns": ["domains.tumblr.com"],
        "http_fingerprints": ["Whatever you were looking for doesn't currently exist at this address."],
    },
    {
        "service": "Pantheon",
        "cname_patterns": [".pantheonsite.io"],
        "http_fingerprints": ["404 error unknown site!"],
    },
    {
        "service": "Zendesk",
        "cname_patterns": [".zendesk.com"],
        "http_fingerprints": ["Help Center Closed"],
    },
    {
        "service": "Bitbucket",
        "cname_patterns": ["bitbucket.io"],
        "http_fingerprints": ["Repository not found"],
    },
    {
        "service": "Vercel",
        "cname_patterns": ["cname.vercel-dns.com", ".vercel.app"],
        "http_fingerprints": ["The deployment could not be found on Vercel"],
    },
    {
        "service": "Surge.sh",
        "cname_patterns": ["na-west1.surge.sh", ".surge.sh"],
        "http_fingerprints": ["project not found"],
    },
    {
        "service": "Ghost",
        "cname_patterns": [".ghost.io"],
        "http_fingerprints": ["The thing you were looking for is no longer here"],
    },
]


def match_takeover_cname(cname: str) -> dict[str, Any] | None:
    """Verilen CNAME hedefinin bilinen bir takeover sağlayıcısıyla eşleşip eşleşmediğini döndürür."""
    c_lower = cname.strip().rstrip(".").lower()
    for fp in TAKEOVER_FINGERPRINTS:
        for pat in fp["cname_patterns"]:
            if c_lower.endswith(pat) or pat in c_lower:
                return fp
    return None


async def _query_doh_cname(domain: str) -> tuple[list[str], int]:
    """Google DoH üzerinden CNAME kayıtlarını ve DNS Status kodunu (0=NOERROR, 3=NXDOMAIN) sorgular."""
    resp = await request_with_retry(
        "GET",
        "https://dns.google/resolve",
        params={"name": domain, "type": "CNAME"},
        timeout=8.0,
    )
    if resp is None or resp.status_code != 200:
        return [], -1
    try:
        data = resp.json()
    except Exception:
        return [], -1
    status = int(data.get("Status", -1))
    cnames = [
        str(ans.get("data", "")).rstrip(".")
        for ans in (data.get("Answer") or [])
        if ans.get("type") == 5 and ans.get("data")
    ]
    return cnames, status


async def check_subdomain_takeover(target: str, *, display: bool = True) -> dict[str, Any]:
    """Tek bir domain/subdomain için pasif Subdomain Takeover risk kontrolü yapar."""
    domain = sanitize_domain(target)
    cnames, dns_status = await _query_doh_cname(domain)

    matched_service: dict[str, Any] | None = None
    matched_cname = ""
    for cn in cnames:
        m = match_takeover_cname(cn)
        if m:
            matched_service = m
            matched_cname = cn
            break

    risk_level = "none"
    http_match = ""
    http_status: int | None = None
    reason = "CNAME kaydı bilinen bir bulut takeover servisine işaret etmiyor."

    if matched_service:
        # CNAME hedefinin kendisi NXDOMAIN mi kontrol et
        _, target_status = await _query_doh_cname(matched_cname)
        if target_status == 3:
            risk_level = "high"
            reason = f"Dangling CNAME tespit edildi: `{matched_cname}` ({matched_service['service']}) NXDOMAIN döndürüyor."
        else:
            # Pasif HTTP durum ve hata parmak izi kontrolü
            resp = await request_with_retry("GET", f"https://{domain}", timeout=8.0, follow_redirects=True)
            if resp is None:
                resp = await request_with_retry("GET", f"http://{domain}", timeout=8.0, follow_redirects=True)
            if resp is not None:
                http_status = resp.status_code
                body_snippet = resp.text[:40_000]
                for sig in matched_service["http_fingerprints"]:
                    if sig.lower() in body_snippet.lower():
                        http_match = sig
                        break
            if http_match:
                risk_level = "high"
                reason = f"Yüksek takeover riski: `{matched_cname}` ({matched_service['service']}) üzerinde `{http_match}` parmak izi görüldü."
            else:
                risk_level = "low"
                reason = f"CNAME `{matched_cname}` ({matched_service['service']}) servisine işaret ediyor, ancak boşta/hata parmak izi görülmedi."

    result = {
        "target": domain,
        "cnames": cnames,
        "dns_status": dns_status,
        "matched_service": matched_service["service"] if matched_service else None,
        "matched_cname": matched_cname or None,
        "http_status": http_status,
        "http_fingerprint_match": http_match or None,
        "risk_level": risk_level,
        "vulnerable": risk_level == "high",
        "reason": reason,
    }

    if display:
        _display_takeover_result(result)

    return result


def _display_takeover_result(result: dict[str, Any]) -> None:
    color = {"high": "bold red", "low": "yellow", "none": "green"}.get(result["risk_level"], "white")
    table = Table(title=f"Subdomain Takeover Risk Denetimi — {result['target']}", show_lines=True)
    table.add_column("Alan", style="cyan")
    table.add_column("Değer", style="white")
    table.add_row("Hedef", result["target"])
    table.add_row("CNAME Kayıtları", ", ".join(result["cnames"]) if result["cnames"] else "Yok")
    table.add_row("Eşleşen Servis", result["matched_service"] or "-")
    table.add_row("Risk Seviyesi", f"[{color}]{result['risk_level'].upper()}[/{color}]")
    table.add_row("Açıklama", result["reason"])
    console.print(table)
