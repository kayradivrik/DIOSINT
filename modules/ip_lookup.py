"""
modules/ip_lookup.py — HTTPS-Öncelikli IP, ASN/BGP & RDAP Ağ İstihbaratı (v4.0)
===============================================================================
- Birincil HTTPS konum/ASN kaynağı: ipwho.is (şifreli TLS)
- Yedek kaynak: ip-api.com (kısmi hata toleransı ile otomatik failover)
- Paralel pasif RIR RDAP sorgusu (CIDR bloğu, tahsis aralığı, organizasyon)
- PTR ters DNS çözümleme ve proxy/hosting tespiti
"""

from __future__ import annotations

import asyncio
import socket
from typing import Any

from rich.panel import Panel
from rich.table import Table

from config import DEFAULT_TIMEOUT, console
from core.confidence import evaluate_confidence
from modules.rdap_lookup import lookup_rdap
from utils.http_client import ResilientHTTPClient, http_client
from utils.validators import is_valid_ip

IPWHOIS_URL = "https://ipwho.is/{ip}"
IP_API_URL = (
    "http://ip-api.com/json/{ip}"
    "?fields=status,message,country,countryCode,region,regionName,city,zip,"
    "lat,lon,timezone,isp,org,as,reverse,mobile,proxy,hosting,query"
)


def _normalize_ipwhois(data: dict[str, Any]) -> dict[str, Any]:
    conn = data.get("connection") or {}
    tz = data.get("timezone") or {}
    asn = conn.get("asn")
    asn_str = f"AS{asn} {conn.get('org') or conn.get('isp') or ''}".strip() if asn else ""
    return {
        "status": "success",
        "provider": "ipwho.is (HTTPS)",
        "query": data.get("ip"),
        "country": data.get("country"),
        "countryCode": data.get("country_code"),
        "country_code": data.get("country_code"),
        "region": data.get("region_code"),
        "regionName": data.get("region"),
        "region_name": data.get("region"),
        "city": data.get("city"),
        "zip": data.get("postal"),
        "lat": data.get("latitude"),
        "lon": data.get("longitude"),
        "timezone": tz.get("id") if isinstance(tz, dict) else tz,
        "isp": conn.get("isp"),
        "org": conn.get("org"),
        "as": asn_str,
        "asn": asn,
        "proxy": bool((data.get("security") or {}).get("proxy") or (data.get("security") or {}).get("vpn")),
        "hosting": bool((data.get("security") or {}).get("hosting")),
        "mobile": False,
    }


async def get_ip_geolocation(
    ip_or_domain: str,
    *,
    client: ResilientHTTPClient = http_client,
) -> dict[str, Any]:
    """Önce HTTPS (ipwho.is) dener; başarısız olursa ip-api.com yedek kaynağa düşer."""
    # 1. Birincil: HTTPS ipwho.is
    res_https = await client.get(IPWHOIS_URL.format(ip=ip_or_domain), module="ip", timeout=DEFAULT_TIMEOUT)
    if res_https.ok:
        try:
            payload = res_https.json() or {}
            if isinstance(payload, dict) and payload.get("success") is True:
                return _normalize_ipwhois(payload)
        except Exception:
            pass

    # 2. Yedek: ip-api.com
    res_fb = await client.get(IP_API_URL.format(ip=ip_or_domain), module="ip", timeout=DEFAULT_TIMEOUT)
    if res_fb.ok:
        try:
            data = res_fb.json() or {}
            if isinstance(data, dict) and data.get("status") == "success":
                data["provider"] = "ip-api.com (fallback)"
                data.setdefault("country_code", data.get("countryCode"))
                data.setdefault("region_name", data.get("regionName"))
                return data
            return data if isinstance(data, dict) else {"status": "fail", "message": "Geçersiz yanıt"}
        except Exception as exc:
            return {"status": "fail", "message": str(exc)}
    return {"status": "fail", "message": res_fb.error or res_https.error or "Coğrafi konum alınamadı"}


async def get_reverse_dns(ip: str, timeout: float = 5.0) -> str:
    """IP adresi için zaman aşımlı PTR ters DNS çözümlemesi yapar (Anonim Modda yerel DNS sızıntısını önler)."""
    from utils.opsec import opsec

    if opsec.anonymous_mode and opsec.block_direct_dns:
        return "Blocked (Anonymous Mode — No Local DNS Leak)"
    try:
        loop = asyncio.get_running_loop()
        hostname, *_ = await asyncio.wait_for(
            loop.run_in_executor(None, socket.gethostbyaddr, ip),
            timeout=timeout,
        )
        return hostname
    except (socket.herror, asyncio.TimeoutError):
        return "None"
    except Exception as e:
        return f"Error: {e}"


async def resolve_domain(domain: str, timeout: float = 5.0) -> list[str]:
    """Alan adını zaman aşımlı olarak IPv4/IPv6 adreslerine çözümler (Anonim Modda yerel DNS engellenir)."""
    from utils.opsec import opsec

    if opsec.anonymous_mode and opsec.block_direct_dns:
        return []
    try:
        loop = asyncio.get_running_loop()
        info = await asyncio.wait_for(
            loop.run_in_executor(None, lambda: socket.getaddrinfo(domain, None)),
            timeout=timeout,
        )
        return sorted({item[4][0] for item in info})
    except (socket.gaierror, asyncio.TimeoutError, Exception):
        return []


async def lookup_ip(
    target: str,
    *,
    client: ResilientHTTPClient = http_client,
) -> dict[str, Any]:
    """IP istihbaratı ana giriş noktası (HTTPS Geo + PTR DNS + RIR RDAP CIDR/Prefix)."""
    clean_target = target.strip()
    is_domain = not is_valid_ip(clean_target)
    resolved_ips: list[str] = []

    if is_domain:
        resolved_ips = await resolve_domain(clean_target)
        lookup_target = resolved_ips[0] if resolved_ips else clean_target
    else:
        lookup_target = clean_target

    rdap_task = (
        lookup_rdap(lookup_target, client=client, display=False)
        if is_valid_ip(lookup_target)
        else asyncio.sleep(0, result={})
    )

    geo_data, rev_dns, rdap_info = await asyncio.gather(
        get_ip_geolocation(lookup_target, client=client),
        get_reverse_dns(lookup_target),
        rdap_task,
    )

    geo_ok = isinstance(geo_data, dict) and geo_data.get("status") == "success"
    rdap_ok = isinstance(rdap_info, dict) and not rdap_info.get("error") and bool(rdap_info.get("cidrs") or rdap_info.get("network_name"))
    corroboration = 1 + int(geo_ok) + int(rdap_ok)
    conf = evaluate_confidence(
        "api_verified" if geo_ok else "heuristic_signal",
        corroborating_sources=corroboration,
        reason="HTTPS Geo + PTR DNS + RDAP IP kayıtları birleştirildi" if (geo_ok and rdap_ok) else None,
    )

    result: dict[str, Any] = {
        "target": clean_target,
        "ip": lookup_target,
        "is_domain": is_domain,
        "resolved_ips": resolved_ips,
        "query_ip": lookup_target,
        "reverse_dns": rev_dns,
        "geolocation": geo_data if geo_ok else {},
        "rdap": rdap_info if rdap_ok else {},
        "cidrs": rdap_info.get("cidrs", []) if isinstance(rdap_info, dict) else [],
        "confidence": conf.to_dict(),
    }

    _display_ip_results(result)
    return result


def _display_ip_results(data: dict[str, Any]) -> None:
    geo = data.get("geolocation", {})
    rdap = data.get("rdap", {})

    table = Table(show_header=False, box=None, padding=(0, 2))
    table.add_column("Field", style="bold cyan")
    table.add_column("Value", style="white")

    fields = [
        ("Target", data.get("target")),
        ("Query IP", data.get("query_ip")),
        ("Geo Provider", geo.get("provider", "-")),
        ("Country", f"{geo.get('country', '-')} ({geo.get('countryCode', '-')})"),
        ("City", f"{geo.get('city', '-')}, {geo.get('regionName', '-')}"),
        ("Timezone", geo.get("timezone", "-")),
        ("ISP", geo.get("isp", "-")),
        ("Organization", geo.get("org") or rdap.get("organization") or "-"),
        ("ASN", geo.get("as", "-")),
        ("CIDR / Prefix (RDAP)", ", ".join(data.get("cidrs") or []) or "-"),
        ("Network Name (RDAP)", rdap.get("network_name") or "-"),
        ("Reverse DNS (PTR)", data.get("reverse_dns", "-")),
        ("Proxy / VPN", "[bold red]YES[/]" if geo.get("proxy") else "No"),
        ("Hosting Datacenter", "Yes" if geo.get("hosting") else "No"),
        ("Coordinates", f"{geo.get('lat', '-')}, {geo.get('lon', '-')}"),
    ]

    for label, value in fields:
        table.add_row(label, str(value) if value else "-")

    console.print(Panel(table, title="Network, ASN & RDAP IP Intelligence", border_style="cyan"))


def to_dict_list(data: dict[str, Any]) -> list[dict[str, Any]]:
    geo = data.get("geolocation", {})
    results = []
    if data.get("target"):
        results.append(
            {
                "source": "ip_lookup",
                "type": "ip",
                "value": data.get("query_ip") or data["target"],
                "confidence": data.get("confidence"),
                "context": {
                    "target": data.get("target"),
                    "country": geo.get("country"),
                    "city": geo.get("city"),
                    "isp": geo.get("isp"),
                    "asn": geo.get("as"),
                    "cidrs": data.get("cidrs", []),
                    "proxy": geo.get("proxy"),
                    "reverse_dns": data.get("reverse_dns"),
                },
            }
        )
    return results
