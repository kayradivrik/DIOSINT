"""
modules/asn_bgp.py — ASN / BGP & Reverse IP Haritalama (Pasif)
================================================================
Bir IP adresi veya ASN numarası (ör. `1.1.1.1` veya `AS13335`) için RIPEstat
ve HackerTarget pasif API'lerini kullanarak ASN bilgisi, duyurulan IPv4/IPv6
CIDR blokları, BGP komşuları ve aynı IP'de barınan (Reverse IP) domainleri
çıkarır.
"""

from __future__ import annotations

import re
from typing import Any

from rich.console import Console
from rich.table import Table

from utils.http_client import request_with_retry
from utils.validators import is_valid_ip

console = Console()


async def lookup_asn_bgp(target: str, *, display: bool = True) -> dict[str, Any]:
    """IP veya ASN için pasif ASN/BGP prefix ve Reverse IP haritalaması yapar."""
    raw = target.strip().upper()
    asn_num: str | None = None
    ip_addr: str | None = None

    if re.match(r"^AS\d+$", raw):
        asn_num = raw[2:]
    elif raw.isdigit():
        asn_num = raw
    elif is_valid_ip(target.strip()):
        ip_addr = target.strip()
    else:
        return {
            "target": target,
            "error": "Geçerli bir IP adresi veya ASN (örn. 1.1.1.1 veya AS13335) giriniz.",
            "asn": None,
            "prefixes": [],
            "reverse_ip_domains": [],
        }

    holder = ""
    announced_prefixes: list[str] = []
    reverse_domains: list[str] = []
    peers_count = 0

    # 1. IP verilmişse RIPEstat network-info ile ASN bul
    if ip_addr:
        net_resp = await request_with_retry(
            "GET",
            "https://stat.ripe.net/data/network-info/data.json",
            params={"resource": ip_addr},
            timeout=10.0,
        )
        if net_resp is not None and net_resp.status_code == 200:
            try:
                ndata = net_resp.json().get("data") or {}
                asns = ndata.get("asns") or []
                if asns:
                    asn_num = str(asns[0])
                prefix = ndata.get("prefix")
                if prefix:
                    announced_prefixes.append(prefix)
            except Exception:
                pass

        # Reverse IP (HackerTarget pasif)
        rev_resp = await request_with_retry(
            "GET",
            "https://api.hackertarget.com/reverseiplookup/",
            params={"q": ip_addr},
            timeout=10.0,
        )
        if rev_resp is not None and rev_resp.status_code == 200:
            txt = rev_resp.text.strip()
            if txt and "error" not in txt.lower() and "api count exceeded" not in txt.lower() and "no dns a records" not in txt.lower():
                reverse_domains = [line.strip() for line in txt.splitlines() if line.strip() and "." in line][:50]

    # 2. ASN varsa RIPEstat as-overview + announced-prefixes + asn-neighbours sorgula
    if asn_num:
        ov_resp = await request_with_retry(
            "GET",
            "https://stat.ripe.net/data/as-overview/data.json",
            params={"resource": f"AS{asn_num}"},
            timeout=10.0,
        )
        if ov_resp is not None and ov_resp.status_code == 200:
            try:
                holder = (ov_resp.json().get("data") or {}).get("holder", "")
            except Exception:
                pass

        pref_resp = await request_with_retry(
            "GET",
            "https://stat.ripe.net/data/announced-prefixes/data.json",
            params={"resource": f"AS{asn_num}"},
            timeout=10.0,
        )
        if pref_resp is not None and pref_resp.status_code == 200:
            try:
                prefs = (pref_resp.json().get("data") or {}).get("prefixes") or []
                for p in prefs[:40]:
                    cidr = p.get("prefix")
                    if cidr and cidr not in announced_prefixes:
                        announced_prefixes.append(cidr)
            except Exception:
                pass

        nb_resp = await request_with_retry(
            "GET",
            "https://stat.ripe.net/data/asn-neighbours/data.json",
            params={"resource": f"AS{asn_num}"},
            timeout=10.0,
        )
        if nb_resp is not None and nb_resp.status_code == 200:
            try:
                nb_data = nb_resp.json().get("data") or {}
                peers_count = len(nb_data.get("neighbours") or [])
            except Exception:
                pass

    result = {
        "target": target.strip(),
        "ip": ip_addr,
        "asn": f"AS{asn_num}" if asn_num else None,
        "holder": holder,
        "bgp_neighbours_count": peers_count,
        "prefixes": announced_prefixes,
        "prefixes_count": len(announced_prefixes),
        "reverse_ip_domains": reverse_domains,
        "reverse_ip_count": len(reverse_domains),
    }

    if display:
        _display_asn_result(result)

    return result


def _display_asn_result(result: dict[str, Any]) -> None:
    table = Table(title=f"ASN / BGP & Reverse IP Haritası — {result['target']}", show_lines=True)
    table.add_column("Alan", style="cyan")
    table.add_column("Değer", style="white")
    table.add_row("ASN", result["asn"] or "Bilinmiyor")
    table.add_row("Organizasyon (Holder)", result["holder"] or "-")
    table.add_row("BGP Komşu Sayısı", str(result["bgp_neighbours_count"]))
    table.add_row("Duyurulan CIDR Blokları", ", ".join(result["prefixes"][:10]) or "Yok")
    table.add_row("Reverse IP Domainleri", ", ".join(result["reverse_ip_domains"][:10]) or "Yok")
    console.print(table)
