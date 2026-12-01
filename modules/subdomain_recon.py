"""
modules/subdomain_recon.py — Çok Kaynaklı Pasif Subdomain & DNS İstihbaratı
===========================================================================
Yalnızca pasif kaynaklardan alt alan adı keşfi ve DNS güvenliği analizi yapar:
- Certificate Transparency (crt.sh)
- HackerTarget Hostsearch
- AlienVault OTX Passive DNS
- Wayback Machine CDX API
- DoH üzerinden DNS kayıt sorguları (A, AAAA, CNAME, MX, TXT, NS)
- YAML parmak izleriyle pasif CNAME dangling / subdomain takeover sinyal tespiti
"""

from __future__ import annotations

import asyncio
import re
from typing import Any, Optional
from urllib.parse import urlparse

from rich.table import Table

from config import OTX_API_KEY, console
from core.confidence import confidence_badge, evaluate_confidence
from core.plugin_manager import plugin_manager
from utils.http_client import ResilientHTTPClient, http_client
from utils.validators import sanitize_domain

DOH_URL = "https://dns.google/resolve"
DNS_RECORD_TYPES = ("A", "AAAA", "CNAME", "MX", "TXT", "NS")
DNS_TYPE_NUMS = {"A": 1, "NS": 2, "CNAME": 5, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28}
VALID_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?)+$")


def _sanitize_domain(target: str) -> str:
    return sanitize_domain(target)


def _normalize_subdomain(candidate: str, root_domain: str) -> Optional[str]:
    host = candidate.strip().lower().rstrip(".")
    if host.startswith("*."):
        host = host[2:]
    if "://" in host:
        host = urlparse(host).netloc.lower()
    host = host.split(":")[0].split("/")[0].strip().rstrip(".")
    if not host or not VALID_HOST_RE.match(host):
        return None
    if host == root_domain or host.endswith(f".{root_domain}"):
        return host
    return None


def parse_crtsh_payload(data: Any, domain: str) -> set[str]:
    """crt.sh JSON yanıtından benzersiz subdomain kümesi çıkarır."""
    subs: set[str] = set()
    if not isinstance(data, list):
        return subs
    for item in data:
        if not isinstance(item, dict):
            continue
        name_value = str(item.get("name_value", ""))
        for line in name_value.splitlines():
            norm = _normalize_subdomain(line, domain)
            if norm:
                subs.add(norm)
    return subs


def parse_hackertarget_payload(text: str, domain: str) -> set[str]:
    """HackerTarget CSV/satır çıktısından subdomain kümesi çıkarır."""
    subs: set[str] = set()
    if not text or "error" in text.lower() or "api count exceeded" in text.lower():
        return subs
    for line in text.splitlines():
        if "," in line:
            host = line.split(",", 1)[0]
            norm = _normalize_subdomain(host, domain)
            if norm:
                subs.add(norm)
    return subs


def parse_otx_payload(data: Any, domain: str) -> set[str]:
    """AlienVault OTX passive_dns JSON çıktısından subdomain kümesi çıkarır."""
    subs: set[str] = set()
    if not isinstance(data, dict):
        return subs
    for rec in data.get("passive_dns", []) or []:
        if isinstance(rec, dict):
            host = str(rec.get("hostname", ""))
            norm = _normalize_subdomain(host, domain)
            if norm:
                subs.add(norm)
    return subs


def parse_wayback_payload(data: Any, domain: str) -> set[str]:
    """Wayback Machine CDX API JSON çıktısından subdomain kümesi çıkarır."""
    subs: set[str] = set()
    if not isinstance(data, list):
        return subs
    for row in data:
        if isinstance(row, list) and row:
            raw_url = str(row[0])
            if raw_url.lower() == "original":
                continue
            parsed = urlparse(raw_url if "://" in raw_url else f"http://{raw_url}")
            norm = _normalize_subdomain(parsed.netloc, domain)
            if norm:
                subs.add(norm)
    return subs


async def query_crtsh(domain: str, client: ResilientHTTPClient = http_client) -> set[str]:
    """crt.sh Certificate Transparency kayıtlarını pasif olarak sorgular."""
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    res = await client.get(url, module="subdomains", timeout=25.0)
    if res.ok:
        try:
            return parse_crtsh_payload(res.json(), domain)
        except Exception:
            return set()
    return set()


async def query_hackertarget(domain: str, client: ResilientHTTPClient = http_client) -> set[str]:
    """HackerTarget pasif DNS API sorgusu."""
    url = f"https://api.hackertarget.com/hostsearch/?q={domain}"
    res = await client.get(url, module="subdomains", timeout=15.0)
    if res.ok:
        return parse_hackertarget_payload(res.text, domain)
    return set()


async def query_otx(domain: str, client: ResilientHTTPClient = http_client) -> set[str]:
    """AlienVault OTX pasif DNS sorgusu."""
    url = f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns"
    headers = {"X-OTX-API-KEY": OTX_API_KEY} if OTX_API_KEY else None
    res = await client.get(url, module="subdomains", headers=headers, timeout=15.0)
    if res.ok:
        try:
            return parse_otx_payload(res.json(), domain)
        except Exception:
            return set()
    return set()


async def query_wayback(domain: str, client: ResilientHTTPClient = http_client) -> set[str]:
    """Wayback Machine CDX API üzerinden arşivlenmiş subdomain'leri çeker."""
    url = "https://web.archive.org/cdx/search/cdx"
    params = {
        "url": f"*.{domain}/*",
        "output": "json",
        "fl": "original",
        "collapse": "urlkey",
        "limit": "500",
    }
    res = await client.get(url, params=params, module="subdomains", timeout=20.0)
    if res.ok:
        try:
            return parse_wayback_payload(res.json(), domain)
        except Exception:
            return set()
    return set()


async def query_doh_record(
    hostname: str,
    record_type: str,
    client: ResilientHTTPClient = http_client,
) -> dict[str, Any]:
    """Google DoH API üzerinden pasif DNS kayıt sorgusu yapar."""
    res = await client.get(
        DOH_URL,
        params={"name": hostname, "type": record_type},
        module="subdomains",
        timeout=8.0,
    )
    if not res.ok:
        return {"status": -1, "records": []}
    try:
        payload = res.json() or {}
        rcode = int(payload.get("Status", -1))
        answers = payload.get("Answer", []) or []
        records: list[str] = []
        expected_type = DNS_TYPE_NUMS.get(record_type.upper())
        for ans in answers:
            if expected_type is not None and ans.get("type") is not None and int(ans["type"]) != expected_type:
                continue
            data = str(ans.get("data", "")).strip()
            if data:
                if record_type in ("CNAME", "NS", "PTR"):
                    data = data.rstrip(".")
                elif record_type == "MX":
                    data = data.rstrip(".")
                elif record_type == "TXT":
                    data = data.strip('"')
                records.append(data)
        return {"status": rcode, "records": list(dict.fromkeys(records))}
    except Exception:
        return {"status": -1, "records": []}


async def query_dns_records(
    domain: str,
    record_types: tuple[str, ...] = DNS_RECORD_TYPES,
    client: ResilientHTTPClient = http_client,
) -> dict[str, list[str]]:
    """Alan adı için A, AAAA, CNAME, MX, TXT, NS kayıtlarını paralel toplar."""
    tasks = [query_doh_record(domain, rtype, client=client) for rtype in record_types]
    responses = await asyncio.gather(*tasks)
    return {rtype: resp["records"] for rtype, resp in zip(record_types, responses)}


def detect_cname_takeover_signals(
    subdomain: str,
    cname_targets: list[str],
    a_records: list[str],
    aaaa_records: list[str],
    cname_rcode: int = 0,
    fingerprints: Optional[dict[str, dict[str, Any]]] = None,
) -> list[dict[str, Any]]:
    """
    Pasif DNS CNAME kayıtlarına göre potansiyel dangling/takeover sinyallerini
    tespit eder. Hedef sunucuya aktif sömürü/HTTP saldırı isteği göndermez.
    """
    fps = fingerprints if fingerprints is not None else plugin_manager.load_takeover_fingerprints()
    signals: list[dict[str, Any]] = []

    has_ip = bool(a_records or aaaa_records)
    for target in cname_targets:
        clean_target = target.strip().lower().rstrip(".")
        for provider, cfg in fps.items():
            patterns = cfg.get("cname_patterns", [])
            if any(re.search(pat, clean_target, re.IGNORECASE) for pat in patterns):
                is_dangling = (not has_ip) or (cname_rcode == 3)  # NXDOMAIN (RCODE=3)
                if is_dangling:
                    conf = evaluate_confidence(
                        "multi_source_passive",
                        reason=(
                            f"CNAME {provider} hedefine işaret ediyor ve A/AAAA kaydı çözümlenemedi "
                            f"(pasif dangling sinyali)"
                        ),
                        score_override=0.78,
                    )
                    risk = cfg.get("risk", "high")
                else:
                    conf = evaluate_confidence(
                        "heuristic_signal",
                        reason=(
                            f"CNAME {provider} bulut hizmetine işaret ediyor; IP çözümlendi, "
                            f"manuel sahiplenme kontrolü önerilir"
                        ),
                    )
                    risk = "low"

                signals.append(
                    {
                        "subdomain": subdomain,
                        "cname": clean_target,
                        "provider": provider,
                        "dangling_dns": is_dangling,
                        "risk": risk,
                        "notes": cfg.get("notes", ""),
                        "confidence": conf.to_dict(),
                    }
                )
                break

    return signals


async def discover_subdomains(
    target: str,
    *,
    client: ResilientHTTPClient = http_client,
    max_dns_inspect: int = 25,
) -> dict[str, Any]:
    """
    Çok kaynaklı pasif subdomain keşfi + DNS kayıt analizi + CNAME takeover sinyal tespiti.
    """
    domain = _sanitize_domain(target)
    console.print(f"\n[bold cyan]🔍 Çok Kaynaklı Pasif Subdomain Taraması:[/] [yellow]{domain}[/]")
    console.print("[dim]crt.sh, HackerTarget, AlienVault OTX, Wayback CDX ve pasif DNS kayıtları taranıyor...[/]\n")

    crt_subs, ht_subs, otx_subs, wb_subs, root_dns = await asyncio.gather(
        query_crtsh(domain, client=client),
        query_hackertarget(domain, client=client),
        query_otx(domain, client=client),
        query_wayback(domain, client=client),
        query_dns_records(domain, client=client),
    )

    source_map: dict[str, list[str]] = {}
    for src_name, subset in (
        ("crt.sh", crt_subs),
        ("hackertarget", ht_subs),
        ("alienvault_otx", otx_subs),
        ("wayback_cdx", wb_subs),
    ):
        for sub in subset:
            source_map.setdefault(sub, []).append(src_name)

    all_subs = sorted(source_map.keys())
    fingerprints = plugin_manager.load_takeover_fingerprints()

    # İlk N benzersiz subdomain için pasif A/AAAA/CNAME kontrolü ve dangling sinyal analizi
    inspect_targets = all_subs[:max_dns_inspect]

    async def _inspect_sub(sub: str) -> tuple[str, dict[str, list[str]], list[dict[str, Any]]]:
        a_res, aaaa_res, cname_res = await asyncio.gather(
            query_doh_record(sub, "A", client=client),
            query_doh_record(sub, "AAAA", client=client),
            query_doh_record(sub, "CNAME", client=client),
        )
        dns_info = {
            "A": a_res["records"],
            "AAAA": aaaa_res["records"],
            "CNAME": cname_res["records"],
        }
        sigs = detect_cname_takeover_signals(
            sub,
            cname_res["records"],
            a_res["records"],
            aaaa_res["records"],
            cname_rcode=a_res["status"],
            fingerprints=fingerprints,
        )
        return sub, dns_info, sigs

    dns_inspected: dict[str, dict[str, list[str]]] = {}
    takeover_signals: list[dict[str, Any]] = []
    if inspect_targets:
        inspected_list = await asyncio.gather(*(_inspect_sub(s) for s in inspect_targets))
        for sub, dns_info, sigs in inspected_list:
            dns_inspected[sub] = dns_info
            takeover_signals.extend(sigs)

    # Kök alan adında CNAME varsa onu da kontrol et
    if root_dns.get("CNAME"):
        takeover_signals.extend(
            detect_cname_takeover_signals(
                domain,
                root_dns["CNAME"],
                root_dns.get("A", []),
                root_dns.get("AAAA", []),
                fingerprints=fingerprints,
            )
        )

    subdomain_details: list[dict[str, Any]] = []
    for sub in all_subs:
        srcs = source_map[sub]
        dns_info = dns_inspected.get(sub, {})
        has_live_dns = bool(dns_info.get("A") or dns_info.get("AAAA") or dns_info.get("CNAME"))
        if has_live_dns:
            conf = evaluate_confidence("dns_direct", corroborating_sources=len(srcs) + 1)
        elif len(srcs) > 1:
            conf = evaluate_confidence("multi_source_passive", corroborating_sources=len(srcs))
        elif "crt.sh" in srcs:
            conf = evaluate_confidence("passive_ct_log")
        else:
            conf = evaluate_confidence("passive_third_party")

        subdomain_details.append(
            {
                "subdomain": sub,
                "sources": srcs,
                "dns": dns_info,
                "confidence": conf.to_dict(),
            }
        )

    result: dict[str, Any] = {
        "domain": domain,
        "total": len(all_subs),
        "subdomains": all_subs,
        "subdomain_details": subdomain_details,
        "dns_records": root_dns,
        "takeover_signals": takeover_signals,
        "sources": {
            "crt_sh_count": len(crt_subs),
            "hackertarget_count": len(ht_subs),
            "otx_count": len(otx_subs),
            "wayback_count": len(wb_subs),
        },
    }

    _display_subdomains(result)
    return result


def _display_subdomains(result: dict[str, Any]) -> None:
    domain = result["domain"]
    details = result.get("subdomain_details", [])
    dns_recs = result.get("dns_records", {})
    takeovers = result.get("takeover_signals", [])

    # 1. Kök DNS Kayıtları
    if any(dns_recs.values()):
        dns_table = Table(title=f"Pasif DNS Kayıtları — {domain}", border_style="cyan")
        dns_table.add_column("Kayıt Tipi", style="bold cyan", width=12)
        dns_table.add_column("Değerler", style="white")
        for rtype, vals in dns_recs.items():
            if vals:
                dns_table.add_row(rtype, ", ".join(vals[:6]))
        console.print(dns_table)

    # 2. Alt Alan Adları
    if not details:
        console.print(f"[yellow][-] {domain} için pasif alt alan adı kaydı bulunamadı.[/yellow]\n")
    else:
        table = Table(
            title=f"Alt Alan Adları (Subdomains) — {domain} ({len(details)} benzersiz)",
            border_style="#d946ef",
        )
        table.add_column("No", style="bold #ec4899", width=5)
        table.add_column("Subdomain", style="white")
        table.add_column("Kaynaklar", style="dim")
        table.add_column("IP / CNAME", style="cyan")
        table.add_column("Güven", width=16)

        for i, item in enumerate(details[:50], 1):
            dns_info = item.get("dns", {})
            net_str = ", ".join(dns_info.get("A", [])[:2] or dns_info.get("CNAME", [])[:1]) or "—"
            table.add_row(
                str(i),
                item["subdomain"],
                ", ".join(item.get("sources", [])),
                net_str,
                confidence_badge(item["confidence"]),
            )
        console.print(table)
        srcs = result.get("sources", {})
        console.print(
            f"[green]Toplam {len(details)} benzersiz subdomain "
            f"(crt.sh: {srcs.get('crt_sh_count', 0)}, HackerTarget: {srcs.get('hackertarget_count', 0)}, "
            f"OTX: {srcs.get('otx_count', 0)}, Wayback: {srcs.get('wayback_count', 0)}).[/green]\n"
        )

    # 3. CNAME Takeover Sinyalleri
    if takeovers:
        tk_table = Table(title="Pasif CNAME Dangling / Takeover Sinyalleri", border_style="red")
        tk_table.add_column("Subdomain", style="bold yellow")
        tk_table.add_column("CNAME Hedefi", style="white")
        tk_table.add_column("Sağlayıcı", style="cyan")
        tk_table.add_column("Dangling", width=10)
        tk_table.add_column("Risk", width=10)
        tk_table.add_column("Güven", width=16)
        for sig in takeovers:
            tk_table.add_row(
                sig["subdomain"],
                sig["cname"],
                sig["provider"],
                "[bold red]EVET[/bold red]" if sig.get("dangling_dns") else "[dim]Hayır[/dim]",
                sig.get("risk", "medium").upper(),
                confidence_badge(sig["confidence"]),
            )
        console.print(tk_table)
        console.print()
