"""
modules/rdap_lookup.py — Pasif RDAP / WHOIS Alan Adı ve IP İstihbaratı
======================================================================
API anahtarı gerektirmeyen modern JSON tabanlı RDAP (Registration Data
Access Protocol) sorgusu ile:
- Registrar (kayıt kuruluşu), durum bayrakları, nameserver listesi
- Oluşturulma, son güncelleme ve bitiş tarihleri + alan adı yaşı (gün)
- Yeni açılmış alan adı (<30 gün) pasif phishing / risk sinyali
- DNSSEC imzalama durumu
- IP adresleri için CIDR bloğu, ağ adı, ülke ve organizasyon bilgisi
çıkarır.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional

from rich.panel import Panel
from rich.table import Table

from config import DEFAULT_TIMEOUT, console
from core.confidence import evaluate_confidence
from utils.http_client import ResilientHTTPClient, http_client
from utils.validators import is_valid_ip, sanitize_domain

RDAP_DOMAIN_URL = "https://rdap.org/domain/{domain}"
RDAP_IP_URL = "https://rdap.org/ip/{ip}"


def _parse_iso_dt(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        clean = value.strip().replace("Z", "+00:00")
        dt = datetime.fromisoformat(clean)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        return None


def _extract_vcard_field(entity: dict[str, Any], field_name: str) -> Optional[str]:
    vcard = entity.get("vcardArray")
    if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
        for entry in vcard[1]:
            if isinstance(entry, list) and len(entry) >= 4 and str(entry[0]).lower() == field_name.lower():
                val = entry[3]
                if isinstance(val, list):
                    return " ".join(str(x) for x in val if x).strip() or None
                return str(val).strip() or None
    return None


def parse_rdap_domain(data: dict[str, Any], domain: str) -> dict[str, Any]:
    """RDAP domain JSON yanıtını yapılandırılmış istihbarat sözlüğüne ayrıştırır."""
    events: dict[str, str] = {}
    for ev in data.get("events", []) or []:
        if isinstance(ev, dict) and ev.get("eventAction") and ev.get("eventDate"):
            events[str(ev["eventAction"]).lower()] = str(ev["eventDate"])

    created_str = events.get("registration") or events.get("created")
    expires_str = events.get("expiration")
    updated_str = events.get("last changed") or events.get("last update of rdap database")

    created_dt = _parse_iso_dt(created_str)
    expires_dt = _parse_iso_dt(expires_str)
    now = datetime.now(timezone.utc)

    age_days = (now - created_dt).days if created_dt else None
    days_until_expiry = (expires_dt - now).days if expires_dt else None

    registrar = "Bilinmiyor"
    abuse_email: Optional[str] = None
    for ent in data.get("entities", []) or []:
        if not isinstance(ent, dict):
            continue
        roles = [str(r).lower() for r in (ent.get("roles") or [])]
        if "registrar" in roles:
            registrar = _extract_vcard_field(ent, "fn") or ent.get("handle") or registrar
            for sub in ent.get("entities", []) or []:
                if isinstance(sub, dict) and "abuse" in [str(r).lower() for r in (sub.get("roles") or [])]:
                    abuse_email = _extract_vcard_field(sub, "email") or abuse_email
        if "abuse" in roles and not abuse_email:
            abuse_email = _extract_vcard_field(ent, "email")

    nameservers = sorted(
        {
            str(ns.get("ldhName", "")).lower().rstrip(".")
            for ns in (data.get("nameservers") or [])
            if isinstance(ns, dict) and ns.get("ldhName")
        }
    )
    statuses = [str(s) for s in (data.get("status") or [])]
    dnssec_signed = bool((data.get("secureDNS") or {}).get("delegationSigned"))

    risk_signals: list[str] = []
    if age_days is not None and age_days < 30:
        risk_signals.append(f"Yeni kayıtlı alan adı ({age_days} günlük — phishing/taklit açısından dikkat)")
    if days_until_expiry is not None and days_until_expiry < 30:
        risk_signals.append(f"Alan adı süresi yakında doluyor ({days_until_expiry} gün kaldı)")

    return {
        "target": domain,
        "rdap_type": "domain",
        "ldh_name": data.get("ldhName", domain),
        "handle": data.get("handle"),
        "registrar": registrar,
        "abuse_email": abuse_email,
        "status": statuses,
        "nameservers": nameservers,
        "dnssec_signed": dnssec_signed,
        "created_date": created_str,
        "updated_date": updated_str,
        "expires_date": expires_str,
        "domain_age_days": age_days,
        "days_until_expiry": days_until_expiry,
        "risk_signals": risk_signals,
        "confidence": evaluate_confidence(
            "api_verified", reason="Resmi RDAP kayıt otoritesi (IANA/RIR) JSON yanıtı"
        ).to_dict(),
    }


def parse_rdap_ip(data: dict[str, Any], ip: str) -> dict[str, Any]:
    """RDAP IP JSON yanıtından CIDR bloğu, ağ adı ve organizasyon bilgilerini çıkarır."""
    cidrs: list[str] = []
    for c in data.get("cidr0_cidrs", []) or []:
        if isinstance(c, dict):
            prefix = c.get("v4prefix") or c.get("v6prefix")
            length = c.get("length")
            if prefix is not None and length is not None:
                cidrs.append(f"{prefix}/{length}")

    org_name = None
    for ent in data.get("entities", []) or []:
        if isinstance(ent, dict):
            fn = _extract_vcard_field(ent, "fn")
            if fn:
                org_name = fn
                break

    return {
        "target": ip,
        "rdap_type": "ip",
        "handle": data.get("handle"),
        "network_name": data.get("name"),
        "network_type": data.get("type"),
        "country": data.get("country"),
        "start_address": data.get("startAddress"),
        "end_address": data.get("endAddress"),
        "cidrs": cidrs,
        "organization": org_name,
        "status": [str(s) for s in (data.get("status") or [])],
        "confidence": evaluate_confidence(
            "api_verified", reason="RIR RDAP IP tahsis kaydı"
        ).to_dict(),
    }


async def lookup_rdap(
    target: str,
    *,
    client: ResilientHTTPClient = http_client,
    display: bool = True,
) -> dict[str, Any]:
    """Domain veya IP için pasif RDAP / WHOIS sorgusu yürütür."""
    clean = target.strip()
    is_ip = is_valid_ip(clean)
    query_target = clean if is_ip else sanitize_domain(clean)
    url = RDAP_IP_URL.format(ip=query_target) if is_ip else RDAP_DOMAIN_URL.format(domain=query_target)

    if display:
        console.print(f"\n[bold cyan]🔍 Pasif RDAP / WHOIS Sorgusu:[/] [yellow]{query_target}[/]")

    res = await client.get(
        url,
        module="subdomains",
        headers={"Accept": "application/rdap+json, application/json"},
        timeout=DEFAULT_TIMEOUT,
    )
    if not res.ok:
        err_msg = res.error or f"RDAP yanıt vermedi (HTTP {res.status_code})"
        if display:
            console.print(f"[yellow][-] RDAP kaydı alınamadı: {err_msg}[/yellow]\n")
        return {"target": query_target, "rdap_type": "ip" if is_ip else "domain", "error": err_msg}

    try:
        payload = res.json() or {}
    except Exception as exc:
        return {"target": query_target, "error": f"JSON ayrıştırma hatası: {exc}"}

    parsed = parse_rdap_ip(payload, query_target) if is_ip else parse_rdap_domain(payload, query_target)
    if display:
        _display_rdap(parsed)
    return parsed


def _display_rdap(data: dict[str, Any]) -> None:
    table = Table(show_header=False, box=None, padding=(0, 2))
    table.add_column("Alan", style="bold #ec4899")
    table.add_column("Değer", style="white")

    if data.get("rdap_type") == "ip":
        rows = [
            ("IP / Hedef", data.get("target")),
            ("Ağ Adı", data.get("network_name")),
            ("CIDR Blokları", ", ".join(data.get("cidrs") or []) or "—"),
            ("Aralık", f"{data.get('start_address', '-')} — {data.get('end_address', '-')}"),
            ("Organizasyon", data.get("organization") or "—"),
            ("Ülke", data.get("country") or "—"),
            ("Durum", ", ".join(data.get("status") or []) or "—"),
        ]
    else:
        age = data.get("domain_age_days")
        age_str = f"{age} gün (~{age // 365} yıl)" if isinstance(age, int) else "—"
        rows = [
            ("Alan Adı", data.get("target")),
            ("Kayıt Kuruluşu (Registrar)", data.get("registrar")),
            ("Kayıt Tarihi", data.get("created_date") or "—"),
            ("Son Güncelleme", data.get("updated_date") or "—"),
            ("Bitiş Tarihi", data.get("expires_date") or "—"),
            ("Alan Adı Yaşı", age_str),
            ("DNSSEC", "[green]İmzalı (Aktif)[/green]" if data.get("dnssec_signed") else "[dim]Pasif[/dim]"),
            ("Nameserver'lar", ", ".join(data.get("nameservers") or []) or "—"),
            ("Abuse E-posta", data.get("abuse_email") or "—"),
            ("Durum Bayrakları", ", ".join((data.get("status") or [])[:4]) or "—"),
        ]

    for label, val in rows:
        table.add_row(label, str(val) if val else "—")

    console.print(Panel(table, title=f"RDAP / WHOIS İstihbaratı: {data.get('target')}", border_style="#d946ef"))

    for sig in data.get("risk_signals") or []:
        console.print(f"[bold yellow][!] Risk Sinyali:[/] {sig}")
    console.print()
