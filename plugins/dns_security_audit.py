"""
plugins/dns_security_audit.py — Örnek Dinamik DIOSINT Eklentisi
===============================================================
Pasif DoH sorgusuyla bir alan adının CAA, DNSSEC (DS) ve MTA-STS
kayıtlarını inceleyen örnek eklenti. Çekirdeğe dokunmadan yeni modül
ekleme mimarisini gösterir.
"""

from __future__ import annotations

from typing import Any

from core.confidence import evaluate_confidence
from utils.http_client import http_client
from utils.validators import sanitize_domain

PLUGIN_META = {
    "name": "dns_security_audit",
    "version": "1.0.0",
    "target_type": "domain",
    "description": "Pasif DoH ile CAA, DNSSEC (DS) ve MTA-STS kayıtlarını denetler",
}


async def _doh_query(name: str, qtype: str) -> list[str]:
    resp = await http_client.get(
        "https://dns.google/resolve",
        params={"name": name, "type": qtype},
        module="subdomains",
        timeout=8.0,
    )
    if not resp.ok:
        return []
    try:
        payload = resp.json() or {}
        answers = payload.get("Answer", []) or []
        return [str(a.get("data", "")).strip('"') for a in answers if a.get("data")]
    except Exception:
        return []


async def run(target: str, **kwargs: Any) -> dict[str, Any]:
    """Hedef alan adı için pasif CAA / DS / MTA-STS kayıtlarını toplar."""
    domain = sanitize_domain(target)
    caa = await _doh_query(domain, "CAA")
    ds = await _doh_query(domain, "DS")
    mta_sts = await _doh_query(f"_mta-sts.{domain}", "TXT")

    conf = evaluate_confidence("dns_direct").to_dict()
    return {
        "plugin": PLUGIN_META["name"],
        "domain": domain,
        "caa_records": caa,
        "dnssec_ds_records": ds,
        "dnssec_enabled": bool(ds),
        "mta_sts_records": mta_sts,
        "mta_sts_enabled": any("v=STSv1" in r for r in mta_sts),
        "confidence": conf,
    }
